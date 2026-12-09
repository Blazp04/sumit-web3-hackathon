"""The agent's tool registry.

Each tool is one action with an input schema and an output schema. A call goes through
`ToolRegistry.call`, which, in this order,

1. checks authorization: who is calling (`llm` or `workflow`), in which stage, and whether the
   data policy lets this caller see what the tool returns;
2. validates the input against the tool's pydantic model;
3. runs the handler;
4. validates the handler's output against the output model;
5. records the call in the run's audit trail (names and outcomes, not payloads).

There is no shell tool and no generic "run command" tool. The only processes a tool can start are
`bzprove` (through `ZkService`) and `forge` in the run's private working copy. Proving and proof
verification are `workflow`-only: a model can ask for an execution, but it cannot generate,
verify or approve a proof, and no status is ever taken from what a model says.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field, ValidationError

from breachzero import events
from breachzero.aiagent.models import (AgentState, FindingAnalysis, FindingInput, PrivateBundle, RegressionTest,
                                       RemediationProposal)
from breachzero.aiagent.policy import EXPLOIT, SOURCE, DataPolicy
from breachzero.aiagent.remediation import RemediationEngine
from breachzero.aiagent.sources import RepoSnapshot, SourceError
from breachzero.llm import LLMProvider, ToolSpec, inline_schema
from breachzero.marketplace import scenario as SC
from breachzero.marketplace.models import TIER_NAMES, ProofRequest, ScenarioInput, ZkStatus
from breachzero.marketplace.pact import Pact, signature_of
from breachzero.marketplace.zkprove import ZkOutcome, ZkService

Caller = Literal["llm", "workflow"]
MAX_MODEL_EXECUTIONS = 6


class ToolDenied(Exception):
    """Authorization failed. Reported to the caller; the handler never ran."""


class ToolFailed(Exception):
    """The tool ran and could not do what was asked. The message is safe to show a model."""


class Binding(BaseModel):
    """Which escrow request the finding belongs to. Proofs commit to all four values."""

    onchain_id: int
    chain_id: int
    escrow: str
    claimant: str


@dataclass
class RunContext:
    state: AgentState
    private: PrivateBundle
    finding: FindingInput
    pact: Pact
    binding: Binding
    repo: RepoSnapshot
    workdir: Path
    zk: ZkService
    policy: DataPolicy
    provider: LLMProvider
    proof_mode: str = "auto"
    onchain: dict | None = None
    allowed_chains: set[int] | None = None
    escrows: list[str] | None = None
    onchain_vkey: str | None = None
    save: Callable[[], None] = lambda: None
    stage: str = ""
    secrets: set[str] = field(default_factory=set)
    remediation: RemediationEngine | None = None
    generated: ZkOutcome | None = None          # artifact awaiting verification
    last_execution: ZkOutcome | None = None
    model_executions: int = 0

    def request(self) -> ProofRequest | None:
        return ProofRequest.model_validate(self.private.request) if self.private.request else None

    def register_secrets(self) -> None:
        """Values that must never appear in a request to a model: taken from the private bundle,
        so they are known again after a restart."""
        scenario, artifact = self.private.scenario or {}, self.private.artifact or {}
        self.secrets.update(x for x in (
            scenario.get("salt"), artifact.get("proof"),
            *(t.get("data") for t in scenario.get("transactions") or [] if len(t.get("data") or "") > 10)) if x)

    def engine(self) -> RemediationEngine:
        if self.remediation is None:
            self.remediation = RemediationEngine(self.repo, self.pact, self.workdir, self.zk)
        return self.remediation

    def invariant(self, invariant_id: int) -> dict:
        s = self.pact.invariants[invariant_id]
        return {"id": invariant_id, "name": s.name, "selector": s.selector, "tier": s.tier,
                "tier_name": TIER_NAMES[s.tier]}


@dataclass
class Tool:
    name: str
    description: str
    input_model: type[BaseModel]
    output_model: type[BaseModel]
    handler: Callable[[RunContext, Any, str], BaseModel | dict]
    stages: frozenset[str]
    callers: frozenset[str] = frozenset({"llm", "workflow"})
    needs: str | None = None        # data-policy kind a model needs before it may call this at all
    terminal: bool = False

    def spec(self) -> ToolSpec:
        schema = inline_schema(self.input_model)
        schema.pop("title", None)
        schema.pop("description", None)
        return ToolSpec(name=self.name, description=self.description, parameters=schema)


class ToolResult(BaseModel):
    ok: bool
    output: dict | None = None
    error: str | None = None
    denied: bool = False


class ToolRegistry:
    def __init__(self, tools: list[Tool]):
        self.tools = {t.name: t for t in tools}

    def available(self, ctx: RunContext, caller: Caller = "llm") -> list[Tool]:
        return [t for t in self.tools.values() if caller in t.callers and ctx.stage in t.stages
                and (caller != "llm" or t.needs is None or ctx.policy.allows(t.needs))]

    def specs(self, ctx: RunContext) -> list[ToolSpec]:
        return [t.spec() for t in self.available(ctx, "llm")]

    def call(self, ctx: RunContext, name: str, raw: dict | BaseModel | None, caller: Caller) -> ToolResult:
        t0 = time.monotonic()
        tool = self.tools.get(name)
        try:
            if tool is None:
                raise ToolDenied(f"unknown tool {name!r}")
            if caller not in tool.callers:
                raise ToolDenied(f"{name} can only be called by the {'/'.join(sorted(tool.callers))}")
            if ctx.stage not in tool.stages:
                raise ToolDenied(f"{name} is not available in the {ctx.stage} stage")
            if caller == "llm" and tool.needs and not ctx.policy.allows(tool.needs):
                raise ToolDenied(ctx.policy.why_not(tool.needs))
            try:
                args = raw if isinstance(raw, tool.input_model) else tool.input_model.model_validate(raw or {})
            except ValidationError as e:
                raise ToolFailed(f"invalid input for {name}: {str(e)[:1200]}") from e
            events.emit("agent.tool_call", agent="finding-agent", name=name, caller=caller, stage=ctx.stage)
            out = tool.handler(ctx, args, caller)
            out = out if isinstance(out, tool.output_model) else tool.output_model.model_validate(out)
            result = ToolResult(ok=True, output=out.model_dump(mode="json"))
        except ToolDenied as e:
            result = ToolResult(ok=False, error=str(e), denied=True)
        except (ToolFailed, SC.ScenarioError, SourceError) as e:
            result = ToolResult(ok=False, error=str(e))
        except Exception as e:  # a tool bug must not take the run down; it is reported and reviewed
            result = ToolResult(ok=False, error=f"{name} failed unexpectedly: {type(e).__name__}: {e}"[:600])
        ctx.state.tool_calls.append({"tool": name, "caller": caller, "stage": ctx.stage, "ok": result.ok,
                                     "denied": result.denied, "error": (result.error or "")[:200] or None,
                                     "ms": int((time.monotonic() - t0) * 1000)})
        events.emit("agent.tool_result", agent="finding-agent", name=name, caller=caller, stage=ctx.stage,
                    is_error=not result.ok, excerpt=(result.error or "ok")[:200])
        return result


# --------------------------------------------------------------------------- schemas
class NoArgs(BaseModel):
    pass


class SourceIn(BaseModel):
    file: str = Field(description="A source file listed by get_repository_context, e.g. src/Vault.sol")


class RepoContextOut(BaseModel):
    repo: str
    commit: str | None
    setup_contract: str
    target_contract: str
    files: list[str]
    contracts: list[dict]
    source_readable: bool
    note: str = ""


class SourceOut(BaseModel):
    file: str
    lines: int
    source: str


class FindingOut(BaseModel):
    id: str
    title: str
    severity: str
    category: str
    affected: list[str]
    description: str | None = None
    impact: str | None = None
    exploit_scenario: str | None = None
    recommendation: str | None = None
    evidence: list[str] | None = None
    recorded_steps: dict | None = None
    withheld: list[str] = Field(default_factory=list)
    note: str = ""


class InvariantsOut(BaseModel):
    invariants: list[dict]
    target_functions: list[str]
    setup_functions: list[str]
    max_transactions: int
    attacker_budget_wei: str
    note: str


class AnalysisOut(BaseModel):
    accepted: bool
    notes: list[str] = Field(default_factory=list)


class ScenarioOut(BaseModel):
    prepared: bool
    transactions: int
    invariant: dict
    note: str


class ValidationOut(BaseModel):
    ok: bool
    issues: list[dict]


class ExecutionOut(BaseModel):
    status: str
    statement_holds: bool
    invariant_before: str | None = None
    invariant_after: str | None = None
    error_code: str | None = None
    steps: list[dict] | None = None      # per-step success, only where the data policy allows
    hint: str = ""


class ProveIn(BaseModel):
    mode: str = "auto"


class ProofOut(BaseModel):
    status: str
    mode: str
    cryptographic: bool = False
    demonstration: bool = False
    note: str = ""
    checks: list[dict] = Field(default_factory=list)


class PatchOut(BaseModel):
    applied: bool
    build_ok: bool
    files: list[str]
    build_output: str = ""


class TestWrittenOut(BaseModel):
    written: bool
    build_ok: bool
    path: str
    build_output: str = ""


class TestRunOut(BaseModel):
    fails_on_original: bool | None
    passes_on_fixed: bool | None
    existing_tests: dict | None = None
    detail: str = ""


class ReportOut(BaseModel):
    package: dict


# --------------------------------------------------------------------------- handlers
def _repo_context(ctx: RunContext, _a, caller: str) -> dict:
    readable = caller != "llm" or ctx.policy.allows(SOURCE)
    contracts = ctx.repo.outline()
    if not readable:   # function signatures are derived from the source; names of files and contracts are not
        contracts = [{k: c[k] for k in ("name", "kind", "file")} for c in contracts]
    return {"repo": ctx.repo.repo, "commit": ctx.repo.commit, "setup_contract": ctx.pact.setup_contract,
            "target_contract": ctx.pact.target_contract, "files": sorted(ctx.repo.files),
            "contracts": contracts, "source_readable": readable,
            "note": "" if readable else ctx.policy.why_not(SOURCE)}


def _contract_source(ctx: RunContext, a: SourceIn, _caller: str) -> dict:
    text = ctx.repo.files.get(a.file.lstrip("./"))
    if text is None:
        raise ToolFailed(f"{a.file} is not a source file of this repository; files: {sorted(ctx.repo.files)}")
    numbered = "\n".join(f"{i + 1:4d}  {line}" for i, line in enumerate(text.splitlines()))
    return {"file": a.file.lstrip("./"), "lines": text.count("\n") + 1, "source": numbered}


def _audit_finding(ctx: RunContext, _a, caller: str) -> dict:
    f = ctx.finding
    out: dict = {"id": f.id, "title": f.title, "severity": f.severity, "category": f.category, "affected": f.affected}
    detail = {"description": f.description, "impact": f.impact, "exploit_scenario": f.exploit_scenario,
              "recommendation": f.recommendation, "evidence": f.evidence,
              "recorded_steps": f.recorded_steps.model_dump() if f.recorded_steps else None}
    if caller != "llm" or ctx.policy.allows(EXPLOIT):
        return {**out, **detail}
    return {**out, "withheld": [k for k, v in detail.items() if v], "note": ctx.policy.why_not(EXPLOIT)}


def _invariants(ctx: RunContext, _a, caller: str) -> dict:
    pact = ctx.pact
    # The invariants and their tiers are public (they are registered on-chain and shown on the
    # request page). The contracts' callable functions are only needed to plan a scenario, so a
    # hosted model gets them only when it is allowed to see source or exploit detail.
    interface = caller != "llm" or ctx.policy.allows(SOURCE) or ctx.policy.allows(EXPLOIT)

    def callable_sigs(abi: list[dict]) -> list[str]:
        return sorted(f"{signature_of(f)}{' payable' if f.get('stateMutability') == 'payable' else ''}"
                      for f in abi if f.get("type") == "function" and f.get("stateMutability") not in ("view", "pure"))

    return {"invariants": pact.public()["invariants"],
            "target_functions": callable_sigs(pact.target_abi) if interface else [],
            "setup_functions": callable_sigs(pact.setup_abi) if interface else [],
            "max_transactions": pact.limits.max_transactions,
            "attacker_budget_wei": pact.attacker_budget,
            "note": "These are the only invariants. They were registered by the project before the audit; an "
                    "invariant holds when its function returns true. Tiers are fixed and cannot be changed."}


def _analyze(ctx: RunContext, a: FindingAnalysis, _caller: str) -> dict:
    notes = []
    n = len(ctx.pact.invariants)
    if a.recommended_invariant_id is not None and not 0 <= a.recommended_invariant_id < n:
        raise ToolFailed(f"recommended_invariant_id {a.recommended_invariant_id} is not a registered invariant "
                         f"(ids 0 to {n - 1}). Use null if no registered invariant fits.")
    known = {c["name"] for c in ctx.repo.outline()}
    unknown = [c for c in a.affected_contracts if c not in known]
    if unknown:
        notes.append(f"not contracts of this repository: {unknown}")
    ctx.state.analysis = a
    return {"accepted": True, "notes": notes}


def _prepare_scenario(ctx: RunContext, plan: SC.ScenarioPlan, caller: str) -> dict:
    mapped = ctx.state.invariant
    if mapped is not None and plan.invariant_id != mapped["id"]:
        raise ToolFailed(f"this finding was mapped to invariant {mapped['id']} ({mapped['name']}); the scenario "
                         "must target that invariant")
    scenario = SC.build(plan, ctx.pact)                       # the salt is drawn here, locally
    request = SC.request_for(ctx.pact, scenario, plan.invariant_id, onchain_id=ctx.binding.onchain_id,
                             chain_id=ctx.binding.chain_id, escrow=ctx.binding.escrow, claimant=ctx.binding.claimant)
    ctx.private.plan, ctx.private.scenario, ctx.private.request = plan, scenario.wire(), request.wire()
    ctx.secrets.update({scenario.salt, *(t.data for t in scenario.transactions if len(t.data) > 10)})
    ctx.last_execution = ctx.generated = None
    ctx.state.zk_status = ZkStatus.SCENARIO_PREPARED
    ctx.state.scenario = {"steps": len(plan.steps), "invariant_id": plan.invariant_id,
                          "source": "model" if caller == "llm" else "recorded steps",
                          "attempts": (ctx.state.scenario or {}).get("attempts", 0) + 1}
    return {"prepared": True, "transactions": len(scenario.transactions), "invariant": ctx.invariant(plan.invariant_id),
            "note": "Encoded and stored privately. Call validate_scenario, then execute_verification."}


def _validate(ctx: RunContext, _a, caller: str) -> dict:
    request = ctx.request()
    if request is None:
        raise ToolFailed("no scenario has been prepared yet")
    fresh = ctx.zk.prover.pact(request) if caller == "workflow" else None
    v = SC.validate(request, ctx.pact, fresh=fresh, onchain=ctx.onchain, allowed_chains=ctx.allowed_chains,
                    escrows=ctx.escrows)
    if caller == "workflow":
        ctx.state.validation = v.model_dump()
    return {"ok": v.ok, "issues": [i.model_dump() for i in v.issues]}


def _execute(ctx: RunContext, _a, caller: str) -> dict:
    request = ctx.request()
    if request is None:
        raise ToolFailed("no scenario has been prepared yet")
    if caller == "llm":
        ctx.model_executions += 1
        if ctx.model_executions > MAX_MODEL_EXECUTIONS:
            raise ToolFailed("execution budget for this finding is used up")
    v = SC.validate(request, ctx.pact, onchain=ctx.onchain, allowed_chains=ctx.allowed_chains, escrows=ctx.escrows)
    if not v.ok:
        raise ToolFailed("the scenario is not valid and was not executed: "
                         + "; ".join(i.message for i in v.errors)[:800])
    # A model's own attempts use the fast native engine; the workflow's run also executes the
    # guest program in the SP1 executor and requires both to agree.
    outcome = ctx.zk.execute(request, expected_target_code_hash=ctx.pact.target_code_hash,
                             engine="sp1" if caller == "workflow" else "native")
    ctx.last_execution = outcome
    if caller == "workflow":
        ctx.state.zk_status, ctx.state.zk = outcome.status, outcome.public_view()
        ctx.private.diagnostics = outcome.diagnostics
    passed = outcome.status == ZkStatus.EXECUTION_PASSED
    out = {"status": outcome.status.value, "statement_holds": passed, "invariant_before": outcome.invariant_before,
           "invariant_after": outcome.invariant_after, "error_code": (outcome.error or {}).get("code")}
    if caller != "llm" or ctx.policy.allows(EXPLOIT):
        out["steps"] = [{"step": i + 1, "succeeded": bool(t.get("success"))}
                        for i, t in enumerate((outcome.diagnostics or {}).get("transactions") or [])] or None
    if not passed:
        out["hint"] = {
            "E_INVARIANT_NOT_VIOLATED": "The invariant is still true after the scenario. The steps do not reach "
                                        "the faulty state: revise them.",
            "E_INVARIANT_NOT_INITIALLY_TRUE": "The invariant is already false before the scenario, so it cannot "
                                              "demonstrate anything.",
        }.get(out["error_code"] or "", (outcome.error or {}).get("message", "") or outcome.note)
    return out


def _prove(ctx: RunContext, a: ProveIn, _caller: str) -> dict:
    request = ctx.request()
    if request is None or ctx.state.zk_status != ZkStatus.EXECUTION_PASSED:
        raise ToolFailed("a proof is only generated after the workflow's own execution has passed")
    ctx.state.zk_status = ZkStatus.PROVING
    ctx.save()
    outcome = ctx.zk.prove(request, a.mode)
    ctx.generated = outcome
    if outcome.status == ZkStatus.PROOF_GENERATED:
        ctx.private.artifact, ctx.private.witness, ctx.private.metrics = outcome.artifact, outcome.witness, outcome.metrics
        ctx.secrets.add(str((outcome.artifact or {}).get("proof") or ""))
    # "Not produced" keeps the execution result; anything else is the prover's own status.
    ctx.state.zk_status = ZkStatus.EXECUTION_PASSED if outcome.mode == "none" else outcome.status
    ctx.state.zk = {**(ctx.state.zk or {}), **outcome.public_view(), "status": ctx.state.zk_status.value}
    return {"status": ctx.state.zk_status.value, "mode": outcome.mode, "demonstration": outcome.demonstration,
            "note": outcome.note}


def _verify(ctx: RunContext, _a, _caller: str) -> dict:
    request, generated = ctx.request(), ctx.generated
    if request is None or generated is None or generated.status != ZkStatus.PROOF_GENERATED:
        raise ToolFailed("there is no generated proof artifact to verify")
    outcome = ctx.zk.verify(request, generated, expected_target_code_hash=ctx.pact.target_code_hash,
                            onchain_vkey=ctx.onchain_vkey)
    ctx.state.zk_status, ctx.state.zk = outcome.status, outcome.public_view()
    return {"status": outcome.status.value, "mode": outcome.mode, "cryptographic": outcome.cryptographic,
            "demonstration": outcome.demonstration, "note": outcome.note,
            "checks": [c.model_dump() for c in outcome.checks]}


def _remediate(ctx: RunContext, a: RemediationProposal, _caller: str) -> dict:
    out = ctx.engine().apply(a)
    ctx.private.patch = [f.model_dump() for f in a.files]
    return out


def _regression_test(ctx: RunContext, a: RegressionTest, _caller: str) -> dict:
    out = ctx.engine().add_test(a)
    if out["written"]:
        ctx.private.regression_test = a.model_dump()
    return out


def _run_regression(ctx: RunContext, _a, _caller: str) -> dict:
    return ctx.engine().run_tests()


def _report(ctx: RunContext, _a, _caller: str) -> dict:
    from breachzero.aiagent.report import build_package

    return {"package": build_package(ctx)}


ANALYSIS, SCENARIO, REMEDIATION = "finding_analysis", "scenario_preparation", "remediation"
READ_STAGES = frozenset({"repository_understanding", ANALYSIS, "invariant_mapping", SCENARIO, REMEDIATION})


def default_registry() -> ToolRegistry:
    wf = frozenset({"workflow"})
    return ToolRegistry([
        Tool("get_repository_context", "List the repository's files, contracts and function signatures.",
             NoArgs, RepoContextOut, _repo_context, READ_STAGES),
        Tool("get_contract_source", "Read one source file with line numbers.", SourceIn, SourceOut,
             _contract_source, READ_STAGES, needs=SOURCE),
        Tool("get_audit_finding", "Read the finding under analysis.", NoArgs, FindingOut, _audit_finding, READ_STAGES),
        Tool("get_registered_invariants", "List the invariants the project registered before the audit, their "
             "reward tiers, and the functions a verification scenario may call.", NoArgs, InvariantsOut, _invariants,
             READ_STAGES),
        Tool("analyze_finding", "Submit the structured analysis of the finding. Call once, when done.",
             FindingAnalysis, AnalysisOut, _analyze, frozenset({ANALYSIS}), terminal=True),
        Tool("prepare_verification_scenario", "Turn a function-level plan into a verification scenario for the "
             "isolated local environment. Only functions of the registered contracts can be called.",
             SC.ScenarioPlan, ScenarioOut, _prepare_scenario, frozenset({SCENARIO, "scenario_validation"})),
        Tool("validate_scenario", "Check the prepared scenario against the registered pact.", NoArgs, ValidationOut,
             _validate, frozenset({SCENARIO, "scenario_validation"})),
        Tool("execute_verification", "Run the prepared scenario in the isolated EVM and report whether the "
             "registered invariant went from true to false. No proof is generated.", NoArgs, ExecutionOut, _execute,
             frozenset({SCENARIO, "zk_execution"})),
        Tool("generate_zk_proof", "Generate a proof artifact with bzprove.", ProveIn, ProofOut, _prove,
             frozenset({"zk_proving"}), callers=wf),
        Tool("verify_zk_proof", "Independently verify the generated proof artifact.", NoArgs, ProofOut, _verify,
             frozenset({"proof_verification"}), callers=wf),
        Tool("generate_remediation", "Propose a fix: full new contents of the source files to change. It is "
             "applied to an isolated working copy and compiled.", RemediationProposal, PatchOut, _remediate,
             frozenset({REMEDIATION}), needs=SOURCE),
        Tool("generate_regression_test", "Add a Foundry regression test under test/security/. It must assert the "
             "safe behaviour.", RegressionTest, TestWrittenOut, _regression_test, frozenset({REMEDIATION}),
             needs=SOURCE),
        Tool("run_regression_test", "Run the regression test on the original and on the fixed version, and the "
             "existing tests on the fixed version.", NoArgs, TestRunOut, _run_regression, frozenset({REMEDIATION})),
        Tool("prepare_report", "Assemble the structured finding package.", NoArgs, ReportOut, _report,
             frozenset({"report"}), callers=wf),
    ])
