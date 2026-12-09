"""Engagement state and the tool surface exposed to the AI agents.

All file and chain access by the agents goes through these handlers, which enforce:
* writes only inside the allowed workspace sub-directories for that agent,
* Solidity written by agents is scanned for sandbox-escaping cheatcodes,
* chain interaction only via the local sandbox (breachzero.sandbox.chain),
* the auditor cannot edit evidence from earlier iterations, and the remediator cannot
  edit any test (so a fix cannot be "achieved" by weakening the tests).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Literal

from pydantic import BaseModel, Field

from breachzero import events
from breachzero.agents.llm import AgentTool, ToolError
from breachzero.models import Category, Evidence, Finding, FindingStatus, Severity, ToolRun
from breachzero.policy import check_agent_solidity
from breachzero.sandbox.chain import SandboxChain
from breachzero.sandbox.workspace import VENDOR, Workspace
from breachzero.tools import foundry, fuzzers, mythril, slither


@dataclass
class ToolFinding:
    id: str
    tool: str
    severity: str
    title: str
    detail: dict
    triage: str | None = None  # true_positive | false_positive
    linked_finding: str | None = None
    justification: str | None = None


@dataclass
class Engagement:
    ws: Workspace
    iteration: int = 0
    chain: SandboxChain | None = None
    deployed: dict[str, str] = field(default_factory=dict)
    findings: dict[str, Finding] = field(default_factory=dict)
    tool_findings: dict[str, ToolFinding] = field(default_factory=dict)
    tool_runs: list[ToolRun] = field(default_factory=list)
    protected_tests: set[str] = field(default_factory=set)
    agent_summary: str | None = None
    coverage_notes: str | None = None
    agent_residual_risks: list[str] = field(default_factory=list)
    remediation: dict | None = None
    # Guard rules the audit agent proposed (breachzero.firewall.generate): candidates only, each with
    # the result of the check it got when it was proposed. The desk that runs that check is built on
    # first use.
    guard_proposals: list[dict] = field(default_factory=list)
    guard_desk: object | None = None

    def next_finding_id(self) -> str:
        return f"F-{len(self.findings) + 1:03d}"

    def open_findings(self) -> list[Finding]:
        return [f for f in self.findings.values()
                if f.status in {FindingStatus.CONFIRMED, FindingStatus.SUSPECTED, FindingStatus.UNREPRODUCED}]


# ------------------------------------------------------------------------- inputs
class NoArgs(BaseModel):
    pass


class ReadFileIn(BaseModel):
    path: str = Field(description="Workspace-relative path, e.g. src/Vault.sol or lib/openzeppelin-contracts/contracts/utils/ReentrancyGuard.sol")


class WriteTestIn(BaseModel):
    path: str = Field(description="Must be under test/security/ or test/fuzz/ and end with .sol")
    content: str = Field(description="Full Solidity source of the file")


class RunTestsIn(BaseModel):
    match_path: str | None = Field(None, description="Glob, e.g. test/security/* (default: all tests)")
    match_test: str | None = Field(None, description="Regex on test function names")
    against_deployment: bool = Field(False, description="Run with --fork-url pointing at the local sandbox chain where the target is deployed (addresses in test/Deployed.sol)")


class MythrilIn(BaseModel):
    contract: str = Field(description="Contract name, e.g. Vault")


class FuzzIn(BaseModel):
    harness_contract: str = Field(description="Name of the harness contract in test/fuzz/ with echidna_* boolean properties")
    budget: int = Field(60, ge=10, le=600, description="Seconds of fuzzing")


class CastIn(BaseModel):
    args: list[str] = Field(description="cast arguments, e.g. ['call', '<addr>', 'owner()(address)'] or ['send', '<addr>', 'deposit()', '--value', '1ether']. Allowed subcommands: call, send, balance, storage, code, receipt, tx, block-number, logs, estimate, nonce, rpc")
    role: Literal["deployer", "user", "attacker", "observer"] = Field("attacker", description="Which funded sandbox account signs `send`")


class RecordFindingIn(BaseModel):
    finding_id: str | None = Field(None, description="Set to update an existing finding; omit to create")
    title: str
    severity: Severity
    category: Category
    affected: list[str] = Field(description="Contract.function locations")
    description: str = Field(description="Root cause, precisely")
    impact: str = Field(description="What an attacker gains / what breaks, quantified where possible")
    exploit_scenario: str = Field("", description="Step-by-step transaction sequence")
    recommendation: str = ""
    regression_test_path: str | None = Field(None, description="test/security/... file containing the security regression test")
    regression_test_name: str | None = Field(None, description="Test function name, without parentheses")
    claim: Literal["demonstrated", "suspected", "false_positive"] = "demonstrated"
    false_positive_reason: str | None = None
    source_tools: list[str] = Field(default_factory=list, description="e.g. ['slither:reentrancy-eth', 'manual']")


class TriageIn(BaseModel):
    tool_finding_id: str = Field(description="e.g. SL-1 or MY-2")
    verdict: Literal["true_positive", "false_positive"]
    finding_id: str | None = Field(None, description="Linked finding id when true_positive")
    justification: str


class GuardCaptureIn(BaseModel):
    name: str = Field(description="Identifier the condition refers to, e.g. ownerBefore")
    expression: str = Field(description="Solidity expression evaluated BEFORE the call, e.g. owner or balances[msg.sender]")
    type: str = Field("uint256", description="Solidity value type of the expression: address, bool, uintN, intN or bytesN")


class ProposeGuardRuleIn(BaseModel):
    id: str = Field(description="Short lower-case ASCII id (letters, digits, . _ -; at most 31 characters), "
                                "e.g. fee-recipient-set. A violation reverts with InvariantViolated(id).")
    description: str = Field(description="The rule in one plain sentence")
    condition: str = Field(description="One Solidity boolean expression over the contract's state AFTER the call, "
                                       "written as inside the contract (state variables by name, msg.sender, "
                                       "address(this).balance, captured names). A guarded call reverts when it is false.")
    captures: list[GuardCaptureIn] = Field(default_factory=list, description="Values to read before the call and use in the condition")
    finding_id: str | None = Field(None, description="The finding this rule relates to, e.g. F-001")


class FinishAuditIn(BaseModel):
    summary: str = Field(description="What was tested and the outcome")
    coverage_notes: str = Field(description="Which functions/attack classes were exercised and how")
    residual_risks: list[str] = Field(default_factory=list, description="Risks that remain or were not testable")


class WriteSourceIn(BaseModel):
    path: str = Field(description="Must be under src/ and end with .sol")
    content: str = Field(description="Full new Solidity source of the file")


class ChangeItem(BaseModel):
    finding_id: str
    change: str
    rationale: str


class FinishRemediationIn(BaseModel):
    summary: str
    changes: list[ChangeItem]
    notes: str = Field("", description="Trade-offs, interface changes, anything reviewers must know")


# ------------------------------------------------------------------------- helpers
def _read(eng: Engagement, path: str) -> str:
    base = eng.ws.path.resolve()
    p = (eng.ws.path / path).resolve()
    if not (p.is_relative_to(base) or p.is_relative_to(VENDOR.resolve())):
        raise ToolError("path is outside the workspace")
    if not p.exists():
        raise ToolError(f"{path} does not exist")
    if p.is_dir():
        return "\n".join(sorted(str(x.relative_to(p)) for x in p.rglob("*.sol"))[:300])
    text = p.read_text(errors="replace")
    return "\n".join(f"{i + 1:4d}  {line}" for i, line in enumerate(text.splitlines()))


def _write_guarded(eng: Engagement, path: str, content: str, allowed_prefixes: tuple[str, ...]) -> str:
    norm = path.lstrip("./")
    if not norm.endswith(".sol") or not norm.startswith(allowed_prefixes):
        raise ToolError(f"writes are only allowed to {allowed_prefixes} (*.sol)")
    target = eng.ws.resolve(norm)
    problems = check_agent_solidity(content)
    if problems:
        raise ToolError("file rejected by sandbox policy: " + "; ".join(problems))
    target.parent.mkdir(parents=True, exist_ok=True)
    before = target.read_text().splitlines() if target.exists() else []
    target.write_text(content)
    if events.listening():
        import difflib
        ops = [l for l in difflib.unified_diff(before, content.splitlines(), lineterm="", n=0)
               if not l.startswith(("+++", "---", "@@"))]
        events.emit("file.written", path=norm, kind="source" if norm.startswith("src/") else "test",
                    lines=len(content.splitlines()), added=sum(l.startswith("+") for l in ops),
                    removed=sum(l.startswith("-") for l in ops), created=not before)
    tr, log = foundry.build(eng.ws.path)
    eng.tool_runs.append(tr)
    return f"wrote {norm} ({len(content)} bytes). Build: {tr.summary}" + ("" if tr.ok else "\n" + log[-3000:])


def verify_regression_test(eng: Engagement, path: str, name: str, version: int | None = None) -> tuple[str, str]:
    """Run one security regression test. Returns (state, detail): state in pass|fail|error.

    With `version`, the test runs against the immutable snapshot versions/v<version> of
    src/ in a scratch copy of the workspace (differential verification: a regression test
    should fail on the vulnerable version and pass on the fixed one).
    """
    root = eng.ws.path
    if version is not None:
        root = _snapshot_workspace(eng, version)
    tr, outcomes, log = foundry.test(root, match_path=path, match_test=f"^{name}\\b")
    eng.tool_runs.append(tr)
    match = [o for o in outcomes if o.name.split("(")[0] == name]
    if not match:
        return "error", f"test {name} in {path} did not run: {tr.summary}\n{log[-2000:]}"
    o = match[0]
    return ("pass" if o.passed else "fail"), o.reason or ("passed" if o.passed else "failed")


def _snapshot_workspace(eng: Engagement, version: int):
    """Scratch workspace = current tests + libs + foundry.toml, with src/ from versions/v<version>."""
    import shutil

    snap = eng.ws.versions / f"v{version}"
    if not snap.exists():
        raise ToolError(f"no snapshot for version v{version}")
    dest = eng.ws.run_dir / "verify" / f"v{version}"
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    shutil.copy2(eng.ws.path / "foundry.toml", dest / "foundry.toml")
    shutil.copytree(eng.ws.path / "test", dest / "test")
    shutil.copytree(snap, dest / "src")
    (dest / "lib").mkdir()
    for lib in (eng.ws.path / "lib").iterdir():
        (dest / "lib" / lib.name).symlink_to(lib.resolve(), target_is_directory=True)
    return dest


def apply_regression_result(eng: Engagement, f: Finding, path: str, name: str) -> dict:
    """Verify a finding's regression test and set its status from the evidence."""
    state, detail = verify_regression_test(eng, path, name)
    f.regression_test, f.regression_test_name = path.lstrip("./"), name
    if state == "fail":
        f.status = FindingStatus.CONFIRMED
        f.evidence.append(Evidence(kind="poc_test", description="Security regression test fails on the "
                                   f"audited version (v{eng.iteration}), demonstrating the issue.",
                                   test_path=f.regression_test, test_name=name, output_excerpt=detail[:1500]))
        eng.protected_tests.add(f.regression_test)
        return {"finding_id": f.id, "status": "confirmed", "harness_output": detail[:1500]}
    if state == "pass" and eng.iteration > 0:
        # Already fixed in the current version? Check the version where it was found.
        old_state, old_detail = verify_regression_test(eng, path, name, version=f.found_in_iteration)
        if old_state == "fail":
            f.status, f.resolved_in_iteration = FindingStatus.RESOLVED, eng.iteration
            f.evidence.append(Evidence(kind="poc_test", description=f"Regression test fails on v{f.found_in_iteration} "
                                       f"(issue present) and passes on v{eng.iteration} (fixed).",
                                       test_path=f.regression_test, test_name=name, output_excerpt=old_detail[:1500]))
            eng.protected_tests.add(f.regression_test)
            return {"finding_id": f.id, "status": "resolved",
                    "detail": f"fails on v{f.found_in_iteration}, passes on v{eng.iteration}"}
    f.status = FindingStatus.UNREPRODUCED
    hint = ("The test PASSED on the vulnerable version, so it does not demonstrate the issue. "
            "Regression tests must assert the safe/expected behaviour (so they fail while the bug exists)."
            if state == "pass" else "The test could not be run.")
    return {"finding_id": f.id, "status": "unreproduced", "detail": detail[:2000], "hint": hint}


# ------------------------------------------------------------------------- tool sets
def common_tools(eng: Engagement) -> list[AgentTool]:
    return [
        AgentTool("list_workspace", "List files in the sandbox Foundry workspace.", NoArgs,
                  lambda a: eng.ws.tree()),
        AgentTool("read_file", "Read a file (with line numbers) from the workspace or vendored libraries.",
                  ReadFileIn, lambda a: _read(eng, a.path)),
    ]


def run_tests_tool(eng: Engagement) -> AgentTool:
    def handler(a: RunTestsIn):
        fork = eng.chain.url if (a.against_deployment and eng.chain) else None
        tr, outcomes, log = foundry.test(eng.ws.path, match_path=a.match_path, match_test=a.match_test,
                                         fork_url=fork)
        eng.tool_runs.append(tr)
        return f"{tr.summary}\n{log}"
    return AgentTool("run_forge_tests", "Run Foundry tests (unit, fuzz, invariant, security) in the sandbox.",
                     RunTestsIn, handler)


def slither_tool(eng: Engagement) -> AgentTool:
    def handler(_):
        tr, fs = slither.analyze(eng.ws.path)
        eng.tool_runs.append(tr)
        return {"summary": tr.summary, "findings": fs[:40]}
    return AgentTool("run_slither", "Run Slither static analysis on the workspace sources.", NoArgs, handler)


def audit_tools(eng: Engagement) -> list[AgentTool]:
    def write_test(a: WriteTestIn):
        norm = a.path.lstrip("./")
        if norm in eng.protected_tests:
            raise ToolError(f"{norm} is evidence for an earlier finding and is immutable; write a new file instead")
        return _write_guarded(eng, a.path, a.content, ("test/security/", "test/fuzz/"))

    def run_myth(a: MythrilIn):
        tr, issues = mythril.analyze(eng.ws.path, a.contract)
        eng.tool_runs.append(tr)
        return {"summary": tr.summary, "issues": issues}

    def run_echidna(a: FuzzIn):
        tr, res = fuzzers.echidna(eng.ws.path, a.harness_contract, timeout_s=a.budget)
        eng.tool_runs.append(tr)
        return {"summary": tr.summary, **res}

    def run_medusa(a: FuzzIn):
        tr, res = fuzzers.medusa(eng.ws.path, a.harness_contract, timeout_s=a.budget)
        eng.tool_runs.append(tr)
        return {"summary": tr.summary, **res}

    def cast(a: CastIn):
        if eng.chain is None:
            raise ToolError("no sandbox chain is running")
        out = eng.chain.cast(a.args, role=a.role, workspace=eng.ws.path)
        events.emit("sandbox.tx", kind=a.args[0], role=a.role if a.args[0] == "send" else None,
                    args=[str(x)[:80] for x in a.args[1:5]], output=out[:300])
        return out

    def record(a: RecordFindingIn):
        if a.finding_id and a.finding_id in eng.findings:
            f = eng.findings[a.finding_id]
            for k in ("title", "severity", "category", "affected", "description", "impact",
                      "exploit_scenario", "recommendation", "source_tools"):
                setattr(f, k, getattr(a, k))
        else:
            f = Finding(id=eng.next_finding_id(), title=a.title, severity=a.severity, category=a.category,
                        affected=a.affected, description=a.description, impact=a.impact,
                        exploit_scenario=a.exploit_scenario, recommendation=a.recommendation,
                        found_in_iteration=eng.iteration, source_tools=a.source_tools)
            eng.findings[f.id] = f

        if a.claim == "false_positive":
            f.status = FindingStatus.FALSE_POSITIVE
            f.false_positive_reason = a.false_positive_reason or "no reason given"
            events.emit("finding", finding=f.model_dump(mode="json"))
            return {"finding_id": f.id, "status": f.status.value}
        if a.claim == "suspected" or not (a.regression_test_path and a.regression_test_name):
            f.status = FindingStatus.SUSPECTED
            events.emit("finding", finding=f.model_dump(mode="json"))
            return {"finding_id": f.id, "status": f.status.value,
                    "note": "Recorded as SUSPECTED. Provide a security regression test to confirm it."}

        # Independent verification by the harness: the regression test asserts the SAFE
        # behaviour, so on the vulnerable version it must FAIL.
        events.emit("finding.claimed", id=f.id, title=f.title, severity=f.severity.value,
                    category=f.category.value, test=f"{a.regression_test_path}::{a.regression_test_name}")
        res = apply_regression_result(eng, f, a.regression_test_path, a.regression_test_name)
        events.emit("finding", finding=f.model_dump(mode="json"), verified=True)
        return res

    def triage(a: TriageIn):
        tf = eng.tool_findings.get(a.tool_finding_id)
        if tf is None:
            raise ToolError(f"unknown tool finding {a.tool_finding_id}; known: {sorted(eng.tool_findings)}")
        if a.verdict == "true_positive" and a.finding_id and a.finding_id not in eng.findings:
            raise ToolError(f"finding {a.finding_id} does not exist; record it first")
        tf.triage, tf.linked_finding, tf.justification = a.verdict, a.finding_id, a.justification
        events.emit("triage", tool_finding_id=tf.id, tool=tf.tool, title=tf.title, verdict=a.verdict,
                    finding_id=a.finding_id)
        return {"tool_finding": tf.id, "triage": tf.triage,
                "untriaged_remaining": [t.id for t in eng.tool_findings.values() if t.triage is None]}

    def propose_guard_rule(a: ProposeGuardRuleIn):
        # Imported here: the firewall package is only needed when a rule is actually proposed.
        from breachzero.firewall.generate import propose_rule

        if a.finding_id and a.finding_id not in eng.findings:
            raise ToolError(f"finding {a.finding_id} does not exist; record it first")
        return propose_rule(eng, a.model_dump())

    def finish(a: FinishAuditIn):
        eng.agent_summary, eng.coverage_notes = a.summary, a.coverage_notes
        eng.agent_residual_risks = a.residual_risks
        return "audit submitted"

    return [
        *common_tools(eng),
        slither_tool(eng),
        AgentTool("run_mythril", "Run Mythril symbolic execution on a compiled contract.", MythrilIn, run_myth),
        AgentTool("write_test", "Create a Solidity test/harness file under test/security/ or test/fuzz/. "
                  "The file is policy-checked and the project is rebuilt.", WriteTestIn, write_test),
        run_tests_tool(eng),
        AgentTool("run_echidna", "Run an Echidna property-fuzzing campaign on a harness contract.", FuzzIn, run_echidna),
        AgentTool("run_medusa", "Run a Medusa property-fuzzing campaign on a harness contract.", FuzzIn, run_medusa),
        AgentTool("sandbox_cast", "Interact with the target deployed on the local sandbox chain via cast "
                  "(read state, send transactions from funded sandbox accounts).", CastIn, cast),
        AgentTool("record_finding", "Record or update a finding. With a regression test the harness re-runs "
                  "it independently to confirm the issue.", RecordFindingIn, record),
        AgentTool("triage_tool_finding", "Mark an automated tool finding as true or false positive.", TriageIn, triage),
        AgentTool("propose_guard_rule", "Propose an invariant for the on-chain guard that BreachZero generates from "
                  "this audit: a condition that must hold after every guarded call. It is policy-checked, compiled "
                  "into a guarded copy of the original contract and run against the intended-behaviour tests; a "
                  "rule that does not compile or breaks them is rejected with the reason. You can only add "
                  "candidates.", ProposeGuardRuleIn, propose_guard_rule),
        AgentTool("finish_audit", "Submit the audit when done.", FinishAuditIn, finish, terminal=True),
    ]


def remediation_tools(eng: Engagement) -> list[AgentTool]:
    def write_source(a: WriteSourceIn):
        return _write_guarded(eng, a.path, a.content, ("src/",))

    def finish(a: FinishRemediationIn):
        eng.remediation = a.model_dump()
        return "remediation submitted"

    return [
        *common_tools(eng),
        AgentTool("write_source", "Replace a contract source file under src/ with a corrected version. "
                  "The project is rebuilt after writing.", WriteSourceIn, write_source),
        run_tests_tool(eng),
        slither_tool(eng),
        AgentTool("finish_remediation", "Submit the remediation when the fixes are in place.",
                  FinishRemediationIn, finish, terminal=True),
    ]


def findings_brief(eng: Engagement) -> str:
    out = []
    for f in eng.findings.values():
        out.append(json.dumps({
            "id": f.id, "title": f.title, "severity": f.severity.value, "status": f.status.value,
            "category": f.category.value, "affected": f.affected, "description": f.description,
            "impact": f.impact, "exploit_scenario": f.exploit_scenario, "recommendation": f.recommendation,
            "regression_test": f"{f.regression_test}::{f.regression_test_name}" if f.regression_test else None,
            "evidence": [e.output_excerpt for e in f.evidence if e.output_excerpt][:1],
            "false_positive_reason": f.false_positive_reason,
        }, indent=1))
    return "\n".join(out) or "(no findings)"
