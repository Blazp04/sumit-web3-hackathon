"""Audit -> evidence -> remediate -> redeploy -> retest loop with explicit acceptance criteria."""

from __future__ import annotations

import datetime as _dt
import difflib
import json
import re
import uuid
from dataclasses import dataclass, field
from pathlib import Path

import yaml
from rich.console import Console
from rich.rule import Rule

from breachzero import events
from breachzero.agents import prompts
from breachzero.agents.llm import Agent, LLMClient
from breachzero.agents.toolbox import (Engagement, ToolFinding, audit_tools, findings_brief,
                                  remediation_tools)
from breachzero.models import (AuditReport, CriterionResult, Evidence, FindingStatus, IterationRecord,
                          Severity, TestOutcome, utcnow)
from breachzero.sandbox.chain import SandboxChain
from breachzero.sandbox.workspace import ROOT, Workspace
from breachzero.tools import foundry, fuzzers, mythril, slither
from breachzero.tools.base import which

console = Console()

DEFAULT_ACCEPTANCE = {
    "max_iterations": 3,
    "block_on_severity": "low",          # open findings at/above this severity block acceptance
    "untriaged_tool_impacts": ["High", "Medium"],
    "require_functional_tests": True,
    "require_reaudit": True,              # a fresh AI re-audit of the final version must find nothing new
    "fuzzing": {"echidna": True, "medusa": True, "budget_seconds": 60},
    "mythril": {"enabled": True, "timeout_seconds": 120},
    # After the audit: generate the firewall guard spec and replay the exploit tests against the
    # guarded original. It never changes the audit result; switch it off to skip the phase.
    "guard": {"enabled": True},
}


@dataclass
class DeploySpec:
    contract_id: str            # src/File.sol:Name
    constructor_args: list[str] = field(default_factory=list)
    value: str | None = None

    @property
    def name(self) -> str:
        return self.contract_id.split(":")[-1]


@dataclass
class AuditConfig:
    contracts: list[Path]
    functional_tests: list[Path] = field(default_factory=list)
    deploy: list[DeploySpec] = field(default_factory=list)
    use_ai: bool = True
    model: str = "claude-opus-5-5"
    effort: str = "high"
    audit_turns: int = 45
    fix_turns: int = 30
    acceptance: dict = field(default_factory=lambda: json.loads(json.dumps(DEFAULT_ACCEPTANCE)))
    runs_dir: Path = ROOT / "runs"
    llm_client: LLMClient | None = None   # injectable (tests, scripted playbooks)
    agent_label: str | None = None        # how the agents are described in events/reports

    @staticmethod
    def load_acceptance(path: Path | None) -> dict:
        acc = json.loads(json.dumps(DEFAULT_ACCEPTANCE))
        if path:
            user = yaml.safe_load(Path(path).read_text()) or {}
            for k, v in user.items():
                if isinstance(v, dict) and isinstance(acc.get(k), dict):
                    acc[k].update(v)
                else:
                    acc[k] = v
        return acc


def _sev(s: str) -> Severity:
    return Severity(s)


class AuditPipeline:
    def __init__(self, cfg: AuditConfig):
        self.cfg = cfg
        stamp = _dt.datetime.now().strftime("%Y%m%d-%H%M%S")
        self.run_id = f"{stamp}-{uuid.uuid4().hex[:6]}"
        self.run_dir = cfg.runs_dir / self.run_id
        self.ws = Workspace.create(self.run_dir, cfg.contracts, cfg.functional_tests)
        self.eng = Engagement(ws=self.ws)
        self.report = AuditReport(run_id=self.run_id, target=", ".join(p.name for p in cfg.contracts),
                                  contract_names=[], started_at=utcnow())
        self.report.tools_available = {t: which(t) is not None for t in
                                       ("forge", "anvil", "slither", "myth", "echidna", "medusa")}
        self.usage: dict[str, int] = {}

    # ------------------------------------------------------------------ helpers
    def _agent(self, name: str, system: str, tools, turns: int) -> Agent:
        return Agent(name, system, tools, client=self.cfg.llm_client, model=self.cfg.model,
                     effort=self.cfg.effort, max_turns=turns, label=self.cfg.agent_label,
                     transcript=self.ws.transcripts / f"{name}-iter{self.eng.iteration}.jsonl")

    def _phase(self, name: str, status: str, **data) -> None:
        events.emit("phase", iteration=self.eng.iteration, phase=name, status=status, **data)

    def _emit_tests(self, outcomes: list[TestOutcome], stage: str) -> None:
        events.emit("tests", iteration=self.eng.iteration, stage=stage,
                    passed=sum(o.passed for o in outcomes), total=len(outcomes),
                    items=[{"name": o.name, "path": o.path, "passed": o.passed} for o in outcomes])

    def _add_usage(self, res) -> None:
        for k, v in res.usage.items():
            self.usage[k] = self.usage.get(k, 0) + v

    def _deploy_specs(self) -> list[DeploySpec]:
        if self.cfg.deploy:
            return self.cfg.deploy
        specs = []
        for src in self.ws.source_files():
            art_dir = self.ws.path / "out" / src.name
            for art in sorted(art_dir.glob("*.json")):
                data = json.loads(art.read_text())
                bytecode = (data.get("bytecode") or {}).get("object", "0x")
                ctor = next((x for x in data.get("abi", []) if x.get("type") == "constructor"), None)
                if bytecode in ("", "0x") or (ctor and ctor.get("inputs")):
                    continue
                specs.append(DeploySpec(f"src/{src.name}:{art.stem}"))
        return specs

    def _harnesses(self) -> list[str]:
        names = []
        for f in self.ws.tests("fuzz"):
            text = f.read_text()
            if "echidna_" in text:
                names += re.findall(r"contract\s+(\w+)", text)[-1:]
        return names

    def _run_tests(self, rec: IterationRecord) -> list[TestOutcome]:
        tr, outcomes, _ = foundry.test(self.ws.path)
        rec.tool_runs.append(tr)
        rec.test_outcomes = outcomes
        return outcomes

    def _register_tool_findings(self, rec: IterationRecord) -> None:
        """Run Slither/Mythril and register High/Medium results that need triage."""
        acc = self.cfg.acceptance
        tr, sl = slither.analyze(self.ws.path)
        rec.tool_runs.append(tr)
        previous = {(tf.tool, tf.title, json.dumps(tf.detail.get("locations", [])[:1])): tf
                    for tf in self.eng.tool_findings.values()}
        current: dict[str, ToolFinding] = {}
        for i, f in enumerate(sl, 1):
            key = ("slither", f["check"], json.dumps(f["locations"][:1]))
            sev = f["impact"]
            if key in previous:
                tf = previous[key]
            else:
                tf = ToolFinding(id=f"SL{self.eng.iteration}-{i}", tool="slither", severity=sev,
                                 title=f["check"], detail=f)
            current[tf.id] = tf
        if acc["mythril"]["enabled"]:
            for spec in self._deploy_specs():
                tr, issues = mythril.analyze(self.ws.path, spec.name, timeout_s=acc["mythril"]["timeout_seconds"])
                rec.tool_runs.append(tr)
                for j, iss in enumerate(issues, 1):
                    sev = {"High": "High", "Medium": "Medium"}.get(iss.get("severity"), "Low")
                    key = ("mythril", iss.get("title"), json.dumps([iss.get("function")]))
                    tf = previous.get(key) or ToolFinding(
                        id=f"MY{self.eng.iteration}-{j}", tool="mythril", severity=sev,
                        title=iss.get("title") or "issue", detail={**iss, "locations": [iss.get("function")]})
                    current[tf.id] = tf
        self.eng.tool_findings = current
        events.emit("tool_findings", iteration=self.eng.iteration, items=[
            {"id": t.id, "tool": t.tool, "severity": t.severity, "title": t.title, "triage": t.triage,
             "linked_finding": t.linked_finding} for t in current.values()])

    def _update_statuses(self, outcomes: list[TestOutcome]) -> None:
        by_name = {(o.path, o.name.split("(")[0]): o for o in outcomes}
        for f in self.eng.findings.values():
            if not f.regression_test or f.status not in {FindingStatus.CONFIRMED, FindingStatus.RESOLVED}:
                continue
            o = by_name.get((f.regression_test, f.regression_test_name))
            if o is None:
                continue
            if o.passed and f.status == FindingStatus.CONFIRMED:
                f.status, f.resolved_in_iteration = FindingStatus.RESOLVED, self.eng.iteration
                f.evidence.append(Evidence(
                    kind="poc_test", test_path=f.regression_test, test_name=f.regression_test_name,
                    description=f"Same regression test passes on remediated version v{self.eng.iteration} "
                                "(re-deployed and re-tested in a fresh sandbox)."))
                events.emit("finding", finding=f.model_dump(mode="json"), verified=True)
            elif not o.passed and f.status == FindingStatus.RESOLVED:
                f.status, f.resolved_in_iteration = FindingStatus.CONFIRMED, None  # regression
                events.emit("finding", finding=f.model_dump(mode="json"), verified=True)

    # ------------------------------------------------------------------ criteria
    def _evaluate(self, rec: IterationRecord, built: bool, deployed_ok: bool, reaudit_done: bool,
                  fuzz: dict[str, dict]) -> list[CriterionResult]:
        acc = self.cfg.acceptance
        outs = rec.test_outcomes
        func = [o for o in outs if o.path.startswith("test/functional/")]
        sec = [o for o in outs if o.path.startswith("test/security/")]
        inv = [o for o in outs if o.path.startswith("test/fuzz/")]
        block = _sev(acc["block_on_severity"]).rank
        open_blocking = [f for f in self.eng.open_findings() if f.severity.rank >= block]
        untriaged = [t for t in self.eng.tool_findings.values()
                     if t.severity in acc["untriaged_tool_impacts"] and t.triage is None]
        crit = [
            CriterionResult(name="compiles", description="All sources compile", passed=built),
            CriterionResult(name="deploys", description="Contracts deploy to the sandbox chain",
                            passed=deployed_ok),
            CriterionResult(
                name="functional_tests", description="Intended-behaviour tests pass",
                passed=bool(func) and all(o.passed for o in func) if acc["require_functional_tests"]
                else all(o.passed for o in func),
                detail=f"{sum(o.passed for o in func)}/{len(func)} passed" if func else "no functional tests supplied",
                required=acc["require_functional_tests"] or bool(func)),
            CriterionResult(
                name="security_regression_tests", description="Every security regression test passes",
                passed=all(o.passed for o in sec),
                detail=f"{sum(o.passed for o in sec)}/{len(sec)} passed; failing: "
                       + ", ".join(o.name for o in sec if not o.passed)[:300]),
            CriterionResult(
                name="invariants_and_fuzzing",
                description="At least one property/invariant campaign ran and found no violation",
                passed=bool(inv or fuzz) and all(o.passed for o in inv)
                       and not any(r.get("failed") for r in fuzz.values()),
                detail="; ".join(f"{k}: {v.get('summary', '')}" for k, v in fuzz.items()) or
                       ("forge invariant tests only" if inv else "no harnesses written"),
                required=True),
            CriterionResult(
                name="no_open_findings", description=f"No unresolved findings at severity >= {acc['block_on_severity']}",
                passed=not open_blocking,
                detail=", ".join(f"{f.id} ({f.severity.value}, {f.status.value})" for f in open_blocking)),
            CriterionResult(
                name="tool_findings_triaged", description="All High/Medium tool findings triaged",
                passed=not untriaged, detail=", ".join(t.id for t in untriaged)),
        ]
        if acc["require_reaudit"]:
            crit.append(CriterionResult(
                name="independent_reaudit",
                description=(f"A fresh audit pass ({self.cfg.agent_label}) on this exact version recorded no "
                             "new open findings" if self.cfg.agent_label else
                             "A fresh AI audit pass on this exact version recorded no new open findings"),
                passed=reaudit_done and self.cfg.use_ai,
                detail="AI disabled" if not self.cfg.use_ai else ("done" if reaudit_done else "not completed")))
        return crit

    # ------------------------------------------------------------------ main loop
    def run(self) -> AuditReport:
        acc = self.cfg.acceptance
        max_iter = int(acc["max_iterations"])
        console.print(Rule(f"BreachZero audit {self.run_id}"))
        console.print(f"workspace: {self.ws.path}")
        events.emit("run.started", run_id=self.run_id, target=self.report.target,
                    contracts=[p.name for p in self.cfg.contracts], use_ai=self.cfg.use_ai,
                    agent=self.cfg.agent_label or (self.cfg.model if self.cfg.use_ai else None),
                    max_iterations=max_iter, acceptance=acc, tools=self.report.tools_available)

        while True:
            it = self.eng.iteration
            console.print(Rule(f"Iteration {it}"))
            rec = IterationRecord(iteration=it, contract_sha256=self.ws.src_digest())
            self.ws.snapshot(it)
            events.emit("iteration.started", iteration=it, sha=rec.contract_sha256,
                        sources=[p.name for p in self.ws.source_files()])

            self._phase("build", "started")
            tr, build_log = foundry.build(self.ws.path)
            rec.tool_runs.append(tr)
            built = tr.ok
            console.print(f"build: {tr.summary}")
            self._phase("build", "done" if built else "failed", detail=tr.summary)
            deployed_ok, reaudit_done, fuzz = False, False, {}

            chain = SandboxChain()
            try:
                if built:
                    self._phase("deploy", "started")
                    chain.start()
                    events.emit("sandbox.started", iteration=it, url=chain.url, chain_id=chain.chain_id)
                    self.eng.chain = chain
                    self.eng.deployed = {}
                    for spec in self._deploy_specs():
                        d = chain.deploy(self.ws.path, spec.contract_id, spec.constructor_args, spec.value)
                        if d["ok"]:
                            self.eng.deployed[spec.name] = d["address"]
                    deployed_ok = bool(self.eng.deployed)
                    rec.deployed_address = json.dumps(self.eng.deployed)
                    console.print(f"sandbox deploy ({chain.url}): {self.eng.deployed or 'FAILED'}")
                    if deployed_ok:
                        self.ws.write_deployed_helper(self.eng.deployed)
                    self.report.contract_names = sorted(set(self.report.contract_names) | set(self.eng.deployed))
                    events.emit("sandbox.deployed", iteration=it, deployed=self.eng.deployed)
                    self._phase("deploy", "done" if deployed_ok else "failed",
                                detail=", ".join(self.eng.deployed) or "deployment failed")

                    self._phase("baseline", "started")
                    self._register_tool_findings(rec)
                    outcomes = self._run_tests(rec)
                    self._emit_tests(outcomes, "baseline")
                    self._update_statuses(outcomes)
                    console.print(f"automated tests: {sum(o.passed for o in outcomes)}/{len(outcomes)} passed; "
                                  f"tool findings: {len(self.eng.tool_findings)}")
                    self._phase("baseline", "done",
                                detail=f"{sum(o.passed for o in outcomes)}/{len(outcomes)} tests passed, "
                                       f"{len(self.eng.tool_findings)} tool results")

                    if self.cfg.use_ai:
                        self._phase("audit", "started")
                        reaudit_done = self._ai_audit(it, rec, build_log)
                        self._phase("audit", "done" if reaudit_done else "failed",
                                    detail=(self.eng.agent_summary or "")[:240])
                    # Final verification for this iteration: rerun everything, incl. new tests.
                    self._phase("verify", "started")
                    outcomes = self._run_tests(rec)
                    self._emit_tests(outcomes, "verify")
                    self._update_statuses(outcomes)
                    fuzz = self._run_fuzzers(rec)
                    self._phase("verify", "done",
                                detail=f"{sum(o.passed for o in outcomes)}/{len(outcomes)} tests passed")
            finally:
                chain.stop()
                self.eng.chain = None
                events.emit("sandbox.stopped", iteration=it)

            new_open = [f for f in self.eng.open_findings() if f.found_in_iteration == it]
            # The re-audit criterion only counts if the agent found nothing new on this version.
            reaudit_clean = reaudit_done and not new_open
            rec.criteria = self._evaluate(rec, built, deployed_ok, reaudit_clean, fuzz)
            rec.findings = sorted(self.eng.findings)
            rec.agent_summary = self.eng.agent_summary
            rec.tool_runs.extend(self.eng.tool_runs)
            self.eng.tool_runs = []
            self.report.iterations.append(rec)
            self._print_criteria(rec)

            accepted = all(c.passed for c in rec.criteria if c.required)
            events.emit("criteria", iteration=it, accepted=accepted,
                        items=[c.model_dump(mode="json") for c in rec.criteria])
            if accepted or it >= max_iter or not self.cfg.use_ai or not built and it == 0:
                self.report.accepted = accepted
                break
            if not self.eng.open_findings() and not any(not c.passed for c in rec.criteria
                                                        if c.name in {"security_regression_tests", "functional_tests"}):
                # Nothing for the remediator to fix; acceptance failed for other reasons.
                self.report.accepted = False
                break
            self._phase("remediate", "started")
            self._remediate(it, rec)
            self._phase("remediate", "done", detail=(rec.remediation_summary or "")[:240])
            self.eng.iteration += 1

        self._guard()
        return self._finalize()

    def _guard(self) -> None:
        """Firewall layer 1: guard spec plus the replay of the audit's exploit tests against the guarded original.

        Needs no model and no chain, so it runs in every mode. It can only add to the report: whatever
        goes wrong here becomes a limitation line and the audit result stays as it is.
        """
        enabled = (self.cfg.acceptance.get("guard") or {}).get("enabled", True)
        if enabled:
            self._phase("guard", "started")
        mode = "tools" if not self.cfg.use_ai else ("scripted" if self.cfg.agent_label else "ai")
        try:
            from breachzero.firewall import generate as guardgen

            if not enabled:
                guardgen.discard_scratch(self.run_dir)     # rules the agent proposed were still checked somewhere
                return
            spec = guardgen.generate_guard(run_dir=self.run_dir, ws=self.ws, run_id=self.run_id, mode=mode,
                                           findings=list(self.eng.findings.values()), rules=self.eng.guard_proposals,
                                           prefer=[p.stem for p in self.cfg.contracts])
        except Exception as e:  # the guard phase must never fail an audit
            if not enabled:
                return
            error = f"{type(e).__name__}: {e}"[:400]
            self.report.limitations.append(f"Firewall guard: the guard spec could not be generated ({error}).")
            events.emit("guard.spec", iteration=self.eng.iteration, spec=None, error=error)
            self._phase("guard", "failed", detail=error[:240])
            return
        self.report.guard = spec.to_dict()
        if spec.status != "generated":
            self.report.limitations.append(
                f"Firewall guard: {'the contract was not instrumented' if spec.status == 'refused' else 'the replay did not run'}"
                f" ({spec.reason}). No exploit test was replayed against a guarded contract.")
        events.emit("guard.spec", iteration=self.eng.iteration, spec=self.report.guard,
                    error=None if spec.status == "generated" else spec.reason)
        detail = spec.measurement.summary if spec.measurement else f"{spec.status}: {spec.reason}"
        console.print(f"firewall guard: {detail}")
        self._phase("guard", "done" if spec.status == "generated" else "failed", detail=detail[:240])

    def _ai_audit(self, it: int, rec: IterationRecord, build_log: str) -> bool:
        tf = [t for t in self.eng.tool_findings.values() if t.severity in ("High", "Medium")]
        low = [t for t in self.eng.tool_findings.values() if t.severity not in ("High", "Medium")]
        fmt = lambda xs: "\n".join(json.dumps({"id": t.id, "tool": t.tool, "impact": t.severity,
                                               "check": t.title, **{k: t.detail.get(k) for k in
                                               ("description", "locations", "swc", "function")
                                               if t.detail.get(k)}}) for t in xs) or "(none)"
        tests = "\n".join(f"[{'PASS' if o.passed else 'FAIL'}] {o.path}::{o.name} {o.reason[:200]}"
                          for o in rec.test_outcomes) or "(none)"
        if it == 0:
            task = prompts.AUDITOR_TASK_INITIAL.format(
                iteration=it, contracts=", ".join(p.name for p in self.cfg.contracts),
                deployed=json.dumps(self.eng.deployed), tree=self.ws.tree(), functional=tests,
                tool_findings=fmt(tf), low_findings=fmt(low[:25]))
        else:
            task = prompts.AUDITOR_TASK_REAUDIT.format(
                iteration=it, deployed=json.dumps(self.eng.deployed), diff=self._diff(it - 1, it)[:20000],
                remediation=json.dumps(self.eng.remediation, indent=1)[:6000],
                findings=findings_brief(self.eng)[:20000], tests=tests,
                tool_findings=fmt([t for t in tf if t.triage is None]))
        self.eng.agent_summary = None
        agent = self._agent("auditor", prompts.AUDITOR_SYSTEM, audit_tools(self.eng), self.cfg.audit_turns)
        res = agent.run(task)
        self._add_usage(res)
        if res.stop == "finished":
            events.emit("agent.report", agent="auditor", iteration=it, summary=self.eng.agent_summary,
                        coverage=self.eng.coverage_notes, residual_risks=self.eng.agent_residual_risks)
        if res.stop == "refusal":
            self.report.limitations.append(f"Iteration {it}: the model declined part of the audit ({res.refusal}).")
        elif res.stop != "finished":
            self.report.limitations.append(f"Iteration {it}: audit agent stopped early ({res.stop}).")
        return res.stop == "finished"

    def _run_fuzzers(self, rec: IterationRecord) -> dict[str, dict]:
        acc = self.cfg.acceptance["fuzzing"]
        out: dict[str, dict] = {}
        for h in self._harnesses():
            if acc.get("echidna"):
                tr, res = fuzzers.echidna(self.ws.path, h, timeout_s=acc["budget_seconds"])
                rec.tool_runs.append(tr)
                if tr.ok:
                    out[f"echidna:{h}"] = {"summary": tr.summary, "failed": res.get("failed")}
            if acc.get("medusa"):
                tr, res = fuzzers.medusa(self.ws.path, h, timeout_s=acc["budget_seconds"])
                rec.tool_runs.append(tr)
                if tr.ok:
                    out[f"medusa:{h}"] = {"summary": tr.summary, "failed": res.get("failed")}
        return out

    def _remediate(self, it: int, rec: IterationRecord) -> None:
        failing = "\n".join(f"{o.path}::{o.name} {o.reason[:300]}" for o in rec.test_outcomes if not o.passed)
        task = prompts.REMEDIATOR_TASK.format(
            round=it + 1, findings=findings_brief(self.eng)[:30000], failing=failing or "(none)",
            sources=", ".join(str(p.relative_to(self.ws.path)) for p in self.ws.source_files()))
        self.eng.remediation = None
        agent = self._agent("remediator", prompts.REMEDIATOR_SYSTEM, remediation_tools(self.eng), self.cfg.fix_turns)
        res = agent.run(task)
        self._add_usage(res)
        rec.remediation_summary = (self.eng.remediation or {}).get("summary") or f"remediation stopped: {res.stop}"
        if self.eng.remediation:
            events.emit("agent.report", agent="remediator", iteration=it, summary=self.eng.remediation.get("summary"),
                        changes=self.eng.remediation.get("changes"), notes=self.eng.remediation.get("notes"))
        if res.stop != "finished":
            self.report.limitations.append(f"Remediation round {it + 1} stopped early ({res.stop}).")

    # ------------------------------------------------------------------ output
    def _diff(self, a: int, b: int) -> str:
        out = []
        va, vb = self.ws.versions / f"v{a}", self.ws.path / "src" if b == -1 else self.ws.versions / f"v{b}"
        if not vb.exists():
            vb = self.ws.path / "src"
        for f in sorted(set(p.name for p in va.glob("*.sol")) | set(p.name for p in vb.glob("*.sol"))):
            la = (va / f).read_text().splitlines() if (va / f).exists() else []
            lb = (vb / f).read_text().splitlines() if (vb / f).exists() else []
            out += difflib.unified_diff(la, lb, f"v{a}/{f}", f"v{b}/{f}", lineterm="")
        return "\n".join(out)

    def _tool_findings_as_suspected(self) -> None:
        """Without the AI agents nothing is validated: list raw tool results as SUSPECTED findings."""
        from breachzero.models import Category, Finding

        cat = lambda check: (Category.REENTRANCY if "reentrancy" in check else
                             Category.ACCESS_CONTROL if check in {"tx-origin", "suicidal", "unprotected-upgrade",
                                                                  "Dependence on tx.origin"} else
                             Category.UNSAFE_EXTERNAL_CALL if any(k in check for k in ("send", "call", "unchecked"))
                             else Category.OTHER)
        for tf in self.eng.tool_findings.values():
            if tf.severity not in ("High", "Medium"):
                continue
            fid = self.eng.next_finding_id()
            self.eng.findings[fid] = Finding(
                id=fid, title=f"{tf.tool}: {tf.title}", severity=Severity(tf.severity.lower()),
                category=cat(tf.title), affected=[str(x) for x in tf.detail.get("locations", [])][:4],
                description=tf.detail.get("description", "")[:1500],
                impact="Not assessed: automated tool result without exploit validation (AI agents disabled).",
                source_tools=[f"{tf.tool}:{tf.title}"], found_in_iteration=self.eng.iteration)

    def _print_criteria(self, rec: IterationRecord) -> None:
        for c in rec.criteria:
            mark = "[green]PASS[/]" if c.passed else ("[red]FAIL[/]" if c.required else "[yellow]n/a[/]")
            console.print(f"  {mark} {c.name}: {c.detail}")

    def _finalize(self) -> AuditReport:
        from breachzero import report as reporting

        r = self.report
        r.finished_at = utcnow()
        if not self.cfg.use_ai:
            self._tool_findings_as_suspected()
        r.findings = list(self.eng.findings.values())
        r.llm_usage = {**self.usage, "model": (self.cfg.agent_label or self.cfg.model) if self.cfg.use_ai else None}
        r.final_contract_path = str(self.ws.versions / f"v{self.eng.iteration}")
        last = r.iterations[-1]
        n_fix = len(r.iterations) - 1
        if r.accepted:
            r.verdict = (f"All acceptance criteria were met on version v{self.eng.iteration} "
                         f"after {n_fix} remediation round(s). This means the defined tests passed; it is "
                         "not a guarantee that the contract is free of vulnerabilities.")
        else:
            failed = [c.name for c in last.criteria if c.required and not c.passed]
            r.verdict = (f"Acceptance criteria NOT met after {n_fix} remediation round(s). "
                         f"Failing criteria: {', '.join(failed)}. Do not deploy without review.")
        missing = [t for t, ok in r.tools_available.items() if not ok]
        if missing:
            r.limitations.append(f"Tools not available in this run: {', '.join(missing)}.")
        if not self.cfg.use_ai:
            r.limitations.append("AI agents disabled: only automated tool results; no exploit validation, "
                                 "business-logic review or remediation was performed.")
        elif self.cfg.agent_label:
            r.limitations.append(f"Agent actions came from a {self.cfg.agent_label}, not from a live model: the "
                                 "audit steps and the fix were written in advance for this sample. Builds, "
                                 "deployments, tool runs, tests and evidence checks were executed for real.")
        r.limitations += [
            "Testing is bounded: static analysis, symbolic execution and fuzzing were run with finite time "
            "budgets and explore only a subset of possible states and transaction sequences.",
            "Only the contracts in scope were analysed; external dependencies, oracles, tokens, upgrade "
            "and governance processes, deployment scripts and off-chain components were modelled only as "
            "far as the tests did.",
            "Economic attacks that depend on live market conditions, liquidity or MEV were not simulated "
            "against real market data.",
            "No formal verification was performed.",
        ]
        r.residual_risks = list(dict.fromkeys(self.eng.agent_residual_risks + [
            f"{f.id} {f.title} ({f.severity.value}) remains {f.status.value}" for f in self.eng.open_findings()]))
        reporting.write_all(r, self.run_dir, self._diff(0, self.eng.iteration) if self.eng.iteration else "",
                            self.ws, self.eng)
        events.emit("run.finished", accepted=r.accepted, verdict=r.verdict, iterations=len(r.iterations),
                    final_version=self.eng.iteration, usage=r.llm_usage,
                    findings=[f.model_dump(mode="json") for f in r.findings])
        console.print(Rule("Verdict"))
        console.print(("[green]" if r.accepted else "[red]") + r.verdict + "[/]")
        console.print(f"report: {self.run_dir / 'report.html'}")
        return r
