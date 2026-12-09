"""The finding agent: a controlled workflow, one finding at a time.

    repository understanding -> finding analysis -> invariant mapping
        -> scenario preparation -> scenario validation -> ZK execution
        -> ZK proving -> proof verification -> remediation -> report

The order of stages is fixed in code. A model reasons *inside* a stage, through that stage's
tools; it does not decide what happens next, and it never sets a status. Every status on a
finding is the direct result of something this process ran: an encoder, the validator, `bzprove`,
`forge`.

A finding can enter at any point where its inputs exist: it does not have to be rediscovered.
An existing finding from the audit pipeline starts at analysis; a run interrupted by a restart
resumes after its last completed stage.
"""

from __future__ import annotations

import asyncio
import json
import traceback
from contextlib import contextmanager

from breachzero import events
from breachzero.aiagent import prompts
from breachzero.aiagent.loop import StageResult, run_stage
from breachzero.aiagent.models import (STAGES, FindingAnalysis, InvariantMapping, RegressionTest,
                                       RemediationProposal)
from breachzero.aiagent.policy import EXPLOIT, SOURCE
from breachzero.aiagent.report import summary_is_honest, template_summary, verification_label
from breachzero.aiagent.tools import ANALYSIS, REMEDIATION, SCENARIO, RunContext, ToolRegistry, default_registry
from breachzero.llm import LLMError, Message
from breachzero.marketplace.models import FindingTrack, FixStatus, ProofEligibility, ZkStatus
from breachzero.marketplace.scenario import ScenarioPlan
from breachzero.marketplace.zkprove import ZkOutcome
from breachzero.models import utcnow

ZK_STAGES = ["scenario_preparation", "scenario_validation", "zk_execution", "zk_proving", "proof_verification"]
READ_TOOLS = ["get_audit_finding", "get_repository_context", "get_registered_invariants"]


class FindingAgent:
    def __init__(self, ctx: RunContext, registry: ToolRegistry | None = None, *, max_scenario_attempts: int = 3,
                 remediate: bool = True):
        self.ctx = ctx
        self.registry = registry or default_registry()
        self.max_scenario_attempts = max_scenario_attempts
        self.remediate = remediate
        ctx.state.data_policy = ctx.policy.describe()
        ctx.register_secrets()      # a resumed run must scrub the same values as the one that made them

    # ------------------------------------------------------------------ plumbing
    @contextmanager
    def _stage(self, name: str):
        ctx, rec = self.ctx, self.ctx.state.record(name)
        ctx.stage, ctx.state.stage = name, name
        rec.status, rec.started_at, rec.finished_at = "running", utcnow(), None
        events.emit("agent.stage", stage=name, status="running")
        ctx.save()
        try:
            yield rec
            if rec.status == "running":
                rec.status = "done"
        except Exception as e:
            rec.status, rec.detail = "failed", f"{type(e).__name__}: {e}"[:300]
            raise
        finally:
            rec.finished_at = utcnow()
            events.emit("agent.stage", stage=name, status=rec.status, detail=rec.detail[:240], mode=rec.mode)
            ctx.save()

    def _done(self, name: str) -> bool:
        return self.ctx.state.record(name).status in ("done", "skipped")

    def _skip(self, names: list[str], why: str) -> None:
        for name in names:
            rec = self.ctx.state.record(name)
            if rec.status == "pending":
                rec.status, rec.detail = "skipped", why

    @staticmethod
    def _note(rec, result: StageResult) -> None:
        rec.mode, rec.provider, rec.model = result.mode, result.provider, result.model

    def _call(self, name: str, args=None):
        return self.registry.call(self.ctx, name, args or {}, "workflow")

    def _read_for_model(self, name: str) -> dict:
        """A read tool's output exactly as the model is allowed to see it."""
        out = self.registry.call(self.ctx, name, {}, "llm")
        return out.output or {"unavailable": out.error}

    # ------------------------------------------------------------------ entry
    def run(self):
        return asyncio.run(self.arun())

    async def arun(self):
        s = self.ctx.state
        try:
            await self._run()
            s.status = "finished"
        except Exception as e:  # recorded with the finding; the job layer reports it
            traceback.print_exc()
            s.status, s.error = "failed", f"{type(e).__name__}: {e}"[:600]
            s.needs_human("the agent run failed and must be reviewed")
        finally:
            s.finished_at = utcnow()
            usage = self.ctx.provider.ledger.summary()
            s.llm = {"provider": self.ctx.provider.name, "model": self.ctx.provider.settings.model_for("audit"),
                     "scripted": self.ctx.provider.name == "scripted", **usage}
            self.ctx.save()
            await self.ctx.provider.aclose()
        return s

    async def _run(self) -> None:
        s = self.ctx.state
        self.repository_understanding()
        await self.finding_analysis()
        if s.analysis is None:
            self._skip(STAGES[2:9], "no analysis was produced")
            s.zk_status = ZkStatus.REQUIRES_HUMAN_REVIEW
        else:
            await self.invariant_mapping()
            if s.track == FindingTrack.ZK:
                await self.scenario()
                if s.zk_status == ZkStatus.EXECUTION_PASSED:
                    self.proving()
                    self.verification()
                else:
                    self._skip(["zk_proving", "proof_verification"], "the scenario did not pass execution")
            else:
                self._skip(ZK_STAGES, "no registered invariant demonstrates this finding (attested path)")
            await self.remediation()
        await self.report()

    # ------------------------------------------------------------------ 1. repository understanding
    def repository_understanding(self) -> None:
        if self._done("repository_understanding"):
            return
        with self._stage("repository_understanding") as rec:
            out = self._call("get_repository_context")
            if not out.ok:
                raise RuntimeError(out.error)
            contracts = out.output["contracts"]
            names = {c["name"] for c in contracts}
            missing = [c for c in (self.ctx.pact.setup_contract, self.ctx.pact.target_contract) if c and c not in names]
            if missing:
                self.ctx.state.needs_human(f"the repository snapshot does not contain {missing}")
            rec.mode = "deterministic"
            rec.detail = (f"{len(out.output['files'])} files, {len(contracts)} contracts; target "
                          f"{self.ctx.pact.target_contract}, setup {self.ctx.pact.setup_contract}")

    # ------------------------------------------------------------------ 2. finding analysis
    async def finding_analysis(self) -> None:
        if self._done(ANALYSIS) and self.ctx.state.analysis is not None:
            return
        with self._stage(ANALYSIS) as rec:
            result = await run_stage(
                self.ctx, self.registry, system=prompts.ANALYSIS, llm_task="audit",
                task="Analyse the finding recorded for this audit and submit your analysis.",
                done=lambda c: c.state.analysis is not None, read_tools=READ_TOOLS,
                steps=[("analyze_finding", FindingAnalysis, "Submit the analysis as one JSON object.")])
            self._note(rec, result)
            a = self.ctx.state.analysis
            if a is None:
                rec.status = "failed"
                rec.detail = result.error or "the model did not submit an analysis"
                self.ctx.state.needs_human(f"finding analysis failed: {rec.detail}")
            else:
                rec.detail = f"confidence {a.confidence:.2f}; proof eligible: {a.proof_eligible}"

    # ------------------------------------------------------------------ 3. invariant mapping
    async def invariant_mapping(self) -> None:
        s, ctx = self.ctx.state, self.ctx
        if self._done("invariant_mapping") and s.mapping is not None:
            return
        with self._stage("invariant_mapping") as rec:
            a = s.analysis
            task = "\n\n".join([
                prompts.finding_brief(self._read_for_model("get_audit_finding")),
                "Analysis so far:\n" + json.dumps({"root_cause": a.root_cause, "affected_functions": a.affected_functions,
                                                   "suggested_invariant_id": a.recommended_invariant_id,
                                                   "reasoning": a.reasoning_summary}, indent=1),
                "Registered invariants:\n" + json.dumps(self._read_for_model("get_registered_invariants"), indent=1)])
            try:
                mapping, res = await ctx.provider.generate_structured(
                    [Message.system(prompts.MAPPING), Message.user(task)], InvariantMapping, task="audit")
                rec.mode, rec.provider, rec.model = f"structured ({res.structured_mode})", res.provider, res.model
            except LLMError as e:
                rec.status, rec.detail = "failed", f"{e.code}: {e.message}"[:300]
                s.track, s.zk_status = FindingTrack.ATTESTED, ZkStatus.REQUIRES_HUMAN_REVIEW
                s.needs_human(f"invariant mapping failed: {rec.detail}")
                return
            n = len(ctx.pact.invariants)
            if mapping.eligibility == ProofEligibility.REGISTERED_INVARIANT and not 0 <= (mapping.invariant_id or 0) < n:
                # A model naming an invariant that is not in the pact is not a mapping.
                s.needs_human(f"the model named invariant {mapping.invariant_id}, which is not registered")
                mapping = InvariantMapping(eligibility=ProofEligibility.HUMAN_REVIEW,
                                           justification=mapping.justification)
            s.mapping = mapping
            if mapping.eligibility == ProofEligibility.REGISTERED_INVARIANT:
                s.track, s.invariant = FindingTrack.ZK, ctx.invariant(mapping.invariant_id)   # tier: from the pact
                rec.detail = f"invariant {s.invariant['id']} {s.invariant['name']} (tier {s.invariant['tier_name']})"
                if a.recommended_invariant_id not in (None, mapping.invariant_id):
                    rec.detail += f"; the analysis had suggested invariant {a.recommended_invariant_id}"
            else:
                s.track = FindingTrack.ATTESTED
                rec.detail = mapping.eligibility.value
                if mapping.eligibility == ProofEligibility.NEEDS_NEW_INVARIANT:
                    s.needs_human("a new invariant would have to be approved by the project to prove this finding: "
                                  + (mapping.suggested_invariant or "see the mapping justification"))
                elif mapping.eligibility == ProofEligibility.HUMAN_REVIEW:
                    s.zk_status = ZkStatus.REQUIRES_HUMAN_REVIEW
                    s.needs_human("the invariant mapping is uncertain")

    # ------------------------------------------------------------------ 4-6. scenario, validation, execution
    async def scenario(self) -> None:
        """Prepare a scenario, validate it and execute it, with a bounded number of attempts.

        The plan comes from the model when the data policy lets it see exploit detail. Otherwise,
        or when the model produces nothing usable, reproduction steps already recorded with the
        finding are used once. With neither, the finding goes to human review.
        """
        ctx, s = self.ctx, self.ctx.state
        if self._done("zk_execution") and s.zk_status != ZkStatus.NOT_STARTED and ctx.private.request:
            return
        feedback, recorded, tried_recorded = "", ctx.finding.recorded_steps, False
        model_may_plan = ctx.policy.allows(EXPLOIT)
        for attempt in range(1, self.max_scenario_attempts + 1):
            with self._stage(SCENARIO) as rec:
                prepared = False
                if model_may_plan:
                    before = (s.scenario or {}).get("attempts", 0)
                    result = await self._plan_with_model(feedback)
                    self._note(rec, result)
                    prepared = (s.scenario or {}).get("attempts", 0) > before
                    if not prepared:
                        rec.detail = result.error or "the model did not prepare a scenario"
                if not prepared and recorded is not None and not tried_recorded:
                    tried_recorded = True
                    out = self._call("prepare_verification_scenario",
                                     recorded.model_copy(update={"invariant_id": s.invariant["id"]}))
                    rec.mode, prepared = "recorded_steps", out.ok
                    if not out.ok:
                        rec.detail = f"the recorded reproduction steps could not be encoded: {out.error}"
                if not prepared:
                    rec.status = "failed"
                    rec.detail = rec.detail or f"no scenario was prepared: {ctx.policy.why_not(EXPLOIT)}"
                    if s.zk_status in (ZkStatus.NOT_STARTED, ZkStatus.SCENARIO_PREPARED):
                        s.zk_status = ZkStatus.REQUIRES_HUMAN_REVIEW
                    s.needs_human(f"scenario preparation: {rec.detail}")
                    self._skip(["scenario_validation", "zk_execution"], "no scenario")
                    return
                rec.detail = f"attempt {attempt}: {s.scenario['steps']} step(s), source: {s.scenario['source']}"

            with self._stage("scenario_validation") as rec:
                out = self._call("validate_scenario")
                rec.mode = "deterministic"
                if not out.ok or not out.output["ok"]:
                    problems = out.error or "; ".join(i["message"] for i in out.output["issues"] if i["level"] == "error")
                    rec.status, rec.detail = "failed", problems[:300]
                    feedback = f"The previous scenario was rejected by validation: {problems}"
                    s.zk_status = ZkStatus.EXECUTION_REJECTED
                    continue
                rec.detail = "matches the registered pact" + (
                    f" ({len(out.output['issues'])} warning(s))" if out.output["issues"] else "")

            with self._stage("zk_execution") as rec:
                out = self._call("execute_verification")
                rec.mode = "deterministic"
                if not out.ok:
                    rec.status, rec.detail = "failed", out.error or ""
                    s.zk_status = ZkStatus.REQUIRES_HUMAN_REVIEW
                    s.needs_human(f"scenario execution could not run: {out.error}")
                    return
                e = out.output
                rec.detail = f"invariant before: {e['invariant_before']}, after: {e['invariant_after']}"
                if s.zk_status == ZkStatus.EXECUTION_PASSED:
                    return
                rec.status = "failed"
                if s.zk_status == ZkStatus.REQUIRES_HUMAN_REVIEW:
                    s.needs_human(f"scenario execution needs review: {e.get('hint') or e.get('error_code')}")
                    return
                feedback = f"The previous scenario did not work: {e.get('hint')}"
            if not model_may_plan:
                break    # recorded steps are tried once; there is nobody to revise them
        s.needs_human("no scenario demonstrated the invariant violation; the finding stays unproven "
                      f"({verification_label(s.zk_status).lower()})")

    async def _plan_with_model(self, feedback: str) -> StageResult:
        ctx = self.ctx
        ctx.last_execution = None
        task = "\n\n".join(x for x in [
            prompts.finding_brief(self._read_for_model("get_audit_finding")),
            f"Mapped invariant: {json.dumps(ctx.state.invariant)}",
            f"Root cause from the analysis: {ctx.state.analysis.root_cause}",
            feedback] if x)
        before = (ctx.state.scenario or {}).get("attempts", 0)

        def done(c: RunContext) -> bool:
            prepared = (c.state.scenario or {}).get("attempts", 0) > before
            return prepared and c.last_execution is not None and c.last_execution.status == ZkStatus.EXECUTION_PASSED

        return await run_stage(
            ctx, self.registry, system=prompts.SCENARIO, llm_task="audit", task=task, done=done,
            read_tools=READ_TOOLS, max_turns=12,
            steps=[("prepare_verification_scenario", ScenarioPlan, "Give the scenario plan as one JSON object.")])

    # ------------------------------------------------------------------ 7. proving
    def proving(self) -> None:
        ctx, s = self.ctx, self.ctx.state
        if self._done("zk_proving") and (ctx.private.artifact or s.zk_status != ZkStatus.EXECUTION_PASSED):
            if ctx.generated is None and ctx.private.artifact:   # resumed after a restart
                ctx.generated = ZkOutcome(status=ZkStatus.PROOF_GENERATED, requested_mode=ctx.proof_mode,
                                          mode=ctx.private.artifact.get("mode", "mock"), artifact=ctx.private.artifact,
                                          witness=ctx.private.witness, metrics=ctx.private.metrics,
                                          demonstration=ctx.private.artifact.get("mode") == "mock")
            return
        with self._stage("zk_proving") as rec:
            out = self._call("generate_zk_proof", {"mode": ctx.proof_mode})
            rec.mode = "deterministic"
            if not out.ok:
                rec.status, rec.detail = "failed", out.error or ""
                s.needs_human(f"proof generation could not run: {out.error}")
                return
            o = out.output
            rec.detail = f"{o['mode']}: {o['note']}"[:300]
            if o["mode"] == "none":
                rec.status = "skipped"
                if ctx.proof_mode != "execute":
                    s.needs_human(f"no proof was generated: {o['note']}")
            elif o["status"] != ZkStatus.PROOF_GENERATED.value:
                rec.status = "failed"
                s.needs_human(f"proof generation ended as {o['status']}: {o['note']}")

    # ------------------------------------------------------------------ 8. verification
    def verification(self) -> None:
        ctx, s = self.ctx, self.ctx.state
        if self._done("proof_verification"):
            return
        if ctx.generated is None or ctx.generated.status != ZkStatus.PROOF_GENERATED:
            self._skip(["proof_verification"], "no proof artifact was generated")
            return
        with self._stage("proof_verification") as rec:
            out = self._call("verify_zk_proof")
            rec.mode = "deterministic"
            if not out.ok:
                rec.status, rec.detail = "failed", out.error or ""
                s.zk_status = ZkStatus.PROOF_FAILED
                s.needs_human(f"proof verification could not run: {out.error}")
                return
            o = out.output
            failed = [c["name"] for c in o["checks"] if not c["passed"]]
            rec.detail = verification_label(o["status"]) + (f"; failed checks: {failed}" if failed else
                                                             f"; {len(o['checks'])} independent checks passed")
            if o["status"] == ZkStatus.PROOF_FAILED.value:
                rec.status = "failed"
                s.needs_human("the proof artifact failed verification and must not be used")

    # ------------------------------------------------------------------ 9. remediation
    async def remediation(self) -> None:
        ctx, s = self.ctx, self.ctx.state
        if self._done(REMEDIATION):
            return
        if not self.remediate:
            self._skip([REMEDIATION], "remediation was not requested")
            return
        confirmed = s.zk_status in (ZkStatus.EXECUTION_PASSED, ZkStatus.PROOF_GENERATED, ZkStatus.PROOF_VERIFIED,
                                    ZkStatus.MOCK_VERIFIED)
        if s.track == FindingTrack.ZK and not confirmed:
            self._skip([REMEDIATION], "the finding was not verified, so there is nothing confirmed to fix")
            return
        if not ctx.policy.allows(SOURCE):
            self._skip([REMEDIATION], ctx.policy.why_not(SOURCE))
            s.needs_human("no fix was proposed: " + ctx.policy.why_not(SOURCE))
            return
        with self._stage(REMEDIATION) as rec:
            engine = ctx.engine()
            task = "\n\n".join([
                prompts.finding_brief(self._read_for_model("get_audit_finding")),
                f"Root cause from the analysis: {s.analysis.root_cause}",
                f"Affected functions: {', '.join(s.analysis.affected_functions)}",
                f"Violated invariant: {json.dumps(s.invariant)}" if s.invariant else "",
                f"Source files: {sorted(ctx.repo.files)}. Do not change "
                f"{sorted(engine.protected)} (the setup contract and its invariants)."])

            def done(c: RunContext) -> bool:
                t = c.engine().report.regression_test
                return bool(t and t["fails_on_original"] and t["passes_on_fixed"])

            result = await run_stage(
                ctx, self.registry, system=prompts.REMEDIATION, llm_task="remediation", task=task, done=done,
                read_tools=["get_audit_finding", "get_repository_context",
                            *[("get_contract_source", {"file": f}) for f in sorted(ctx.repo.files)
                              if f not in engine.protected]], max_turns=14,
                steps=[("generate_remediation", RemediationProposal, "Give the fix as one JSON object."),
                       ("generate_regression_test", RegressionTest, "Give the regression test as one JSON object.")])
            self._note(rec, result)
            # Whatever the model reported, the status comes from re-running everything here.
            report = engine.finalize(ctx.request() if s.track == FindingTrack.ZK else None)
            report.provider, report.model = result.provider, result.model
            s.remediation = report
            rec.detail = f"{report.status.value}" + (f": {'; '.join(report.problems[:2])}" if report.problems else "")
            if report.status == FixStatus.NONE:
                # Declining to patch (a design decision, say) is an answer, not a failed stage.
                rec.status = "failed" if result.error else "done"
                said = " ".join((result.final_text or "").split())[:200]
                rec.detail = f"no fix proposed{': ' + (result.error or said) if (result.error or said) else ''}"
                s.needs_human(rec.detail)
            elif report.status != FixStatus.LOCALLY_TESTED:
                s.needs_human("the proposed fix is not fully tested: " + "; ".join(report.problems[:3]))

    # ------------------------------------------------------------------ 10. report
    async def report(self) -> None:
        ctx, s = self.ctx, self.ctx.state
        with self._stage("report") as rec:
            out = self._call("prepare_report")
            if not out.ok:
                raise RuntimeError(out.error)
            package = out.output["package"]
            summary, rec.mode = template_summary(package), "deterministic"
            facts = {k: package[k] for k in ("finding", "invariant", "tier_name", "track", "fix_label")}
            facts["verification"] = {k: package["verification"][k] for k in ("status", "label", "demonstration")}
            facts["open_review_points"] = len(package["human_review"])
            if ctx.policy.allows(EXPLOIT) and s.analysis is not None:
                # Review notes can quote tool errors (function names and the like), so they travel
                # only with the same permission as the rest of the exploit detail.
                facts["human_review"] = package["human_review"]
                facts["root_cause"] = s.analysis.root_cause
                facts["fix_summary"] = s.remediation.summary
            try:
                # Streamed when the provider supports it (AI_ENABLE_STREAMING), so the controller's
                # private feed shows the summary as it is written; otherwise one ordinary request.
                text, res = "", None
                async for chunk in ctx.provider.stream(
                        [Message.system(prompts.REPORT), Message.user("Facts:\n" + json.dumps(facts, indent=1))],
                        task="reporting"):
                    if chunk.text:
                        text += chunk.text
                        events.emit("agent.delta", agent="finding-agent", stage="report", text=chunk.text[:240])
                    if chunk.response is not None:
                        res = chunk.response
                text = "" if res is None or res.finish_reason == "refusal" else (res.text or text).strip()
                if text and summary_is_honest(text, s.zk_status):
                    summary, rec.mode, rec.provider, rec.model = text, "model", res.provider, res.model
                elif text:
                    rec.detail = "the model's summary overstated the verification result and was replaced"
            except LLMError as e:
                rec.detail = f"summary written from a template ({e.code})"
            # Whoever wrote the paragraph, the verification result is stated by this code.
            package["summary"] = f"{summary.rstrip()} Verification status: {package['verification']['label']}."
            s.report = package
