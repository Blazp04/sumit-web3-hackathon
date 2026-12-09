"""Remediation in an isolated working copy.

A proposed fix is only ever applied here: two private Foundry projects built from the audited
snapshot, `original` (untouched) and `fixed` (with the patch). Nothing is written to the project's
repository and nothing is deployed anywhere.

A fix is called *locally tested* when all of this holds, each established by running something,
not by a model's say-so:

* the fixed project compiles;
* the project's existing tests still pass;
* a regression test that asserts the safe behaviour fails on `original` and passes on `fixed`;
* every registered invariant still holds right after the (unchanged) setup;
* the original verification scenario, re-run by `bzprove` against the fixed build, no longer
  violates the invariant.

The setup contract and its invariants are the audit scope. A patch that touches them is rejected:
a fix must not be able to "pass" by redefining what is being checked.
"""

from __future__ import annotations

from pathlib import Path

from breachzero import events
from breachzero.aiagent.models import PatchFile, RegressionTest, RemediationProposal, RemediationReport
from breachzero.aiagent.sources import RepoSnapshot, SourceError, WorkingCopy
from breachzero.marketplace.models import FixStatus, ProofRequest, SetupInput, ZkStatus
from breachzero.marketplace.pact import Pact
from breachzero.marketplace.zkprove import ZkError, ZkService


class RemediationEngine:
    def __init__(self, snapshot: RepoSnapshot, pact: Pact, workdir: Path, zk: ZkService):
        self.snapshot, self.pact, self.zk = snapshot, pact, zk
        self.workdir = Path(workdir)
        self.original: WorkingCopy | None = None
        self.fixed: WorkingCopy | None = None
        self.report = RemediationReport()
        self.test: RegressionTest | None = None
        setup_file = snapshot.file_of(pact.setup_contract)
        self.protected = {setup_file} if setup_file else set()

    # ------------------------------------------------------------------ baseline
    def baseline(self) -> WorkingCopy:
        """The untouched working copy. Checked once against the pact: it must be the audited code."""
        if self.original is None:
            self.original = WorkingCopy.create(self.snapshot, self.workdir / "original")
            ok, log = self.original.build()
            if not ok:
                raise SourceError(f"the audited sources do not compile in the working copy: {log[-600:]}")
            built = self.original.artifact(self.pact.setup_contract)["initcode"].lower()
            if built != self.pact.setup.initcode.lower():
                self.report.problems.append(
                    "the working copy does not reproduce the registered setup bytecode (different compiler "
                    "settings or sources than the pact); the scenario re-check is not comparable")
        return self.original

    # ------------------------------------------------------------------ agent-facing steps
    def apply(self, proposal: RemediationProposal) -> dict:
        """Write the proposed files into a fresh `fixed` copy and compile it."""
        base = self.baseline()
        fixed = base.clone(self.workdir / "fixed")
        for f in proposal.files:
            fixed.write(f.path, f.content, allowed_prefix="src/", must_exist=True, protected=self.protected)
        for guarded in self.protected:      # belt and braces: the scope files are byte-identical afterwards
            if fixed.read(guarded) != base.read(guarded):
                raise SourceError(f"the patch changed {guarded}, which defines the audit scope")
        ok, log = fixed.build()
        self.fixed = fixed
        self.report = RemediationReport(
            status=FixStatus.PROPOSED if ok else FixStatus.NONE, summary=proposal.summary,
            root_cause=proposal.root_cause, affected_functions=proposal.affected_functions, notes=proposal.notes,
            files=[f.path.lstrip("./") for f in proposal.files], diff=base.diff(fixed), build_ok=ok,
            problems=list(self.report.problems))
        if self.test is not None:      # keep an already written regression test with the new patch
            self._install_test(self.test, overwrite=True)
        events.emit("remediation.patch", files=self.report.files, build_ok=ok,
                    added=sum(d["added"] for d in self.report.diff), removed=sum(d["removed"] for d in self.report.diff))
        return {"applied": True, "build_ok": ok, "files": self.report.files,
                "build_output": "" if ok else log[-2500:]}

    def _install_test(self, test: RegressionTest, overwrite: bool) -> tuple[bool, str]:
        logs, ok_all = [], True
        for copy in (self.baseline(), self.fixed):
            if copy is None:
                continue
            target = copy.resolve(test.path.lstrip("./"))
            if overwrite and target.exists():
                target.unlink()
            copy.write(test.path, test.content, allowed_prefix="test/security/", must_exist=False)
            ok, log = copy.build()
            ok_all &= ok
            if not ok:
                logs.append(log[-2000:])
                target.unlink(missing_ok=True)
        return ok_all, "\n".join(logs)

    def add_test(self, test: RegressionTest) -> dict:
        """Write the regression test into both copies. It must compile against both."""
        if self.test is not None and self.test.path.lstrip("./") == test.path.lstrip("./"):
            ok, log = self._install_test(test, overwrite=True)
        else:
            ok, log = self._install_test(test, overwrite=False)
        if ok:
            self.test = test
        return {"written": ok, "build_ok": ok, "path": test.path.lstrip("./"), "build_output": log}

    def run_tests(self) -> dict:
        """Differential run of the regression test, plus the project's existing tests on the fix."""
        if self.fixed is None or not self.report.build_ok:
            raise SourceError("there is no compiled fix yet; call generate_remediation first")
        result: dict = {"fails_on_original": None, "passes_on_fixed": None, "detail": ""}
        if self.test is not None:
            path, name = self.test.path.lstrip("./"), self.test.test_name
            states = {}
            for label, copy in (("original", self.baseline()), ("fixed", self.fixed)):
                outcomes, log = copy.test(match_path=path, match_test=f"^{name}\\b")
                hit = next((o for o in outcomes if o.name.split("(")[0] == name), None)
                states[label] = (None if hit is None else hit.passed, (hit.reason if hit else log)[-600:])
            result.update(fails_on_original=states["original"][0] is False, passes_on_fixed=states["fixed"][0] is True,
                          detail=f"original: {states['original'][1] or 'passed'} | fixed: {states['fixed'][1] or 'passed'}")
            if states["original"][0] is None or states["fixed"][0] is None:
                result["detail"] = f"the test {name} did not run in {path}. " + result["detail"]
            self.report.regression_test = {"path": path, "test_name": name, "description": self.test.description,
                                           "fails_on_original": result["fails_on_original"],
                                           "passes_on_fixed": result["passes_on_fixed"]}
        outcomes, _ = self.fixed.test()
        own = self.test.path.lstrip("./") if self.test else None
        existing = [o for o in outcomes if o.path != own]
        self.report.existing_tests = {"passed": sum(o.passed for o in existing), "total": len(existing),
                                      "failing": [o.name for o in existing if not o.passed][:20],
                                      "not_run": self.fixed.skipped_tests}
        result["existing_tests"] = self.report.existing_tests
        events.emit("remediation.tests", **{k: v for k, v in result.items() if k != "detail"})
        return result

    # ------------------------------------------------------------------ authoritative re-check
    def recheck(self, request: ProofRequest) -> dict:
        """Re-run the original scenario against the fixed build. The fix works for this scenario
        when the prover now rejects the statement because the invariant still holds."""
        if self.fixed is None or not self.report.build_ok:
            return {"ran": False, "reason": "no compiled fix"}
        patched = request.model_copy(update={"setup": SetupInput(
            initcode=self.fixed.artifact(self.pact.setup_contract)["initcode"], value=request.setup.value)})
        try:
            pact = self.zk.prover.pact(patched)
        except ZkError as e:
            return {"ran": False, "reason": f"the fixed setup could not be inspected: {e.message}"}
        outcome = self.zk.execute(patched, expected_target_code_hash=None)
        # Same invariants as the pact, by hash: the re-check means nothing if they were swapped.
        same_scope = pact.invariants_hash.lower() == self.pact.invariants_hash.lower()
        fixed = outcome.status == ZkStatus.EXECUTION_REJECTED and same_scope and \
            (outcome.error or {}).get("code") == "E_INVARIANT_NOT_VIOLATED" and pact.all_invariants_hold
        check = {"ran": True, "invariants_hold_after_setup": pact.all_invariants_hold,
                 "execution_status": outcome.status.value, "invariant_before": outcome.invariant_before,
                 "invariant_after": outcome.invariant_after, "error_code": (outcome.error or {}).get("code"),
                 "scenario_no_longer_violates": fixed}
        self.report.scenario_recheck = check
        self.report.new_target_code_hash = pact.target_code_hash
        events.emit("remediation.recheck", **check)
        return check

    def finalize(self, request: ProofRequest | None) -> RemediationReport:
        """Decide the status from what was actually run."""
        r = self.report
        if self.fixed is None or not r.build_ok:
            r.status = FixStatus.NONE
            r.problems.append("no patch that compiles was produced")
            return r
        if r.existing_tests is None or (self.test is not None and r.regression_test is None):
            self.run_tests()
        if request is not None and r.scenario_recheck is None:
            self.recheck(request)
        problems = []
        if r.existing_tests and r.existing_tests["failing"]:
            problems.append(f"existing tests fail on the fix: {', '.join(r.existing_tests['failing'][:5])}")
        t = r.regression_test
        if t is None:
            problems.append("no regression test was written")
        elif not (t["fails_on_original"] and t["passes_on_fixed"]):
            problems.append("the regression test does not fail on the original and pass on the fix")
        s = r.scenario_recheck
        if request is None:
            problems.append("there is no verification scenario to re-run against the fix")
        elif not s or not s.get("scenario_no_longer_violates"):
            problems.append("the original scenario still violates the invariant on the fixed build"
                            if s and s.get("execution_status") == ZkStatus.EXECUTION_PASSED.value
                            else "the original scenario could not be shown to fail on the fixed build")
        r.problems = [*dict.fromkeys([*r.problems, *problems])]
        r.status = FixStatus.LOCALLY_TESTED if not problems else FixStatus.PROPOSED
        return r

    def patch_files(self) -> list[PatchFile]:
        if self.fixed is None:
            return []
        return [PatchFile(path=p, content=self.fixed.read(p)) for p in self.report.files]
