"""Foundry adapter: compile, run unit / fuzz / invariant / security tests."""

from __future__ import annotations

import json
import re
from pathlib import Path

from breachzero.events import traced
from breachzero.models import TestOutcome, ToolRun
from breachzero.tools.base import run, tail


@traced("forge-build")
def build(workspace: Path) -> tuple[ToolRun, str]:
    tr, out, err = run("forge-build", ["forge", "build"], cwd=workspace, timeout=300)
    text = out + "\n" + err
    if tr.ok:
        tr.summary = "compiled successfully"
    else:
        errors = [l for l in text.splitlines() if "Error" in l or "error" in l]
        tr.summary = "compilation failed: " + "; ".join(errors[:5])
    return tr, tail(text, 5000)


def _parse_forge_json(out: str) -> dict:
    # forge test --json prints one JSON document (possibly after compiler noise).
    start = out.find("{")
    if start < 0:
        return {}
    try:
        return json.loads(out[start:])
    except json.JSONDecodeError:
        # fall back to the last JSON line
        for line in reversed(out.splitlines()):
            line = line.strip()
            if line.startswith("{"):
                try:
                    return json.loads(line)
                except json.JSONDecodeError:
                    continue
    return {}


@traced("forge-test", lambda workspace, match_path=None, match_test=None, match_contract=None, fork_url=None, **_:
        {"scope": match_path, "test": match_test, "forked": bool(fork_url) or None})
def test(workspace: Path, match_path: str | None = None, match_test: str | None = None,
         match_contract: str | None = None, fork_url: str | None = None,
         fuzz_runs: int | None = None, timeout: int = 600) -> tuple[ToolRun, list[TestOutcome], str]:
    """Run forge tests and return per-test outcomes plus a readable log excerpt."""
    cmd = ["forge", "test", "--json"]
    if match_path:
        cmd += ["--match-path", match_path]
    if match_test:
        cmd += ["--match-test", match_test]
    if match_contract:
        cmd += ["--match-contract", match_contract]
    if fork_url:
        from breachzero.policy import assert_sandbox_rpc
        assert_sandbox_rpc(fork_url)
        cmd += ["--fork-url", fork_url]
    if fuzz_runs:
        cmd += ["--fuzz-runs", str(fuzz_runs)]
    tr, out, err = run("forge-test", cmd, cwd=workspace, timeout=timeout)
    data = _parse_forge_json(out)
    outcomes: list[TestOutcome] = []
    lines: list[str] = []
    for suite, payload in (data or {}).items():
        path = suite.split(":")[0]
        for name, res in (payload.get("test_results") or {}).items():
            passed = res.get("status") == "Success"
            reason = res.get("reason") or ""
            logs = res.get("decoded_logs") or []
            cex = res.get("counterexample")
            detail = reason
            if cex:
                detail += f" | counterexample: {json.dumps(cex)[:600]}"
            if logs:
                detail += " | logs: " + " / ".join(str(l) for l in logs[:12])
            outcomes.append(TestOutcome(name=name, path=path, passed=passed, reason=detail[:1500]))
            lines.append(f"[{'PASS' if passed else 'FAIL'}] {path}::{name} {detail[:400]}")
    if not data:
        # compilation failure or no tests matched
        text = out + "\n" + err
        if "No tests match" in text or "No tests found" in text:
            tr.summary = "no tests matched"
        else:
            errs = [l for l in text.splitlines() if re.search(r"[Ee]rror", l)]
            tr.summary = "forge test did not produce results: " + "; ".join(errs[:6])
        return tr, outcomes, tail(text, 5000)
    n_pass = sum(o.passed for o in outcomes)
    tr.summary = f"{n_pass}/{len(outcomes)} tests passed"
    tr.ok = True  # tool ran; individual test status is in outcomes
    return tr, outcomes, "\n".join(lines)
