"""Mythril adapter: symbolic execution over compiled bytecode from Foundry artifacts.

Analysing creation bytecode (rather than source) avoids import/remapping problems and
means Mythril sees exactly what Foundry compiled.
"""

from __future__ import annotations

import json
from pathlib import Path

from breachzero.events import traced
from breachzero.models import ToolRun
from breachzero.tools.base import run


def _artifact(workspace: Path, contract: str) -> Path | None:
    for p in (workspace / "out").glob(f"*.sol/{contract}.json"):
        return p
    return None


@traced("mythril", lambda workspace, contract, tx_count=2, timeout_s=180: {"target": contract, "budget_s": timeout_s})
def analyze(workspace: Path, contract: str, tx_count: int = 2, timeout_s: int = 180) -> tuple[ToolRun, list[dict]]:
    art = _artifact(workspace, contract)
    if art is None:
        return ToolRun(tool="mythril", command=[], ok=False,
                       summary=f"no Foundry artifact for {contract}; build first"), []
    data = json.loads(art.read_text())
    bytecode = (data.get("bytecode") or {}).get("object", "")
    if not bytecode or bytecode == "0x":
        return ToolRun(tool="mythril", command=[], ok=False, summary=f"{contract} has no bytecode"), []
    code_file = workspace / "out" / f"{contract}.creation.hex"
    code_file.write_text(bytecode.removeprefix("0x"))
    cmd = ["myth", "analyze", "-f", str(code_file), "-o", "json", "-t", str(tx_count),
           "--execution-timeout", str(timeout_s), "--solver-timeout", "20000"]
    tr, out, err = run("mythril", cmd, cwd=workspace, timeout=timeout_s + 120)
    if not tr.available:
        return tr, []
    try:
        res = json.loads(out[out.find("{"):]) if "{" in out else {}
    except json.JSONDecodeError:
        res = {}
    issues = []
    for i in res.get("issues", []) or []:
        issues.append({
            "title": i.get("title"),
            "swc": i.get("swc-id"),
            "severity": i.get("severity"),
            "function": i.get("function"),
            "description": (i.get("description") or "")[:900],
            "tx_sequence": json.dumps(i.get("tx_sequence"))[:800] if i.get("tx_sequence") else None,
        })
    tr.ok = bool(res.get("success", bool(res)))
    tr.summary = (f"mythril: {len(issues)} issue(s)" if tr.ok
                  else f"mythril failed: {(res.get('error') or err)[-400:]}")
    return tr, issues
