"""Slither adapter: static analysis with normalized, de-duplicated findings."""

from __future__ import annotations

import json
from pathlib import Path

from breachzero.events import traced
from breachzero.models import ToolRun
from breachzero.tools.base import run

IMPACT_ORDER = {"High": 4, "Medium": 3, "Low": 2, "Informational": 1, "Optimization": 0}
NOISY = {"solc-version", "pragma", "naming-convention", "too-many-digits", "immutable-states",
         "constable-states", "dead-code", "cache-array-length"}


@traced("slither")
def analyze(workspace: Path, timeout: int = 600) -> tuple[ToolRun, list[dict]]:
    cmd = ["slither", ".", "--json", "-", "--filter-paths", "lib/|test/|Deployed.sol",
           "--exclude-dependencies", "--foundry-compile-all"]
    tr, out, err = run("slither", cmd, cwd=workspace, timeout=timeout)
    if not tr.available:
        return tr, []
    try:
        data = json.loads(out[out.find("{"):]) if "{" in out else {}
    except json.JSONDecodeError:
        data = {}
    if not data.get("success", False) and not data.get("results"):
        tr.ok = False
        tr.summary = f"slither failed: {(data.get('error') or err)[-500:]}"
        return tr, []
    findings = []
    for d in (data.get("results") or {}).get("detectors", []):
        if d.get("check") in NOISY:
            continue
        elems = []
        for e in d.get("elements", []):
            sm = e.get("source_mapping") or {}
            if e.get("type") in {"function", "node", "variable", "contract"}:
                parent = (e.get("type_specific_fields") or {}).get("parent", {}) or {}
                label = e.get("name", "")
                if parent.get("name") and e.get("type") in {"function", "node"}:
                    label = f"{parent.get('name')}.{label}" if e.get("type") == "function" else label
                elems.append(f"{label} ({sm.get('filename_relative', '')}:{(sm.get('lines') or [0])[0]})")
        findings.append({
            "check": d.get("check"),
            "impact": d.get("impact"),
            "confidence": d.get("confidence"),
            "description": (d.get("description") or "").strip()[:1200],
            "locations": elems[:6],
        })
    findings.sort(key=lambda f: (-IMPACT_ORDER.get(f["impact"], 0), f["check"]))
    tr.ok = True
    counts: dict[str, int] = {}
    for f in findings:
        counts[f["impact"]] = counts.get(f["impact"], 0) + 1
    tr.summary = "slither: " + (", ".join(f"{v} {k}" for k, v in counts.items()) or "no findings")
    return tr, findings
