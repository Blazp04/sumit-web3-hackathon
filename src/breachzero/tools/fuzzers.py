"""Echidna and Medusa adapters for property-based fuzzing campaigns.

Harness convention (shared by both fuzzers): a contract in test/fuzz/ whose boolean
property functions are prefixed `echidna_` (Medusa is configured to accept the same
prefix) and which deploys the target in its constructor. Assertion failures also count.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from breachzero.events import traced
from breachzero.models import ToolRun
from breachzero.tools.base import run, tail

MEDUSA_CONFIG = {
    "fuzzing": {
        "workers": 4, "workerResetLimit": 50, "timeout": 60, "testLimit": 0, "shrinkLimit": 2000,
        "callSequenceLength": 50, "corpusDirectory": "medusa-corpus", "coverageEnabled": True, "coverageFormats": [],
        "targetContracts": [], "predeployedContracts": {}, "targetContractsBalances": [],
        "constructorArgs": {}, "deployerAddress": "0x30000",
        "senderAddresses": ["0x10000", "0x20000", "0x30000"],
        "blockNumberDelayMax": 60480, "blockTimestampDelayMax": 604800, "transactionGasLimit": 12500000,
        "testing": {
            "stopOnFailedTest": True, "stopOnFailedContractMatching": False, "stopOnNoTests": True,
            "testAllContracts": False, "testViewMethods": True, "verbosity": 1,
            "assertionTesting": {"enabled": True},
            "propertyTesting": {"enabled": True, "testPrefixes": ["echidna_", "property_"]},
            "optimizationTesting": {"enabled": False, "testPrefixes": ["optimize_"]},
            "targetFunctionSignatures": [], "excludeFunctionSignatures": [],
        },
        "chainConfig": {
            "codeSizeCheckDisabled": True,
            "cheatCodes": {"cheatCodesEnabled": True, "enableFFI": False},
            "skipAccountChecks": True,
            "forkConfig": {"forkModeEnabled": False, "rpcUrl": "", "rpcBlock": 1, "poolSize": 20},
        },
    },
    "compilation": {"platform": "crytic-compile",
                    "platformConfig": {"target": ".", "solcVersion": "", "exportDirectory": "",
                                       "args": ["--foundry-compile-all"]}},
    "slither": {"useSlither": False, "cachePath": "slither_results.json", "args": []},
    "logging": {"level": "info", "logDirectory": "", "noColor": True},
}


@traced("echidna", lambda workspace, contract, test_limit=20000, timeout_s=120, mode="property":
        {"target": contract, "budget_s": timeout_s})
def echidna(workspace: Path, contract: str, test_limit: int = 20000, timeout_s: int = 120,
            mode: str = "property") -> tuple[ToolRun, dict]:
    from breachzero.sandbox.workspace import Workspace
    cfg = Workspace(workspace.parent).write_echidna_config(test_limit=test_limit, timeout=timeout_s)
    cmd = ["echidna", ".", "--contract", contract, "--config", str(cfg), "--test-mode", mode,
           "--format", "text", "--workers", "2"]
    tr, out, err = run("echidna", cmd, cwd=workspace, timeout=timeout_s + 240)
    text = out + "\n" + err
    results = {}
    for m in re.finditer(r"^(\S+?):\s*(passing|failed!?.*|fuzzing.*|error.*)$", text, re.MULTILINE):
        name, status = m.group(1), m.group(2)
        if name.startswith(("echidna_", "property_")) or "(" in name:
            results[name] = "failed" if status.startswith("failed") else (
                "passing" if status.startswith("passing") else status)
    failed = [k for k, v in results.items() if v == "failed"]
    tr.ok = tr.available and bool(results)
    if not tr.available:
        return tr, {}
    if not results:
        tr.summary = "echidna produced no property results: " + tail(text, 600)
    else:
        tr.summary = f"echidna: {len(failed)} failed / {len(results)} properties"
    return tr, {"properties": results, "failed": failed, "log": tail(text, 3500)}


@traced("medusa", lambda workspace, contract, timeout_s=90: {"target": contract, "budget_s": timeout_s})
def medusa(workspace: Path, contract: str, timeout_s: int = 90) -> tuple[ToolRun, dict]:
    cfg = json.loads(json.dumps(MEDUSA_CONFIG))
    cfg["fuzzing"]["targetContracts"] = [contract]
    cfg["fuzzing"]["timeout"] = timeout_s
    cfg_path = workspace / "medusa.json"
    cfg_path.write_text(json.dumps(cfg, indent=2))
    cmd = ["medusa", "fuzz", "--config", str(cfg_path), "--no-color"]
    tr, out, err = run("medusa", cmd, cwd=workspace, timeout=timeout_s + 300)
    if not tr.available:
        return tr, {}
    text = out + "\n" + err
    passed = re.findall(r"\[PASSED\]\s+(?:Property|Assertion) Test:\s*(\S+)", text)
    failed = re.findall(r"\[FAILED\]\s+(?:Property|Assertion) Test:\s*(\S+)", text)
    m = re.search(r"Test summary:\s*(\d+) test\(s\) passed,\s*(\d+) test\(s\) failed", text)
    tr.ok = bool(passed or failed or m)
    if m:
        tr.summary = f"medusa: {m.group(2)} failed, {m.group(1)} passed"
    elif tr.ok:
        tr.summary = f"medusa: {len(failed)} failed, {len(passed)} passed"
    else:
        tr.summary = "medusa produced no test results: " + tail(text, 600)
    return tr, {"passed": passed, "failed": failed, "log": tail(text, 3500)}
