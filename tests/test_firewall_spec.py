"""Firewall layer 1: the guard spec, the instrumenter and the replay.

Most tests build real Foundry workspaces: the instrumenter is only right if the compiler accepts
what it writes, and the replay is only honest if forge's own output is what gets classified. The
purpose-built contracts below each exist to force one behaviour (a calibration, a rejected
candidate, each of the three exploit classes, each refusal).
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
from pathlib import Path

import pytest

from breachzero import events
from breachzero.firewall import generate as G
from breachzero.firewall import instrument as ins
from breachzero.firewall.instrument import InstrumentRefused, Program
from breachzero.firewall.spec import (CONFIG_FIELDS, UINT128_MAX, GuardedFunction, GuardSpec, Invariant, Origin,
                                      config_problems, show_limit, show_wei)
from breachzero.models import Category, Finding, FindingStatus, Severity
from breachzero.sandbox.workspace import ROOT, Workspace
from breachzero.tools.base import which

FIX = Path(__file__).parent / "fixtures"
EXAMPLES = ROOT / "examples"
ETH = 10 ** 18

needs_forge = pytest.mark.skipif(which("forge") is None, reason="Foundry is not installed")
needs_audit_tools = pytest.mark.skipif(not all(which(t) for t in ("forge", "anvil", "echidna", "medusa")),
                                       reason="Foundry/Echidna/Medusa not installed")

HEADER = "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.24;\n"
TEST_HEADER = HEADER + 'import "forge-std/Test.sol";\n'


def make_ws(tmp_path: Path, sources: dict[str, str], functional: dict[str, str] | None = None,
            security: dict[str, str] | None = None) -> Workspace:
    """An audit workspace as the pipeline leaves it: sources, tests and the v0 snapshot."""
    inbox = tmp_path / "in"
    inbox.mkdir(exist_ok=True)
    paths = []
    for kind, files in (("src", sources), ("functional", functional or {})):
        for name, text in files.items():
            (inbox / name).write_text(text)
            paths.append((kind, inbox / name))
    ws = Workspace.create(tmp_path / "run", [p for k, p in paths if k == "src"], [p for k, p in paths if k == "functional"])
    for name, text in (security or {}).items():
        (ws.path / "test/security" / name).write_text(text)
    ws.snapshot(0)
    return ws


def sample_ws(tmp_path: Path, contract: Path, tests: Path) -> Workspace:
    ws = Workspace.create(tmp_path / "run", [contract], [tests])
    ws.snapshot(0)
    return ws


def finding(fid: str, category: Category, affected: str, test_file: str, test_name: str) -> Finding:
    return Finding(id=fid, title=fid, severity=Severity.HIGH, category=category, status=FindingStatus.CONFIRMED,
                   affected=[affected], description="d", impact="i",
                   regression_test=f"test/security/{test_file}", regression_test_name=test_name)


def generate(ws: Workspace, findings=None, rules=None) -> GuardSpec:
    return G.generate_guard(run_dir=ws.run_dir, ws=ws, run_id="test-run", mode="tools", findings=findings or [],
                            rules=rules or [])


def guard_modifiers(workspace: Path) -> tuple[dict[str, set[str]], str]:
    """{signature: guard modifiers on it} for every entry point of the guarded twin, read from its AST."""
    target = ins.pick_target(Program.load(workspace))
    out = {}
    for e in target.entries():
        names = {m["modifierName"]["name"] for m in e.node.get("modifiers", [])}
        out[e.signature] = names & {"guarded", "guardedPrivileged"}
    return out, target.name


def constructor_inputs(workspace: Path, file: str, name: str) -> list:
    abi = json.loads((workspace / "out" / file / f"{name}.json").read_text())["abi"]
    return [(i["type"], i["name"]) for item in abi if item["type"] == "constructor" for i in item["inputs"]]


def open_lab(ws: Workspace):
    """The lab up to the point where the twin can be written: control built, target classified."""
    lab = G.GuardLab(ws.run_dir / "guard", ws)
    target, analysis, entries = G.draft_for(lab, None)
    found = ins.survey(target)
    functions = [analysis.classify(e, found.left_open) for e in entries]
    return lab, G.Draft(lab, target, found, analysis, functions)


# ------------------------------------------------------------------ no compiler needed
def test_spec_json_is_small_and_round_trips():
    spec = GuardSpec(origin=Origin(run_id="r", mode="tools", generated_at="t"),
                     functions=[GuardedFunction(signature="withdraw(uint256)", selector="0x2e1a7d4d", cls="outflow",
                                                scope="withdrawals", guarded=True, attestation_gated=False,
                                                reason="sends ETH out")],
                     invariants=[Invariant(id="solvency", description="d", condition="address(this).balance >= total")])
    data = json.loads(spec.to_json())
    assert data["version"] == 2 and data["status"] == "generated"       # 2: written for guard v2
    assert data["functions"][0]["class"] == "outflow" and "cls" not in data["functions"][0]
    assert data["invariants"][0]["status"] == "unvalidated"
    again = GuardSpec.from_json(spec.to_json())
    assert again == spec and again.function("withdraw(uint256)").cls == "outflow"
    assert (show_wei(4 * ETH), show_wei(ETH // 4), show_wei(2 ** 128 - 1), show_wei(0)) == ("4 ETH", "0.25 ETH", "off", "0")
    assert (show_wei(1), show_limit("capFloor", 1)) == ("1 wei", "1 wei")
    # A ceiling of zero is no ceiling; a threshold at the largest uint128 is off.
    assert (show_limit("capCeiling", 0), show_limit("capCeiling", str(ETH)), show_limit("holdThreshold", UINT128_MAX)) == (
        "none", "1 ETH", "off")


def test_limit_fields_are_the_fields_of_the_compiled_guard_config():
    """The spec's limits are GuardConfig field by field, so the list is checked against the interface that
    Foundry compiled: a field added to or dropped from the contract fails here, not in a generated twin."""
    from breachzero.firewall import abi as A
    from breachzero.firewall import deploy as D

    if not A.available():
        pytest.skip("firewall contracts are not built; run `forge build` in contracts/")
    assert list(CONFIG_FIELDS) == D._struct_fields("config")
    assert "cancelMemory" not in CONFIG_FIELDS and CONFIG_FIELDS[-1] == "capCeiling"
    for config in (G.DEFAULT_CONFIG, G.LIMITS_OFF):
        assert list(config) == list(CONFIG_FIELDS) and config_problems(config, G.CONFIG_DELAY) == []
    assert set(G.DEFAULT_HOW) == set(CONFIG_FIELDS)
    # The strict start: every cap on, over the smallest floor the guard accepts. "Off" is never zero.
    assert G.DEFAULT_CONFIG["capFloor"] == G.MIN_CAP_FLOOR == 1 and G.DEFAULT_CONFIG["capCeiling"] == 0
    assert G.LIMITS_OFF["attestThreshold"] == G.LIMITS_OFF["holdThreshold"] == UINT128_MAX


V1_STYLE = [      # what a v1 configuration could say and v2 refuses, with the reason the guard gives
    ({"capFloor": 0}, 86_400, "capFloor"),
    ({"attestThreshold": 0, "holdThreshold": 0}, 86_400, "attestThreshold"),
    ({"windowSeconds": 0}, 86_400, "windowSeconds"),
    ({"windowSeconds": 0, "windowCapBps": 0}, 86_400, "windowSeconds"),       # tx and block caps need the window too
    ({"capCeiling": 5 * ETH}, 86_400, "capCeiling"),                           # below the floor of 10 ETH
    ({"holdThreshold": ETH}, 86_400, "holdThreshold"),                         # below the attestation threshold
    ({}, 600, "configDelay"),
    ({}, 31 * 86_400, "configDelay"),
    ({"txCapBps": 0, "blockCapBps": 0, "windowCapBps": 0, "capFloor": 0, "windowSeconds": 0}, 3_600, None),
    ({"attestThreshold": UINT128_MAX, "holdThreshold": UINT128_MAX}, 30 * 86_400, None),
    ({"capCeiling": 10 * ETH}, 86_400, None),
]


def test_a_configuration_is_checked_the_way_the_guard_checks_it(fw):
    """`config_problems` exists so that a configuration the guard would revert on never reaches a twin.
    It is only worth having if it agrees with the contract, so each case is put to a real constructor."""
    from breachzero.firewall import abi as A
    from breachzero.firewall import deploy as D

    factory = fw.w3.eth.contract(abi=A.abi("GuardedVault"), bytecode=A.bytecode("GuardedVault"))
    roles = D.roles_tuple(D.roles_struct(fw.dep.roles))
    for change, delay, reason in V1_STYLE:
        config = {**D.DEMO_CONFIG, **change}
        data = factory.constructor(fw.dep.roles["spare"], roles, D.config_tuple(config), delay).data_in_transaction
        res = fw.w3.provider.make_request("eth_call", [{"from": fw.dep.roles["governance"], "data": data}, "latest"])
        err = A.decode_error(res["error"]["data"]) if "error" in res else None
        said = config_problems(config, delay)
        if reason is None:
            assert err is None and said == [], (change, err, said)
        else:
            assert (err["name"], err["args"]["reason"]) == ("ConfigInvalid", reason), (change, err)
            assert said and said[0].startswith(reason + " must be"), (change, said)


def test_version_pragma_is_found_outside_comments_and_strings():
    src = (b"// pragma solidity ^0.4.0;\n/* pragma solidity 0.5.0; */\n"
           b"pragma  solidity >=0.8.0 <0.9.0;\nstring constant S = \"pragma solidity 0.1.0;\";\n")
    found = ins.find_version_pragmas(src)
    assert [p.expression for p in found] == [">=0.8.0 <0.9.0"]
    assert src[found[0].start:found[0].end] == b"pragma  solidity >=0.8.0 <0.9.0;"


@pytest.mark.parametrize("expression,version,admitted", [
    ("^0.8.24", (0, 8, 28), True), ("^0.8.24", (0, 8, 23), False), ("^0.8.24", (0, 9, 0), False),
    ("0.8.20", (0, 8, 28), False), ("=0.8.20", (0, 8, 20), True), (">=0.8.0 <0.8.25", (0, 8, 28), False),
    (">=0.7.0 <0.9.0", (0, 8, 39), True), ("~0.8.19", (0, 8, 28), True), ("^0.7.6", (0, 8, 28), False),
    ("0.8.20 || ^0.8.26", (0, 8, 28), True), (">=0.8.0", (0, 8, 28), True), ("0.8.19 - 0.8.22", (0, 8, 28), False),
])
def test_pragma_ranges(expression, version, admitted):
    assert ins.pragma_admits(expression, version) is admitted


def test_pragma_is_raised_only_when_it_has_to_be_and_never_across_a_breaking_release():
    usable = HEADER.encode() + b"contract A {}\n"
    assert ins.raise_pragma(usable) == (usable, None)

    pinned = b"// SPDX-License-Identifier: MIT\npragma solidity 0.8.20;\ncontract A {}\n"
    raised, note = ins.raise_pragma(pinned)
    assert b"pragma solidity ^0.8.28;" in raised and b"0.8.20" not in raised
    assert "raised from `0.8.20` to `^0.8.28`" in note and "transient storage" in note

    with pytest.raises(InstrumentRefused, match="breaking compiler release"):
        ins.raise_pragma(b"pragma solidity ^0.7.6;\ncontract A {}\n")


def test_replay_settings_sit_on_top_of_the_audit_sandbox_profile():
    from breachzero.sandbox.workspace import FOUNDRY_TOML

    toml = G.replay_toml(FOUNDRY_TOML, "cancun")
    for kept in ("ffi = false", 'fs_permissions = [{ access = "read", path = "./src" }', "[fuzz]", "[invariant]"):
        assert kept in toml
    assert "isolate = true" in toml and 'evm_version = "cancun"' in toml and "ast = true" in toml
    assert "rpc_endpoints" not in toml
    assert G.replay_toml(toml, "prague").count("isolate = true") == 1      # applying it twice changes nothing


@pytest.mark.parametrize("rule,problem", [
    ({"id": "Fee Recipient", "condition": "feeRecipient != address(0)"}, "id must be lower-case"),
    ({"id": "x", "condition": "true)) revert X(); if ((true"}, "single expression"),
    ({"id": "x", "condition": "true) || (false"}, "unbalanced"),
    ({"id": "x", "condition": "a == b; selfdestruct(payable(msg.sender))"}, "single expression"),
    ({"id": "x", "condition": "vm.ffi(cmd).length == 0"}, "forbidden cheatcode"),
    ({"id": "x", "condition": "a == b", "captures": [{"name": "pre", "type": "uint256", "expression": "a"}]}, "not a usable identifier"),
    ({"id": "x", "condition": "a == b", "captures": [{"name": "a0", "type": "string", "expression": "a"}]}, "not a Solidity value type"),
    ({"id": "x", "condition": "a == b", "captures": [{"name": "a0", "type": "uint256", "expression": "a} function f() public {"}]}, "single expression"),
    ({"id": "x", "condition": ""}, "empty expression"),
])
def test_a_proposed_rule_has_to_stay_one_expression(rule, problem):
    assert any(problem in p for p in G.check_rule(rule)), G.check_rule(rule)


def test_a_well_formed_rule_passes_the_static_check():
    rule = {"id": "fee-recipient-set", "description": "d", "condition": "feeRecipient != address(0) && (a[0] >= b)",
            "captures": [{"name": "ownerBefore", "type": "address", "expression": "owner"}]}
    assert G.check_rule(rule) == []


# The three-way classification, on forge results built by hand. `ERRORS` is the guard's own error list.
ERRORS = G.GuardErrors([{"type": "error", "name": "GuardReentrancy", "inputs": []},
                        {"type": "error", "name": "InvariantViolated", "inputs": [{"name": "id", "type": "bytes32"}]}])
REENTRANCY = "0x" + next(s for s, i in ERRORS.by_selector.items() if i["name"] == "GuardReentrancy")
INVARIANT = ("0x" + next(s for s, i in ERRORS.by_selector.items() if i["name"] == "InvariantViolated")
             + b"admin.owner".ljust(32, b"\0").hex())


def result(passed: bool, reason: str = "", **kw) -> G.TestResult:
    return G.TestResult("test/security/X.t.sol", "X", "test_x()", passed, reason, **kw)


def test_guard_errors_are_decoded_from_revert_data_and_from_forge_text():
    assert ERRORS.decode(INVARIANT) == {"name": "InvariantViolated", "args": {"id": "admin.owner"}}
    assert ERRORS.decode("0x08c379a0" + "00" * 64) is None and ERRORS.decode("0x") is None
    assert G.describe(ERRORS.decode(INVARIANT)) == "InvariantViolated(id=admin.owner)"
    # What forge prints for a custom error it can decode, and for one it cannot.
    assert ERRORS.from_reason("InvariantViolated(0x61646d696e2e6f776e6572)")["name"] == "InvariantViolated"
    assert ERRORS.from_reason("custom error " + REENTRANCY)["name"] == "GuardReentrancy"
    assert ERRORS.from_reason("custom error 0xdeadbeef") is None
    assert ERRORS.from_reason("assertion failed: 1 != 2") is None and ERRORS.from_reason("not owner") is None


def test_exploit_classification_table():
    control = result(False, "vault lost funds: 7 != 10")
    seen = [{"name": "GuardReentrancy", "args": {}, "stage": "execution", "to_root": False}]
    classify = lambda guarded, **kw: G.classify_exploit(kw.pop("control", control), guarded, ERRORS, **kw)

    # Passes with a guard revert in the trace: blocked, and the error is named.
    verdict, how, errors = classify(result(True, traced=True, guard_reverts=seen))
    assert verdict == "blocked" and errors == ["GuardReentrancy()"] and "passes with the guard on" in how
    # Fails BECAUSE the guard reverted the attack: the test ended on a guard error.
    verdict, how, errors = classify(result(False, "InvariantViolated(0x61)", traced=True, root_revert=INVARIANT))
    assert verdict == "blocked" and errors == ["InvariantViolated(id=admin.owner)"] and "did not expect a revert" in how
    # The same without traces: forge's failure text is all there is.
    assert classify(result(False, "GuardReentrancy()"))[0] == "blocked"
    # The guard's revert was re-wrapped by the contract's own require on the way up.
    carried = [{"name": "GuardReentrancy", "args": {}, "stage": "execution", "to_root": True}]
    verdict, how, errors = classify(result(False, "send failed", traced=True, root_revert="0x08c379a0", guard_reverts=carried))
    assert verdict == "blocked" and errors == ["GuardReentrancy()"] and "send failed" in how
    # The exploit still works: the safe-behaviour assertion fails, with other numbers or the same.
    assert classify(result(False, "vault lost funds: 8 != 10", traced=True, root_revert="0xeeaa9e6f", assertion=True))[0] == "not_blocked"
    assert classify(result(False, "vault lost funds: 3 != 10"))[0] == "not_blocked"
    # A caught guard revert does not make a failing assertion a block.
    assert classify(result(False, "vault lost funds: 7 != 10", traced=True, assertion=True, guard_reverts=seen))[0] == "not_blocked"

    # Never folded into blocked:
    assert classify(result(True, traced=True))[0] == "inconclusive"                     # passes, no guard check fired
    assert classify(result(False, "EvmError: OutOfGas", traced=True, root_revert="0x"))[0] == "inconclusive"
    assert classify(None)[0] == "inconclusive"                                           # did not run
    assert classify(None, guarded_error="Error (7576): Undeclared identifier")[0] == "inconclusive"
    assert classify(result(True, traced=True, guard_reverts=seen), control=result(True))[0] == "inconclusive"
    assert classify(result(True, traced=True, guard_reverts=seen), control=None)[0] == "inconclusive"
    setup = G.TestResult("test/security/X.t.sol", "X", "setUp()", False, "GuardReentrancy()", traced=True, root_revert=REENTRANCY)
    verdict, how, _ = classify(None, setup=setup)
    assert verdict == "inconclusive" and "never attempted" in how
    # Without any trace a passing test is still a block, but nothing is named.
    assert classify(result(True)) == ("blocked", "the test passes with the guard on (no call trace, so the guard error is not named)", [])


def test_functional_classification_table():
    ok = G.TestResult("test/functional/F.t.sol", "F", "test_f()", True)
    fail = lambda reason, **kw: G.TestResult("test/functional/F.t.sol", "F", "test_f()", False, reason, **kw)
    assert G.classify_functional(ok, ok, ERRORS) == ("passes", None)
    assert G.classify_functional(ok, fail("GuardReentrancy()", traced=True, root_revert=REENTRANCY), ERRORS)[0] == "broken_by_guard"
    assert G.classify_functional(ok, fail("price: 1 != 2", traced=True, root_revert="0xeeaa9e6f"), ERRORS)[0] == "failed_otherwise"
    assert G.classify_functional(fail("price: 1 != 2"), fail("price: 1 != 2"), ERRORS)[0] == "failed_otherwise"
    assert G.classify_functional(ok, None, ERRORS, guarded_error="Error: x")[0] == "failed_otherwise"


def test_forge_json_is_read_with_its_traces():
    def node(idx, parent, ok, output, address="0x00000000000000000000000000000000000000aa", children=()):
        return {"idx": idx, "parent": parent, "children": list(children),
                "trace": {"success": ok, "output": output, "address": address}}

    arena = [node(0, None, False, "0x08c379a0", children=[1, 4]),            # the test function: ends on Error(string)
             node(1, 0, False, "0x08c379a0", children=[2]),                  # attack(): the vault's own require
             node(2, 1, False, REENTRANCY, children=[3]),                    # a frame that passes the guard error up
             node(3, 2, False, REENTRANCY),                                  # where the guard reverted
             node(4, 0, False, "0xeeaa9e6f", address=G.VM_ADDRESS)]          # a forge-std assertion
    payload = {"test/security/X.t.sol:X": {"test_results": {
        "test_x()": {"status": "Failure", "reason": "send failed", "traces": [["Execution", {"arena": arena}]]},
        "test_skipped()": {"status": "Skipped", "reason": None, "traces": []}}},
        "test/security/Y.t.sol:Y": {"test_results": {"setUp()": {"status": "Failure", "reason": "boom", "traces": []}}}}
    run = G.parse_forge(json.dumps(payload), "", ERRORS, ["forge", "test"])
    assert run.ok and [t.name for t in run.tests] == ["test_x()"]
    t = run.find("test/security/X.t.sol", "test_x")
    assert t.traced and t.assertion and t.root_revert == "0x08c379a0"
    assert t.guard_reverts == [{"name": "GuardReentrancy", "args": {}, "stage": "execution", "to_root": True}]
    assert run.setup_failure("test/security/Y.t.sol").reason == "boom"

    failed = G.parse_forge("", "Compiler run failed:\nError (7576): Undeclared identifier.\n  --> test/security/X.t.sol:9:5:\n",
                           ERRORS, ["forge", "test"])
    assert not failed.ok and "Undeclared identifier" in failed.error and G._error_files(failed.raw_error) == {"test/security/X.t.sol"}
    assert G.parse_forge("No tests match the provided pattern", "", ERRORS, []).ok


# ------------------------------------------------------------------ instrumenting the samples
SAMPLES = {
    "CommunityVault": (EXAMPLES / "contracts/CommunityVault.sol", EXAMPLES / "tests/CommunityVault.functional.t.sol", {
        "deposit()": "inflow", "withdraw(uint256)": "outflow", "setFeeRecipient(address)": "privileged",
        "setFee(uint256)": "privileged", "transferOwnership(address)": "privileged", "pause()": "privileged",
        "sweepExcess(address)": "privileged", "receive()": "inflow"}),
    "YieldPool": (EXAMPLES / "contracts/YieldPool.sol", EXAMPLES / "tests/YieldPool.functional.t.sol", {
        "fundRewards()": "inflow", "stake()": "inflow", "pendingReward(address)": "view", "claim()": "outflow",
        "unstake(uint256)": "outflow"}),
    "NameRegistry": (FIX / "NameRegistry.sol", FIX / "NameRegistry.functional.t.sol", {
        "register(bytes32)": "inflow", "withdraw()": "privileged", "setPrice(uint256)": "privileged"}),
}


@needs_forge
@pytest.mark.parametrize("name", sorted(SAMPLES))
def test_sample_is_classified_and_its_twin_guards_exactly_what_the_spec_says(tmp_path, name):
    contract, tests, classes = SAMPLES[name]
    ws = sample_ws(tmp_path, contract, tests)
    lab, draft = open_lab(ws)

    assert {f.signature: f.cls for f in draft.functions} == classes
    for f in draft.functions:
        assert f.reason and f.guarded == (f.cls != "view" and f.signature != "receive()")
        assert f.attestation_gated == (f.cls == "privileged")
        assert (f.scope is None) == (not f.guarded)

    twin = lab.write_guarded(draft.plan(G.LIMITS_OFF, []), draft.found)
    run = lab.test("guarded", traces=False)
    assert run.ok, run.error                                         # the twin compiles
    assert all(t.passed for t in run.tests), [(t.name, t.reason) for t in run.tests if not t.passed]

    modifiers, twin_name = guard_modifiers(lab.guarded)
    assert twin_name == name                                                             # same contract name
    assert {s for s, m in modifiers.items() if m} == {f.signature for f in draft.functions if f.guarded}
    assert all(m <= {"guarded"} for m in modifiers.values())                             # replay build: plain modifier
    assert set(twin.guarded) == {f.signature for f in draft.functions if f.guarded}
    file = contract.name
    assert constructor_inputs(lab.guarded, file, name) == constructor_inputs(lab.control, file, name)
    assert twin.constructor == "existing" and f"contract {name} is BreachZeroGuard" in twin.source
    # The configuration is written field by field in the order of the v2 struct, and the twin tells the
    # guard that it has no hold path.
    written = re.findall(r"config\.(\w+) = ", twin.source)
    assert written == list(CONFIG_FIELDS) and "cancelMemory" not in twin.source
    assert "config.capCeiling = 0;" in twin.source and "config.attestThreshold = type(uint128).max;" in twin.source
    assert "function _guardHasHolds() internal pure override returns (bool) {\n        return false;" in twin.source

    # Nothing of the original was removed or reordered: the original lines are still there, in order.
    remaining = iter(twin.source.splitlines())
    if name != "YieldPool":      # YieldPool's claim() is split; its header line legitimately changes
        for line in filter(str.strip, contract.read_text().splitlines()):
            # A function header gains a modifier and the contract header a base; every other line is untouched.
            head = (line.split("(")[0] + "(" if line.lstrip().startswith("function ")
                    else line.split("{")[0].rstrip() if line.startswith("contract ") else line)
            assert any(head in candidate for candidate in remaining), f"lost or moved: {line}"

    if name == "YieldPool":
        # claim() is also called by unstake(): its body moved behind a guarded wrapper, the call site follows.
        assert twin.split == ["claim()"]
        assert "function claim() guarded(\"withdrawals\") public {\n        __bzInner_claim();" in twin.source
        assert "function __bzInner_claim() internal {" in twin.source
        assert twin.source.count("__bzInner_claim();") == 2 and "\n        claim();" not in twin.source

    if name == "CommunityVault":
        # The production form: the thresholds as the spec lists them, and privileged functions always
        # need an attestation. It is run, not only compiled: the guard checks its configuration in the
        # constructor, so a configuration it refuses would fail every test in setUp().
        plan = draft.plan(G.DEFAULT_CONFIG, [])
        plan.replay, plan.config = False, dict(G.DEFAULT_CONFIG)
        lab.write_guarded(plan, draft.found)
        # From scratch: an incremental build numbers the AST again, and the numbers in the artifacts it does
        # not rewrite (the guard's own) then no longer match, which is what `guard_modifiers` reads.
        for stale in ("out", "cache"):
            shutil.rmtree(lab.guarded / stale, ignore_errors=True)
        _, _, ok = lab._forge(lab.guarded, ["build"])
        assert ok
        modifiers, _ = guard_modifiers(lab.guarded)
        assert modifiers["setFee(uint256)"] == {"guardedPrivileged"} and modifiers["withdraw(uint256)"] == {"guarded"}
        produced = (lab.guarded / "src" / file).read_text()
        assert "config.attestThreshold = 5000000000000000000;" in produced and "config.capFloor = 1;" in produced
        run = lab.test("guarded", traces=True, match_path="test/functional/*")
        assert run.ok and run.setups == {}, run.error or [t.reason for t in run.setups.values()]
        by_name = {t.bare: t for t in run.tests}
        # A member's own deposit comes back without a cap or an attestation; the owner's first call does not.
        assert by_name["test_depositAndWithdrawChargesFee"].passed
        refused = G.failing_guard_error(by_name["test_ownerCanConfigure"], lab.errors)
        assert refused["name"] == "AttestationRequired"


@needs_forge
def test_a_function_is_never_left_without_a_guard_silently(tmp_path):
    ws = sample_ws(tmp_path, FIX / "NameRegistry.sol", FIX / "NameRegistry.functional.t.sol")
    lab, draft = open_lab(ws)
    plan = draft.plan(G.LIMITS_OFF, [])
    del plan.scopes["setPrice(uint256)"]
    with pytest.raises(InstrumentRefused, match=r"no scope for setPrice\(uint256\)"):
        ins.instrument(draft.target, plan, draft.found)
    plan = draft.plan(G.LIMITS_OFF, [])
    plan.scopes["ghost()"] = "admin"
    with pytest.raises(InstrumentRefused, match="does not expose"):
        ins.instrument(draft.target, plan, draft.found)


# One file with everything the instrumenter has to get right at once.
SHOP = HEADER + """
// Ünïcödé ✓ the compiler counts bytes, so every offset after this line differs from the character offset.

interface IPriced { function price() external view returns (uint256); }

library Halves { function half(uint256 x) internal pure returns (uint256) { return x / 2; } }

contract Helper { function ping() external pure returns (uint256) { return 1; } }

abstract contract Base {
    address public owner = msg.sender;
    uint256 public counter;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    function bump() external virtual returns (uint256) {
        counter += 1;
        return counter;
    }

    function baseOnly(uint256 x) external onlyOwner {
        counter = x;
    }
}

contract Shop is Base, IPriced {
    using Halves for uint256;

    uint256 public override price = 1 ether;
    mapping(address => uint256) public credit;
    bool public paused;

    modifier whenOpen() {
        require(!paused, "closed");
        _;
    }

    function buy() external payable whenOpen returns (uint256 units) {
        units = msg.value / price;
        credit[msg.sender] += units;
    }

    /// @notice Pays `units` back at the current price.
    function refund(uint256 units) public whenOpen returns (uint256 paid) {
        credit[msg.sender] -= units;
        paid = units * price;
        payable(msg.sender).transfer(paid);
    }

    function refundAll() external returns (uint256) {
        return refund(credit[msg.sender]);
    }

    function bump() external override returns (uint256) {
        counter += 2;
        return counter;
    }

    function setPrice(uint256 p) external onlyOwner {
        price = p;
    }

    function pause() external onlyOwner {
        paused = true;
    }

    // Shares its name with the guard's unpause(bytes32): an overload, not a collision.
    function unpause() external onlyOwner {
        paused = false;
    }

    function quote(uint256 units) external view returns (uint256) {
        return (units * price).half() * 2;
    }

    receive() external payable {}

    fallback() external payable {
        credit[msg.sender] += 1;
    }
}
"""

SHOP_TESTS = TEST_HEADER + """import "../../src/Shop.sol";

contract ShopFunctional is Test {
    Shop shop;
    address alice = makeAddr("alice");

    function setUp() public {
        shop = new Shop();
        vm.deal(alice, 10 ether);
    }

    function test_buyThenRefundSome() public {
        vm.startPrank(alice);
        assertEq(shop.buy{value: 4 ether}(), 4);
        assertEq(shop.refund(1), 1 ether);
        assertEq(shop.refundAll(), 3 ether);
        vm.stopPrank();
        assertEq(shop.credit(alice), 0);
        assertEq(alice.balance, 10 ether);
    }

    function test_ownerAdministers() public {
        shop.setPrice(2 ether);
        assertEq(shop.quote(3), 6 ether);
        shop.pause();
        vm.prank(alice);
        vm.expectRevert();
        shop.buy{value: 2 ether}();
        shop.unpause();
        shop.baseOnly(7);
        assertEq(shop.bump(), 9);
    }

    function test_plainEthAndFallback() public {
        vm.prank(alice);
        (bool ok, ) = address(shop).call{value: 1 ether}("");
        assertTrue(ok);
        vm.prank(alice);
        (ok, ) = address(shop).call(hex"12345678");
        assertTrue(ok);
        assertEq(shop.credit(alice), 1);
    }
}
"""


@needs_forge
def test_inheritance_modifiers_overloads_and_internal_calls_in_one_file(tmp_path):
    ws = make_ws(tmp_path, {"Shop.sol": SHOP}, {"Shop.functional.t.sol": SHOP_TESTS})
    lab, draft = open_lab(ws)
    assert draft.target.name == "Shop"                       # not Helper: the one named after the file
    classes = {f.signature: (f.cls, f.guarded) for f in draft.functions}
    assert classes == {
        "buy()": ("inflow", True), "refund(uint256)": ("outflow", True), "refundAll()": ("outflow", True),
        "bump()": ("state", True), "setPrice(uint256)": ("privileged", True), "pause()": ("privileged", True),
        "unpause()": ("privileged", True), "quote(uint256)": ("view", False), "receive()": ("inflow", False),
        "fallback()": ("inflow", True), "baseOnly(uint256)": ("privileged", True)}
    assert "price()" not in classes                           # a public variable's getter is not a function to guard

    twin = lab.write_guarded(draft.plan(G.LIMITS_OFF, []), draft.found)
    run = lab.test("guarded", traces=True)
    assert run.ok, run.error
    assert [t.name for t in run.tests if not t.passed] == [], [(t.name, t.reason) for t in run.tests if not t.passed]

    src = twin.source
    assert "Ünïcödé" in src                                                       # byte offsets were respected
    assert "abstract contract Base is BreachZeroGuard {" in src                    # the base that defines guarded functions
    assert "contract Shop is Base, IPriced {" in src                               # the guard arrives through Base
    assert "contract Helper {" in src and "interface IPriced {" in src             # the bystanders are untouched
    assert twin.constructor == "added" and "    constructor() {\n        _guardInit(" in src
    assert 'function buy() guarded("deposits") external payable whenOpen returns (uint256 units) {' in src
    assert 'function setPrice(uint256 p) guarded("admin") external onlyOwner {' in src
    assert 'function bump() guarded("operations") external override returns (uint256) {' in src
    assert 'function bump() external virtual returns (uint256) {' in src           # overridden: not an entry point
    assert 'function baseOnly(uint256 x) guarded("admin") external onlyOwner {' in src
    assert "receive() external payable {}" in src and 'fallback() guarded("deposits") external payable {' in src
    # refund() is public and also called by refundAll(): wrapper outside, body and its own modifier inside.
    assert twin.split == ["refund(uint256)"]
    assert ('function refund(uint256 units) guarded("withdrawals") public returns (uint256 paid) {\n'
            "        return __bzInner_refund(units);\n    }") in src
    assert "function __bzInner_refund(uint256 units) internal whenOpen returns (uint256 paid) {" in src
    assert "return __bzInner_refund(credit[msg.sender]);" in src

    modifiers, _ = guard_modifiers(lab.guarded)
    assert {s for s, m in modifiers.items() if m} == {s for s, (_, guarded) in classes.items() if guarded}


REFUSED = {
    "initializer": ("Up.sol", HEADER + """contract Up {
    bool private ready; address public owner;
    modifier initializer() { require(!ready, "done"); ready = true; _; }
    function initialize(address o) external initializer { owner = o; }
    function act() external { owner = msg.sender; }
}""", "initializer or runs behind a proxy"),
    "collision": ("Clash.sol", HEADER + """contract Clash {
    uint256 public n;
    modifier guarded() { _; }
    function act() external guarded { n += 1; }
}""", r"declares names the guard also declares: modifier `guarded`"),
    "exact-overload": ("Same.sol", HEADER + """contract Same {
    mapping(bytes32 => uint64) public until;
    function unpause(bytes32 scope) external { until[scope] = 0; }
}""", r"function `unpause`"),
    "assembly-return": ("Raw.sol", HEADER + """contract Raw {
    uint256 public n;
    function act() external { n += 1; assembly { return(0, 0) } }
}""", "ends the call inside inline assembly"),
    "delegatecall": ("Fwd.sol", HEADER + """contract Fwd {
    address public impl;
    function run(bytes calldata data) external { (bool ok, ) = impl.delegatecall(data); require(ok); }
}""", "uses delegatecall"),
    "self-call": ("Self.sol", HEADER + """contract Self {
    uint256 public n;
    function inc() external { n += 1; }
    function twice() external { this.inc(); this.inc(); }
}""", "through `this`"),
    "inherited-elsewhere": ("Owned.sol", HEADER + """import "@openzeppelin/contracts/access/Ownable.sol";
contract Owned is Ownable {
    uint256 public n;
    constructor() Ownable(msg.sender) {}
    function act() external onlyOwner { n += 1; }
}""", "inherited from another file"),
    "no-single-target": ("Pair.sol", HEADER + """contract Left { uint256 public n; function a() external { n = 1; } }
contract Right { uint256 public n; function b() external { n = 2; } }""", "several deployable contracts"),
    "old-compiler": ("Old.sol", "pragma solidity ^0.7.6;\ncontract Old { uint256 public n; function a() external { n = 1; } }",
                     "breaking compiler release"),
    # Guard v2 keys everything on its actor. A host that reads its sender from the call data has to tell the
    # guard so by hand; a twin generated without that would let a forwarded caller act as anybody.
    "meta-transactions": ("Meta.sol", HEADER + """contract Meta {
    address public immutable forwarder;
    mapping(address => uint256) public count;
    constructor(address f) { forwarder = f; }
    function _msgSender() internal view returns (address who) {
        who = msg.sender;
        if (who == forwarder && msg.data.length >= 20) who = address(bytes20(msg.data[msg.data.length - 20:]));
    }
    function act() external { count[_msgSender()] += 1; }
}""", r"takes its sender from the end of the call data .*ERC-2771: Meta._msgSender reads the call data"),
    "virtual-internal-call": ("Virt.sol", HEADER + """abstract contract VBase {
    uint256 public n;
    function step() public virtual { n += 1; }
    function run() external { step(); }
}
contract Virt is VBase {
    function step() public override { n += 2; }
}""", "through a base function it overrides"),
}


@needs_forge
@pytest.mark.parametrize("case", sorted(REFUSED))
def test_what_cannot_be_instrumented_safely_is_refused_with_the_reason(tmp_path, case):
    file, source, reason = REFUSED[case]
    ws = make_ws(tmp_path, {file: source})
    with pytest.raises(InstrumentRefused, match=reason):
        open_lab(ws)

    # Through the generator a refusal is a result, not an exception, and nothing is measured.
    spec = generate(ws)
    assert spec.status == "refused" and spec.measurement is None
    assert re.search(reason, spec.reason)
    saved = GuardSpec.from_json((ws.run_dir / "guard/guard-spec.json").read_text())
    assert saved.status == "refused" and saved.reason == spec.reason
    assert list((ws.run_dir / "guard").glob("Guarded*.sol")) == []          # no twin is written for a refusal
    if case in ("initializer", "collision", "assembly-return", "self-call", "meta-transactions"):
        assert spec.functions and all(i.status == "unvalidated" for i in spec.invariants)   # still classified
    if case == "meta-transactions":
        assert "`_guardActor` and `_guardContextSuffixLength`" in spec.reason


PINNED = """// SPDX-License-Identifier: MIT
pragma solidity 0.8.20;

contract Counter {
    address public owner;
    uint256 public step = 1;
    uint256 public value;

    constructor() { owner = msg.sender; }

    function setStep(uint256 s) external { require(msg.sender == owner, "not owner"); step = s; }
    function tick() external { value += step; }
}
"""

PINNED_TESTS = TEST_HEADER + """import "../../src/Counter.sol";
contract CounterFunctional is Test {
    Counter c;
    function setUp() public { c = new Counter(); }
    function test_tick() public { c.setStep(3); c.tick(); assertEq(c.value(), 3); }
}
"""


@needs_forge
def test_a_pragma_below_what_the_guard_needs_is_raised_and_reported(tmp_path):
    ws = make_ws(tmp_path, {"Counter.sol": PINNED}, {"Counter.functional.t.sol": PINNED_TESTS})
    spec = generate(ws)
    assert spec.status == "generated", spec.reason
    assert any("raised from `0.8.20` to `^0.8.28`" in n and "control run uses the same" in n for n in spec.notes)
    twin = (ws.run_dir / "guard/GuardedCounter.sol").read_text()
    assert "pragma solidity ^0.8.28;" in twin and "0.8.20" not in twin
    build = spec.measurement.replay_build
    assert build["isolate"] is True and ins.evm_at_least(build["evm_version"])
    assert tuple(int(x) for x in build["solc"].split("+")[0].split(".")) >= ins.GUARD_MIN_VERSION
    assert spec.contract.source_sha256 == hashlib.sha256(PINNED.encode()).hexdigest()   # of the original
    assert spec.measurement.functional == {"total": 1, "passes": 1, "broken_by_guard": 0, "failed_otherwise": 0}
    assert {i.id: i.status for i in spec.invariants} == {"admin.owner": "validated", "admin.step": "validated"}


@needs_forge
def test_a_twin_that_does_not_compile_is_a_refusal_with_the_compiler_error(tmp_path):
    # Nothing in the source says so, but a test harness that inherits the contract uses a name the guard brings in.
    harness = TEST_HEADER + """import "../../src/Counter.sol";
contract Peek is Counter { function guarded() external pure returns (uint256) { return 1; } }
contract PeekTest is Test {
    function test_peek() public { assertEq(new Peek().guarded(), 1); }
}
"""
    ws = make_ws(tmp_path, {"Counter.sol": PINNED.replace("0.8.20", "^0.8.24")}, {"Counter.functional.t.sol": harness})
    spec = generate(ws)
    assert spec.status == "refused" and spec.measurement is None
    assert spec.reason.startswith("the guarded twin does not compile: ") and "test/functional/Counter.functional.t.sol" in spec.reason
    assert [f.signature for f in spec.functions if f.guarded] == ["setStep(uint256)", "tick()"]   # still classified
    assert not list((ws.run_dir / "guard").glob("Guarded*.sol"))


@needs_forge
def test_without_intended_behaviour_tests_nothing_is_calibrated_validated_or_claimed(tmp_path):
    ws = make_ws(tmp_path, {"Counter.sol": PINNED.replace("0.8.20", "^0.8.24")})
    spec = generate(ws)
    assert spec.status == "generated", spec.reason
    assert spec.limits.calibration.startswith("Not calibrated") and spec.limits.relaxations == []
    # The strict start as it is: every cap on, over the smallest floor the guard accepts, no ceiling.
    assert spec.limits.value("capFloor") == 1 and spec.limits.value("banSameBlockRoundTrip") is True
    assert spec.limits.value("capCeiling") == 0 and [l.field for l in spec.limits.config] == [*CONFIG_FIELDS, "configDelay"]
    floor = next(l for l in spec.limits.config if l.field == "capFloor")
    assert floor.how == "default: the smallest floor the guard accepts (it refuses zero while a cap is on)"
    assert [(i.id, i.status) for i in spec.invariants] == [("admin.owner", "unvalidated"), ("admin.step", "unvalidated")]
    assert all("no passing intended-behaviour test" in i.reason for i in spec.invariants)
    m = spec.measurement
    assert m.invariants_in_force == [] and m.exploits["total"] == 0 and m.functional["total"] == 0 and m.gas is None
    assert m.summary == ("There was no exploit test to replay (the audit confirmed no finding with a regression test); "
                         "there are no intended-behaviour tests, so nothing was measured about legitimate calls.")
    twin = (ws.run_dir / "guard/GuardedCounter.sol").read_text()
    assert "InvariantViolated(" not in twin and 'function tick() guarded("operations") external {' in twin


@needs_forge
def test_a_security_test_that_does_not_compile_against_the_original_is_inconclusive(tmp_path):
    ok_test = TEST_HEADER + """import "../../src/NameRegistry.sol";
contract F001Test is Test {
    NameRegistry reg;
    address mallory = makeAddr("mallory");
    function setUp() public { reg = new NameRegistry(); }
    function test_outsiderCannotSetPrice() public {
        vm.prank(mallory);
        try reg.setPrice(0) {} catch {}
        assertEq(reg.price(), 1 ether, "outsider changed the registration price");
    }
}
"""
    # Written for a later version: `proposedPrice` does not exist in the original.
    later = TEST_HEADER + """import "../../src/NameRegistry.sol";
contract R1Test is Test {
    function test_priceChangeIsTwoStep() public { assertEq(new NameRegistry().proposedPrice(), 0); }
}
"""
    ws = make_ws(tmp_path, {"NameRegistry.sol": (FIX / "NameRegistry.sol").read_text()},
                 {"NameRegistry.functional.t.sol": (FIX / "NameRegistry.functional.t.sol").read_text()},
                 {"F001.t.sol": ok_test, "R1.t.sol": later})
    spec = generate(ws, [finding("F-001", Category.ACCESS_CONTROL, "NameRegistry.setPrice", "F001.t.sol", "test_outsiderCannotSetPrice"),
                         finding("F-002", Category.ACCESS_CONTROL, "NameRegistry.setPrice", "R1.t.sol", "test_priceChangeIsTwoStep")])
    assert spec.status == "generated", spec.reason
    rows = {r.finding: r for r in spec.measurement.exploit_tests}
    assert rows["F-001"].result == "blocked" and rows["F-001"].guard_errors == ["InvariantViolated(id=admin.price)"]
    assert rows["F-002"].result == "inconclusive" and "does not compile in the replay workspace" in rows["F-002"].how
    assert "proposedPrice" in rows["F-002"].how
    assert spec.measurement.exploits == {"total": 2, "blocked": 1, "not_blocked": 0, "inconclusive": 1}
    assert "1 of 2 exploit tests are blocked" in spec.measurement.summary and "could not be classified" in spec.measurement.summary
    assert (ws.path / "test/security/R1.t.sol").exists()             # only the replay copy was left out


# ------------------------------------------------------------------ calibration and candidate rejection
TIPJAR = HEADER + """
contract TipJar {
    address public owner;
    address public operator;
    address public payee;
    uint256 public total;

    constructor(address operator_) {
        owner = msg.sender;
        operator = operator_;
        payee = msg.sender;
    }

    function tip() external payable {
        total += msg.value;
    }

    // By design the operator may redirect payouts too.
    function setPayee(address next) external {
        require(msg.sender == owner || msg.sender == operator, "not allowed");
        payee = next;
    }

    function setOperator(address next) external {
        require(msg.sender == owner, "not owner");
        operator = next;
    }

    function payout(uint256 amount) external {
        require(msg.sender == owner, "not owner");
        total -= amount;
        (bool ok, ) = payee.call{value: amount}("");
        require(ok, "payout failed");
    }
}
"""

TIPJAR_TESTS = TEST_HEADER + """import "../../src/TipJar.sol";

contract TipJarFunctional is Test {
    TipJar jar;
    address operator = makeAddr("operator");
    address alice = makeAddr("alice");
    address bob = makeAddr("bob");

    function setUp() public {
        jar = new TipJar(operator);
        vm.deal(alice, 20 ether);
    }

    // The whole jar leaves in one transaction: far above any percentage cap.
    function test_payoutAll() public {
        vm.prank(alice);
        jar.tip{value: 10 ether}();
        jar.payout(10 ether);
        assertEq(address(jar).balance, 0);
    }

    // A legitimate change of `payee` by someone who is not the owner.
    function test_operatorSetsPayee() public {
        vm.prank(operator);
        jar.setPayee(bob);
        assertEq(jar.payee(), bob);
    }

    function test_ownerSetsOperator() public {
        jar.setOperator(bob);
        assertEq(jar.operator(), bob);
    }

    receive() external payable {}
}
"""


@needs_forge
def test_limits_are_calibrated_and_a_candidate_that_breaks_intended_behaviour_is_rejected(tmp_path):
    ws = make_ws(tmp_path, {"TipJar.sol": TIPJAR}, {"TipJar.functional.t.sol": TIPJAR_TESTS})
    spec = generate(ws)
    assert spec.status == "generated", spec.reason
    assert constructor_text(ws) == "constructor(address operator_) {"

    # Calibration: only what a test forced was relaxed, and the record names the test and the error.
    assert [(r.field, r.before, r.after) for r in spec.limits.relaxations] == [("capFloor", "1", str(10 * ETH))]
    forced = spec.limits.relaxations[0]
    assert forced.test == "test/functional/TipJar.functional.t.sol::test_payoutAll"
    # The jar was empty when its outflow window opened (at alice's tip), so the cap in force was the
    # floor, not 20% of the 10 ETH; and the owner pays out money that alice put in, so all of it counts.
    assert forced.error == f"TxOutflowCapExceeded(attempted={10 * ETH}, cap=1)"
    assert spec.limits.value("capFloor") == 10 * ETH and spec.limits.value("banSameBlockRoundTrip") is True
    assert spec.limits.value("txCapBps") == 2000                      # the cap itself stays; only its floor moved
    floor = next(l for l in spec.limits.config if l.field == "capFloor")
    assert "test_payoutAll" in floor.how and "10 ETH" in floor.how and "beyond what the same account had put in" in floor.how
    assert "1 relaxation" in spec.limits.calibration

    # Validation: `payee` may be changed by the operator, so "only the owner changes payee" breaks a test.
    by_id = {i.id: i for i in spec.invariants}
    assert {k: v.status for k, v in by_id.items()} == {
        "solvency": "validated", "admin.owner": "validated", "admin.operator": "validated", "admin.payee": "rejected"}
    assert by_id["admin.payee"].reason == ("breaks the intended-behaviour test test/functional/TipJar.functional.t.sol::"
                                           "test_operatorSetsPayee: InvariantViolated(id=admin.payee)")
    assert by_id["admin.payee"].condition == "payee == pre_payee || msg.sender == pre_owner"
    assert [c.name for c in by_id["admin.payee"].captures] == ["pre_payee", "pre_owner"]

    m = spec.measurement
    assert m.functional == {"total": 3, "passes": 3, "broken_by_guard": 0, "failed_otherwise": 0}
    assert m.exploits == {"total": 0, "blocked": 0, "not_blocked": 0, "inconclusive": 0}
    assert m.summary.startswith("There was no exploit test to replay")
    assert m.invariants_in_force == ["solvency", "admin.owner", "admin.operator"]
    assert m.limits_in_force["capFloor"] == "10 ETH" and m.limits_in_force["attestThreshold"] == "off"
    assert m.limits_in_force["capCeiling"] == "none" and "cancelMemory" not in m.limits_in_force
    twin = (ws.run_dir / "guard/GuardedTipJar.sol").read_text()
    assert 'revert InvariantViolated("admin.operator")' in twin and "admin.payee" not in twin
    assert "config.capFloor = 10000000000000000000;" in twin and "config.attestThreshold = type(uint128).max;" in twin
    assert "config.capCeiling = 0;" in twin
    payout = next(g for g in m.gas.functions if g.function == "payout(uint256)")
    assert payout.guarded > payout.original > 0 and payout.overhead == payout.guarded - payout.original


def constructor_text(ws: Workspace) -> str:
    twin = next((ws.run_dir / "guard").glob("Guarded*.sol")).read_text()
    return next(line.strip() for line in twin.splitlines() if line.strip().startswith("constructor("))


# ------------------------------------------------------------------ the three classes, measured for real
BANK = HEADER + """
contract Bank {
    address public owner;
    address public treasury;
    mapping(address => uint256) public balanceOf;
    uint256 public totalDeposits;
    uint256 public bonusClaims;

    constructor() {
        owner = msg.sender;
        treasury = msg.sender;
    }

    function deposit() external payable {
        balanceOf[msg.sender] += msg.value;
        totalDeposits += msg.value;
    }

    // Pays before it books, and books unchecked: a recipient that calls back in is paid again.
    function withdraw(uint256 amount) external {
        require(balanceOf[msg.sender] >= amount, "balance");
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "send failed");
        unchecked {
            balanceOf[msg.sender] -= amount;
            totalDeposits -= amount;
        }
    }

    // Missing owner check.
    function setTreasury(address next) external {
        treasury = next;
    }

    function setOwner(address next) external {
        require(msg.sender == owner, "not owner");
        owner = next;
    }

    // Anyone, any number of times. No guard rule has anything to say about it.
    function claimBonus() external {
        bonusClaims += 1;
    }
}
"""

BANK_FUNCTIONAL = TEST_HEADER + """import "../../src/Bank.sol";

contract BankFunctional is Test {
    Bank bank;
    address alice = makeAddr("alice");

    function setUp() public {
        bank = new Bank();
        vm.deal(alice, 10 ether);
    }

    function test_depositThenWithdrawInALaterBlock() public {
        vm.prank(alice);
        bank.deposit{value: 4 ether}();
        vm.roll(block.number + 1);
        vm.prank(alice);
        bank.withdraw(1 ether);
        assertEq(bank.balanceOf(alice), 3 ether);
    }

    function test_ownerSetsTreasury() public {
        bank.setTreasury(alice);
        assertEq(bank.treasury(), alice);
    }
}
"""

BANK_SECURITY = TEST_HEADER + """import "../../src/Bank.sol";

/// Re-enters withdraw() and catches nothing: a revert inside passes up through the bank's own require.
contract Drainer {
    Bank immutable bank;
    uint256 rounds;

    constructor(Bank b) payable {
        bank = b;
    }

    function attack() external {
        bank.deposit{value: 1 ether}();
        bank.withdraw(1 ether);
    }

    receive() external payable {
        if (rounds++ < 3 && address(bank).balance >= 1 ether) bank.withdraw(1 ether);
    }
}

contract BankSecurity is Test {
    Bank bank;
    address alice = makeAddr("alice");
    address mallory = makeAddr("mallory");

    function setUp() public {
        bank = new Bank();
        vm.deal(alice, 10 ether);
        vm.prank(alice);
        bank.deposit{value: 10 ether}();
        vm.roll(block.number + 1);
    }

    // The attack is wrapped in try/catch: once the guard reverts it, the test passes.
    function test_outsiderCannotMoveTreasury() public {
        vm.prank(mallory);
        try bank.setTreasury(mallory) {} catch {}
        assertEq(bank.treasury(), address(this), "an outsider moved the treasury");
    }

    // No try/catch: with the guard on the attack call itself reverts, and that is what fails the test.
    function test_outsiderCannotMoveTreasuryUncaught() public {
        vm.prank(mallory);
        bank.setTreasury(mallory);
        assertEq(bank.treasury(), address(this), "an outsider moved the treasury");
    }

    // The guard's revert reaches the test as the bank's own "send failed".
    function test_reentrancyCannotDrain() public {
        Drainer d = new Drainer{value: 1 ether}(bank);
        d.attack();
        assertGe(address(bank).balance, 10 ether, "the bank lost other members' deposits");
    }

    // The exploit still works with the guard on.
    function test_bonusNeedsEligibility() public {
        vm.prank(mallory);
        bank.claimBonus();
        assertEq(bank.bonusClaims(), 0, "an outsider claimed the bonus");
    }

    // Not an exploit of this version: the owner check is there.
    function test_outsiderCannotTakeOwnership() public {
        vm.prank(mallory);
        try bank.setOwner(mallory) {} catch {}
        assertEq(bank.owner(), address(this), "an outsider took ownership");
    }
}
"""


@needs_forge
def test_exploit_tests_are_classified_three_ways_from_what_forge_reports(tmp_path):
    ws = make_ws(tmp_path, {"Bank.sol": BANK}, {"Bank.functional.t.sol": BANK_FUNCTIONAL},
                 {"Bank.security.t.sol": BANK_SECURITY})
    f = lambda fid, cat, fn, test: finding(fid, cat, f"Bank.{fn}", "Bank.security.t.sol", test)
    findings = [
        f("F-001", Category.ACCESS_CONTROL, "setTreasury", "test_outsiderCannotMoveTreasury"),
        f("F-002", Category.ACCESS_CONTROL, "setTreasury", "test_outsiderCannotMoveTreasuryUncaught"),
        f("F-003", Category.REENTRANCY, "withdraw", "test_reentrancyCannotDrain"),
        f("F-004", Category.BUSINESS_LOGIC, "claimBonus", "test_bonusNeedsEligibility"),
        f("F-005", Category.ACCESS_CONTROL, "setOwner", "test_outsiderCannotTakeOwnership"),
    ]
    # A suspected finding has no place in the replay, with or without a test.
    suspected = f("F-006", Category.OTHER, "deposit", "test_bonusNeedsEligibility")
    suspected.status = FindingStatus.SUSPECTED
    spec = generate(ws, findings + [suspected])
    assert spec.status == "generated", spec.reason
    m = spec.measurement
    rows = {r.finding: r for r in m.exploit_tests}
    assert set(rows) == {"F-001", "F-002", "F-003", "F-004", "F-005"}

    # 1. Passes with the guard on, and the trace shows which check reverted the attack.
    assert rows["F-001"].result == "blocked" and rows["F-001"].with_guard == "passes"
    assert rows["F-001"].guard_errors == ["InvariantViolated(id=admin.treasury)"]
    assert rows["F-001"].without_guard.startswith("fails: an outsider moved the treasury")
    # 2. Fails with the guard on BECAUSE the guard reverted the attack; forge reports the guard's error.
    assert rows["F-002"].result == "blocked" and rows["F-002"].guard_errors == ["InvariantViolated(id=admin.treasury)"]
    assert rows["F-002"].with_guard.startswith("fails: InvariantViolated(0x61646d696e2e7472656173757279")
    assert "did not expect a revert" in rows["F-002"].how
    # 2b. The same, with the guard's error replaced by the bank's own on the way up.
    assert rows["F-003"].result == "blocked" and rows["F-003"].guard_errors == ["GuardReentrancy()"]
    assert rows["F-003"].with_guard == "fails: send failed" and "reverted as a whole" in rows["F-003"].how
    assert rows["F-003"].without_guard.startswith("fails: the bank lost other members' deposits")
    # 3. The exploit still works: the test's own assertion fails exactly as it does without the guard.
    assert rows["F-004"].result == "not_blocked" and rows["F-004"].guard_errors == []
    assert rows["F-004"].with_guard == rows["F-004"].without_guard == "fails: an outsider claimed the bonus: 1 != 0"
    assert rows["F-004"].covered_by.startswith("Not the on-chain layer")
    assert all(r.covered_by is None for r in m.exploit_tests if r.result != "not_blocked")
    # Not an exploit of this version: it says nothing about the guard and is not counted as a block.
    assert rows["F-005"].result == "inconclusive" and "already passes without the guard" in rows["F-005"].how

    assert m.exploits == {"total": 5, "blocked": 3, "not_blocked": 1, "inconclusive": 1}
    assert m.functional == {"total": 2, "passes": 2, "broken_by_guard": 0, "failed_otherwise": 0}
    assert m.summary == ("3 of 5 exploit tests are blocked by the on-chain guard alone; 2 of 2 intended-behaviour tests "
                         "still pass. 1 exploit test(s) could not be classified and are not counted as blocked.")
    assert m.other_security_tests == []
    assert "layer 2" in m.measured and "offline" in m.measured
    # What the replay does not exercise under guard v2 is said where the result is read.
    assert "round trip ban, which arms at the attestation threshold, cannot arm" in m.measured
    assert any("The same-block round trip ban took no part" in c and "(5 ETH)" in c for c in m.caveats)
    assert any("all three caps are the floor (1 wei)" in c for c in m.caveats)
    assert any("taking one's own deposit back is not counted" in c for c in m.caveats)
    assert m.replay_build["round_trip_ban"].startswith("cannot arm")
    assert any("not production traffic" in c for c in m.caveats) and any("is secure" in c for c in m.caveats)
    assert any("Only layer 2 was measured" in c and "setTreasury(address), setOwner(address)" in c for c in m.caveats)

    # Alice takes out part of what she put in during the same outflow window, which is not counted
    # against a cap: nothing had to be relaxed and the floor is still the smallest there is.
    assert spec.limits.relaxations == [] and spec.limits.value("capFloor") == 1
    assert "no limit had to be relaxed" in spec.limits.calibration
    assert spec.limits.value("banSameBlockRoundTrip") is True
    ban = next(l for l in spec.limits.config if l.field == "banSameBlockRoundTrip")
    assert "Not exercised" in ban.how and "attestation threshold" in ban.how
    notes = {n.id: n.treatment for n in spec.findings}
    assert "admin.treasury" in notes["F-001"] and "reentrancy lock" in notes["F-003"] and "solvency" in notes["F-004"]
    assert "F-006" not in notes
    by_id = {i.id: i for i in spec.invariants}
    assert by_id["admin.treasury"].proposed_by == ["heuristic:configuration-variable", "finding:F-001", "finding:F-002"]
    assert by_id["solvency"].proposed_by == ["heuristic:tracked-total", "finding:F-004"]

    # What was written under the run directory, and that the workspace can be run again by hand.
    guard = ws.run_dir / "guard"
    assert spec.artifacts == {"guarded_source": "guard/GuardedBank.sol", "workspace": "guard/workspace",
                              "spec": "guard/guard-spec.json", "replay": "guard/replay.json"}
    assert GuardSpec.from_json((guard / "guard-spec.json").read_text()) == spec
    replay = json.loads((guard / "replay.json").read_text())
    assert "forge test --json -vvvv" in replay["commands"] and replay["guarded"]["withdraw(uint256)"] == 'guarded("withdrawals")'
    reentered = next(t for t in replay["with_guard"] if t["test"].endswith("test_reentrancyCannotDrain"))
    assert reentered["ended_on"] is None and reentered["guard_reverts"] == [{"error": "GuardReentrancy()", "stage": "execution"}]
    toml = (guard / "workspace/foundry.toml").read_text()
    assert "isolate = true" in toml and "ffi = false" in toml
    assert (guard / "workspace/src/Bank.sol").read_text() == (guard / "GuardedBank.sol").read_text()
    assert (guard / "control/src/Bank.sol").read_text() == BANK                          # the control is the original
    assert (guard / "workspace/test/security/Bank.security.t.sol").read_text() == BANK_SECURITY   # tests unchanged
    assert (ws.path / "src/Bank.sol").read_text() == BANK and not (ws.path / "src" / ins.GUARD_DIR).exists()
    assert not (guard / "workspace/out").exists()


# ------------------------------------------------------------------ what a cap means in a replay under guard v2
TILL = HEADER + """
contract Till {
    mapping(address => uint256) public balanceOf;

    function deposit() external payable {
        balanceOf[msg.sender] += msg.value;
    }

    function withdraw(uint256 amount) external {
        balanceOf[msg.sender] -= amount;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "send failed");
    }

    // A welcome gift, meant to be small. Nothing bounds it and nothing books it.
    function gift(uint256 amount) external {
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "send failed");
    }
}
"""

TILL_FUNCTIONAL = TEST_HEADER + """import "../../src/Till.sol";

contract TillFunctional is Test {
    Till till;
    address alice = makeAddr("alice");
    address bob = makeAddr("bob");

    function setUp() public {
        till = new Till();
        vm.deal(alice, 20 ether);
    }

    // In and straight out again, all of it, in one block.
    function test_depositThenWithdrawEverything() public {
        vm.startPrank(alice);
        till.deposit{value: 6 ether}();
        till.withdraw(6 ether);
        vm.stopPrank();
        assertEq(address(till).balance, 0);
    }

    function test_smallGift() public {
        vm.prank(alice);
        till.deposit{value: 5 ether}();
        vm.prank(bob);
        till.gift(0.1 ether);
        assertEq(bob.balance, 0.1 ether);
    }
}
"""

TILL_SECURITY = TEST_HEADER + """import "../../src/Till.sol";

contract TillSecurity is Test {
    Till till;
    address alice = makeAddr("alice");
    address mallory = makeAddr("mallory");

    function setUp() public {
        till = new Till();
        vm.deal(alice, 10 ether);
        vm.deal(mallory, 2 ether);
        vm.prank(alice);
        till.deposit{value: 10 ether}();
        vm.roll(block.number + 1);
    }

    // Same outflow window as alice's deposit: the till was empty when it opened.
    function test_giftCannotDrain() public {
        vm.prank(mallory);
        try till.gift(3 ether) {} catch {}
        assertEq(address(till).balance, 10 ether, "the till lost members' money");
    }

    // Two hours later a new window opens on the funded till: 20% of 10 ETH is 2 ETH, and 3 ETH is over it.
    function test_giftCannotDrainLater() public {
        vm.warp(block.timestamp + 2 hours);
        vm.prank(mallory);
        try till.gift(3 ether) {} catch {}
        assertEq(address(till).balance, 10 ether, "the till lost members' money");
    }

    // The same, with an amount that fits under the percentage.
    function test_smallerGiftCannotDrainLater() public {
        vm.warp(block.timestamp + 2 hours);
        vm.prank(mallory);
        try till.gift(1.5 ether) {} catch {}
        assertEq(address(till).balance, 10 ether, "the till lost members' money");
    }

    // Mallory's own 2 ETH come back as a gift, uncounted; her balance is then withdrawn on top.
    function test_ownMoneyFirstThenOthers() public {
        vm.startPrank(mallory);
        till.deposit{value: 2 ether}();
        till.gift(2 ether);
        try till.withdraw(2 ether) {} catch {}
        vm.stopPrank();
        assertEq(address(till).balance, 10 ether, "the till lost members' money");
    }
}
"""


@needs_forge
def test_a_cap_in_the_replay_is_the_floor_net_of_own_inflow_and_the_report_says_which_cap_it_was(tmp_path):
    """Guard v2 in a Foundry test: one window per test, opened on the empty contract, own deposits netted.

    Till has no tracked total and no admin, so no invariant is proposed and only the caps can stop the
    gift. That makes every row below a statement about the caps alone.
    """
    ws = make_ws(tmp_path, {"Till.sol": TILL}, {"Till.functional.t.sol": TILL_FUNCTIONAL},
                 {"Till.security.t.sol": TILL_SECURITY})
    f = lambda fid, test: finding(fid, Category.BUSINESS_LOGIC, "Till.gift", "Till.security.t.sol", test)
    spec = generate(ws, [f("F-001", "test_giftCannotDrain"), f("F-002", "test_giftCannotDrainLater"),
                         f("F-003", "test_smallerGiftCannotDrainLater"), f("F-004", "test_ownMoneyFirstThenOthers")])
    assert spec.status == "generated", spec.reason
    assert spec.invariants == []
    m = spec.measurement

    # Calibration. Taking 6 ETH of one's own deposit out in the same block needed nothing: it is not counted
    # against a cap, and the round trip ban cannot arm. The only relaxation is bob's gift, which is the
    # other members' money, and the floor is raised to exactly that.
    assert [(r.field, r.before, r.after, r.test.split("::")[1], r.error) for r in spec.limits.relaxations] == [
        ("capFloor", "1", str(ETH // 10), "test_smallGift", f"TxOutflowCapExceeded(attempted={ETH // 10}, cap=1)")]
    assert spec.limits.value("banSameBlockRoundTrip") is True
    assert m.functional == {"total": 2, "passes": 2, "broken_by_guard": 0, "failed_otherwise": 0}
    assert m.limits_in_force["capFloor"] == "0.1 ETH"

    rows = {r.finding: r for r in m.exploit_tests}
    # In the window the test's own setUp opened, every cap is the floor, and the row says so.
    assert rows["F-001"].result == "blocked"
    assert rows["F-001"].guard_errors == [f"TxOutflowCapExceeded(attempted={3 * ETH}, cap={ETH // 10})"]
    assert "The cap in force was the floor (0.1 ETH)" in rows["F-001"].how and "could fit under it" in rows["F-001"].how
    # After the clock moved past the window the base is the funded till and the cap is the percentage.
    assert rows["F-002"].result == "blocked"
    assert rows["F-002"].guard_errors == [f"TxOutflowCapExceeded(attempted={3 * ETH}, cap={2 * ETH})"]
    assert "The cap in force was 2 ETH, a percentage" in rows["F-002"].how
    # And under that percentage the same defect is NOT stopped: the replay reports it as it is.
    assert rows["F-003"].result == "not_blocked" and rows["F-003"].guard_errors == []
    assert rows["F-003"].with_guard == rows["F-003"].without_guard == "fails: the till lost members' money: 8500000000000000000 != 10000000000000000000"
    # Netting is not a way around the caps: mallory's own 2 ETH leave uncounted, the next 2 ETH are counted.
    assert rows["F-004"].result == "blocked"
    assert rows["F-004"].guard_errors == [f"TxOutflowCapExceeded(attempted={2 * ETH}, cap={ETH // 10})"]
    assert m.exploits == {"total": 4, "blocked": 3, "not_blocked": 1, "inconclusive": 0}
    assert m.summary == ("3 of 4 exploit tests are blocked by the on-chain guard alone; "
                         "2 of 2 intended-behaviour tests still pass.")
    assert any("all three caps are the floor (0.1 ETH)" in c for c in m.caveats)


TOKEN_BOX = HEADER + """
interface IToken {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

contract TokenBox {
    IToken public immutable token;
    mapping(address => uint256) public balanceOf;

    constructor(IToken token_) {
        token = token_;
    }

    function put(uint256 amount) external {
        balanceOf[msg.sender] += amount;
        token.transferFrom(msg.sender, address(this), amount);
    }

    function take(uint256 amount) external {
        balanceOf[msg.sender] -= amount;
        token.transfer(msg.sender, amount);
    }
}
"""


@needs_forge
def test_a_contract_that_moves_tokens_is_told_what_the_generated_guard_does_not_measure(tmp_path):
    ws = make_ws(tmp_path, {"TokenBox.sol": TOKEN_BOX})
    spec = generate(ws)
    assert spec.status == "generated", spec.reason
    assert {f.signature: f.cls for f in spec.functions} == {"put(uint256)": "inflow", "take(uint256)": "outflow"}
    # The generated twin leaves `_guardAssets` at the ETH balance (and `_guardAssetIsNative` at true), so its
    # caps, netting and thresholds never see a token move. The spec says so instead of implying a token cap.
    [note] = [n for n in spec.notes if n.startswith("The generated guard measures the contract's ETH balance")]
    assert "token.transfer(...)" in note and "`_guardAssets` and `_guardAssetIsNative`" in note
    twin = (ws.run_dir / "guard/GuardedTokenBox.sol").read_text()
    assert "_guardAssets" not in twin and "_guardAssetIsNative" not in twin
    # An ETH-only contract gets no such note.
    (tmp_path / "plain").mkdir()
    plain = generate(make_ws(tmp_path / "plain", {"Counter.sol": PINNED.replace("0.8.20", "^0.8.24")}))
    assert not [n for n in plain.notes if "ETH balance" in n and "tokens" in n]


# ------------------------------------------------------------------ the audit agent's tool
@needs_forge
def test_agent_can_add_candidates_and_nothing_else(tmp_path):
    from breachzero.agents.llm import ToolError
    from breachzero.agents.toolbox import Engagement, audit_tools

    ws = sample_ws(tmp_path, EXAMPLES / "contracts/CommunityVault.sol", EXAMPLES / "tests/CommunityVault.functional.t.sol")
    eng = Engagement(ws=ws)
    tool = next(t for t in audit_tools(eng) if t.name == "propose_guard_rule")
    assert set(tool.definition()["input_schema"]["properties"]) == {"id", "description", "condition", "captures", "finding_id"}
    propose = lambda **kw: tool.handler(tool.input_model.model_validate({"description": "d", **kw}))

    ok = propose(id="fee-recipient-set", condition="feeRecipient != address(0)")
    assert ok["status"] == "candidate" and "cannot mark a rule validated" in ok["note"]
    with_capture = propose(id="owner-moves-by-owner", condition="owner == ownerBefore || msg.sender == ownerBefore",
                           captures=[{"name": "ownerBefore", "expression": "owner", "type": "address"}])
    assert with_capture["status"] == "candidate"

    escape = propose(id="escape", condition="vm.ffi(cmd).length == 0")
    assert escape["status"] == "rejected" and "forbidden cheatcode" in escape["reason"]
    injected = propose(id="inject", condition="true)) revert(); } function steal() external { payable(msg.sender).transfer(1")
    assert injected["status"] == "rejected" and "single expression" in injected["reason"]
    unknown = propose(id="unknown-name", condition="treasuryBalance >= 1")
    assert unknown["status"] == "rejected" and "does not compile" in unknown["reason"] and "treasuryBalance" in unknown["reason"]
    writes = propose(id="writes-state", condition="(paused = true)")
    assert writes["status"] == "rejected" and "does not compile" in writes["reason"]
    breaking = propose(id="caller-balance-bound", condition="address(this).balance + callerDeposit >= vaultBefore",
                       captures=[{"name": "callerDeposit", "expression": "balances[msg.sender]", "type": "uint256"},
                                 {"name": "vaultBefore", "expression": "address(this).balance", "type": "uint256"}])
    assert breaking["status"] == "rejected"
    assert "test_sweepOnlyTakesExcess: InvariantViolated(id=caller-balance-bound)" in breaking["reason"]
    shadow = propose(id="shadow", condition="owner == owner", captures=[{"name": "owner", "expression": "owner", "type": "address"}])
    assert shadow["status"] == "rejected" and "already a name in the contract" in shadow["reason"]
    again = propose(id="fee-recipient-set", condition="feeRecipient != owner")
    assert again["status"] == "rejected" and "already proposed" in again["reason"]
    takeover = propose(id="solvency", condition="true")          # the id of a heuristic candidate
    assert takeover["status"] == "rejected" and "not replace" in takeover["reason"]
    with pytest.raises(ToolError, match="does not exist"):
        propose(id="orphan", condition="true", finding_id="F-404")
    assert (ws.path / "src/CommunityVault.sol").read_text() == (EXAMPLES / "contracts/CommunityVault.sol").read_text()
    assert len(eng.guard_proposals) == 10

    spec = G.generate_guard(run_dir=ws.run_dir, ws=ws, run_id="r", mode="ai", findings=[], rules=eng.guard_proposals)
    assert spec.status == "generated", spec.reason
    agent = [i for i in spec.invariants if "agent" in i.proposed_by]
    status = {i.id: i.status for i in agent if i.id not in ("fee-recipient-set", "solvency")}
    assert status == {"owner-moves-by-owner": "validated", "escape": "rejected", "inject": "rejected",
                      "unknown-name": "rejected", "writes-state": "rejected", "caller-balance-bound": "rejected",
                      "shadow": "rejected"}
    assert [i.status for i in agent if i.id == "fee-recipient-set"] == ["validated", "rejected"]
    # The agent cannot replace a heuristic candidate: its `solvency` is recorded as rejected, the real one stands.
    solvency = [i for i in spec.invariants if i.id == "solvency"]
    assert [(i.status, i.proposed_by[0]) for i in solvency] == [("validated", "heuristic:tracked-total"), ("rejected", "agent")]
    assert "not replace" in solvency[1].reason and solvency[0].condition == "address(this).balance >= totalDeposits"
    assert all(i.reason for i in agent if i.status == "rejected")
    # Limits and the heuristic candidates are exactly what they are without any proposal.
    assert spec.limits.value("capFloor") == 1 * ETH and spec.limits.value("txCapBps") == 2000
    heuristic = {i.id for i in spec.invariants if i.proposed_by[0].startswith("heuristic")}
    assert heuristic == {"solvency", "admin.owner", "admin.feeRecipient", "admin.feeBps", "admin.paused"}
    assert "owner-moves-by-owner" in spec.measurement.invariants_in_force
    assert "caller-balance-bound" not in spec.measurement.invariants_in_force
    assert not (ws.run_dir / "guard/proposals").exists()


# ------------------------------------------------------------------ the pipeline
def tools_only(tmp_path, **acceptance):
    """A tools-only audit of the small fixture: no model, no fuzzing, a few seconds."""
    from breachzero.pipeline import AuditConfig, AuditPipeline

    acc = AuditConfig.load_acceptance(None)
    acc["mythril"]["enabled"] = False
    acc["fuzzing"].update(echidna=False, medusa=False)
    acc.update(acceptance)
    cfg = AuditConfig(contracts=[FIX / "NameRegistry.sol"], functional_tests=[FIX / "NameRegistry.functional.t.sol"],
                      use_ai=False, acceptance=acc, runs_dir=tmp_path)
    seen: list[tuple[str, dict]] = []
    with events.capture(lambda kind, data: seen.append((kind, data))):
        report = AuditPipeline(cfg).run()
    return report, seen, tmp_path / report.run_id


@pytest.mark.skipif(not all(which(t) for t in ("forge", "anvil")), reason="Foundry is not installed")
def test_guard_phase_runs_without_a_model_can_be_switched_off_and_never_fails_an_audit(tmp_path, monkeypatch):
    report, seen, run_dir = tools_only(tmp_path / "on")
    phases = [(d["phase"], d["status"]) for k, d in seen if k == "phase"]
    assert phases[-2:] == [("guard", "started"), ("guard", "done")]
    specs = [d for k, d in seen if k == "guard.spec"]
    assert len(specs) == 1 and specs[0]["error"] is None and specs[0]["spec"] == report.guard
    assert report.guard["status"] == "generated" and report.guard["origin"]["mode"] == "tools"
    assert report.guard["measurement"]["exploits"]["total"] == 0          # tools only: nothing is confirmed
    assert report.guard["measurement"]["functional"] == {"total": 2, "passes": 2, "broken_by_guard": 0, "failed_otherwise": 0}
    assert json.loads((run_dir / "report.json").read_text())["guard"] == report.guard
    md, html = (run_dir / "report.md").read_text(), (run_dir / "report.html").read_text()
    assert "## Firewall guard" in md and "There was no exploit test to replay" in md
    assert 'id="guard"' in html and "There was no exploit test to replay" in html
    verdict = report.verdict

    off, seen, run_dir = tools_only(tmp_path / "off", guard={"enabled": False})
    assert off.guard is None and not (run_dir / "guard").exists()
    assert not [d for k, d in seen if k == "guard.spec" or (k == "phase" and d["phase"] == "guard")]
    assert "## Firewall guard" not in (run_dir / "report.md").read_text()
    assert 'id="guard"' not in (run_dir / "report.html").read_text()
    assert off.verdict == verdict and off.accepted == report.accepted     # the audit result does not depend on it

    def broken(**_):
        raise RuntimeError("forge exploded")

    monkeypatch.setattr(G, "generate_guard", broken)
    failed, seen, run_dir = tools_only(tmp_path / "broken")
    assert failed.guard is None and failed.verdict == verdict and failed.accepted == report.accepted
    assert any(l.startswith("Firewall guard: the guard spec could not be generated (RuntimeError: forge exploded)")
               for l in failed.limitations)
    assert [(d["spec"], d["error"]) for k, d in seen if k == "guard.spec"] == [(None, "RuntimeError: forge exploded")]
    assert [(d["phase"], d["status"]) for k, d in seen if k == "phase"][-1] == ("guard", "failed")
    assert (run_dir / "report.html").exists()


@needs_audit_tools
def test_scripted_audit_of_community_vault_measures_the_on_chain_guard(tmp_path):
    """The whole path: scripted audit, proposals through the tool, spec, replay, report.

    What the replay measured for the sample, stated exactly: three of the four confirmed findings are
    blocked by the on-chain guard alone. F-004 is not, and no layer of the firewall would: it is a
    denial of service, and a guard cannot make a failing call succeed.
    """
    from breachzero.agents.scripted import LABEL, PLAYBOOKS, ScriptedClient
    from breachzero.pipeline import AuditConfig, AuditPipeline

    acc = AuditConfig.load_acceptance(None)
    acc["mythril"]["enabled"] = False
    acc["fuzzing"]["budget_seconds"] = 10
    cfg = AuditConfig(contracts=[EXAMPLES / "contracts/CommunityVault.sol"],
                      functional_tests=[EXAMPLES / "tests/CommunityVault.functional.t.sol"], acceptance=acc,
                      runs_dir=tmp_path, llm_client=ScriptedClient(PLAYBOOKS["CommunityVault.sol"]()), agent_label=LABEL)
    seen: list[tuple[str, dict]] = []
    with events.capture(lambda kind, data: seen.append((kind, data))):
        report = AuditPipeline(cfg).run()

    # The audit itself is what it was before the guard phase existed.
    assert report.accepted and len(report.iterations) == 2
    assert [(f.id, f.status) for f in report.findings] == [(f"F-00{i}", FindingStatus.RESOLVED) for i in (1, 2, 3, 4)]

    # The scripted auditor's two proposals went through the tool and got their answer from the harness.
    answers = [json.loads(d["excerpt"]) for k, d in seen if k == "agent.tool_result" and d["name"] == "propose_guard_rule"]
    assert [(a["id"], a["status"]) for a in answers] == [("fee-recipient-set", "candidate"), ("caller-balance-bound", "rejected")]
    said = " ".join(d["text"] for k, d in seen if k == "agent.say")
    assert "The harness rejected that rule" in said and "Accepted as a candidate" in said

    spec = GuardSpec.model_validate(report.guard)
    assert spec.status == "generated" and spec.origin.mode == "scripted" and spec.contract.name == "CommunityVault"
    m = spec.measurement
    assert m.summary == ("3 of 4 exploit tests are blocked by the on-chain guard alone; "
                         "5 of 5 intended-behaviour tests still pass.")
    assert {r.finding: (r.result, r.guard_errors) for r in m.exploit_tests} == {
        "F-001": ("blocked", ["InvariantViolated(id=admin.feeRecipient)"]),
        "F-002": ("blocked", ["InvariantViolated(id=admin.owner)"]),
        "F-003": ("blocked", ["GuardReentrancy()"]),
        "F-004": ("not_blocked", []),
    }
    f004 = next(r for r in m.exploit_tests if r.finding == "F-004")
    assert f004.covered_by.startswith("No layer of the firewall") and f004.with_guard == f004.without_guard
    assert m.exploits == {"total": 4, "blocked": 3, "not_blocked": 1, "inconclusive": 0}
    assert m.functional == {"total": 5, "passes": 5, "broken_by_guard": 0, "failed_otherwise": 0}
    # The probes of the fixed version are in the workspace too; they are listed and not counted.
    assert {r.test.split("::")[1] for r in m.other_security_tests} == {
        "test_feeRecipientCannotReenterDuringPayout", "test_outsiderCannotTakeOwnershipDirectly",
        "test_outsiderCannotClaimAccruedFees", "test_vaultStaysSolventAfterBlockedFee"}

    status = {i.id: (i.status, i.proposed_by) for i in spec.invariants}
    assert status["admin.feeRecipient"] == ("validated", ["heuristic:configuration-variable", "finding:F-001"])
    assert status["admin.owner"] == ("validated", ["heuristic:role-variable", "finding:F-002"])
    assert status["fee-recipient-set"] == ("validated", ["agent", "finding:F-001"])
    assert status["caller-balance-bound"][0] == "rejected"
    rejected = next(i for i in spec.invariants if i.id == "caller-balance-bound")
    assert "test_sweepOnlyTakesExcess" in rejected.reason
    # One relaxation: the owner's sweep takes out 1 ETH the owner never put in. The members' withdrawals in
    # the other tests are their own deposits of the same window and are not counted, and the round trip ban
    # cannot arm in the replay build, so it is neither tripped nor calibrated.
    assert [(r.field, r.after, r.test.split("::")[1]) for r in spec.limits.relaxations] == [
        ("capFloor", str(ETH), "test_sweepOnlyTakesExcess")]
    assert spec.limits.relaxations[0].error == f"TxOutflowCapExceeded(attempted={ETH}, cap=1)"
    assert spec.limits.value("banSameBlockRoundTrip") is True and spec.version == 2
    assert {f.signature for f in spec.functions if f.attestation_gated} == {
        "setFeeRecipient(address)", "setFee(uint256)", "transferOwnership(address)", "pause()", "sweepExcess(address)"}

    # Events, files and both renderings of the report.
    assert [(d["phase"], d["status"]) for k, d in seen if k == "phase"][-2:] == [("guard", "started"), ("guard", "done")]
    emitted = [d for k, d in seen if k == "guard.spec"]
    assert len(emitted) == 1 and emitted[0]["spec"] == report.guard and emitted[0]["error"] is None
    run_dir = tmp_path / report.run_id
    for name in ("guard/guard-spec.json", "guard/GuardedCommunityVault.sol", "guard/replay.json"):
        assert (run_dir / name).exists()
    assert json.loads((run_dir / "report.json").read_text())["guard"] == report.guard
    md, html = (run_dir / "report.md").read_text(), (run_dir / "report.html").read_text()
    for text in (md, html):
        assert m.summary in text and "Not blocked" in text and "This needs the code fix" in text
        assert "not production traffic" in text and "Only layer 2 was measured" in text
    assert "| `admin.owner` | Validated | `owner == pre_owner \\|\\| msg.sender == pre_owner` |" in md
    assert 'href="#guard"' in html and "<em>3/4</em>" in html
    # The guarded twin is the ORIGINAL code: the bugs the audit found are all still in it.
    twin = (run_dir / "guard/GuardedCommunityVault.sol").read_text()
    assert 'function setFeeRecipient(address next) guarded("admin") external {' in twin
    assert 'require(tx.origin == owner, "not owner");' in twin and "nonReentrant" not in twin
