"""Export of a guard spec's validated invariants as Phylax Credible Layer assertions.

Two kinds of test. The CommunityVault spec is a real one, produced by the guard phase of the audit
pipeline (Foundry needed). The purpose-built `Pool` spec is written by hand so that every shape the
exporter handles, and every reason it gives for not exporting, appears once.

What the compiler check proves and what it does not: the generated file is compiled by solc against
a STUB of credible-std that was transcribed from the library's sources and reference (see the
module docstring of export_phylax). That shows the output is well-formed Solidity and type-checks
against those signatures as transcribed. It does not show that the transcription matches the real
library, and it says nothing about how an assertion behaves on Phylax's network.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
from pathlib import Path

import pytest

from breachzero.firewall import export_phylax as X
from breachzero.firewall.export_phylax import ExportError, export_phylax, export_run, scan_source
from breachzero.firewall.spec import Capture, GuardedFunction, GuardSpec, Invariant, Origin, SourceRef
from breachzero.sandbox.workspace import ROOT, Workspace
from breachzero.tools.base import which

EXAMPLES = ROOT / "examples"
needs_forge = pytest.mark.skipif(which("forge") is None, reason="Foundry is not installed")

# credible-std as far as the generated code touches it. Transcribed, not copied: see the note above.
STUB = {
    "PhEvm.sol": """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.13;
interface PhEvm {
    struct ForkId { uint8 forkType; uint256 callIndex; }
    struct StaticCallResult { bool ok; bytes data; }
    function staticcallAt(address target, bytes calldata data, uint64 gas_limit, ForkId calldata fork)
        external view returns (StaticCallResult memory result);
    function getAssertionAdopter() external view returns (address);
}
""",
    "SpecRecorder.sol": """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.13;
enum AssertionSpec { Legacy, Reshiram, Experimental }
""",
    "Assertion.sol": """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.13;
import {PhEvm} from "./PhEvm.sol";
import {AssertionSpec} from "./SpecRecorder.sol";
abstract contract Assertion {
    PhEvm constant ph = PhEvm(address(uint160(uint256(keccak256("Kim Jong Un Sucks")))));
    uint64 internal constant FORK_VIEW_GAS = 500_000;
    function triggers() external view virtual;
    function registerFnCallTrigger(bytes4 fnSelector, bytes4 triggerSelector) internal view {}
    function registerTxEndTrigger(bytes4 fnSelector) internal view {}
    function registerAssertionSpec(AssertionSpec spec) internal {}
    function _preTx() internal pure returns (PhEvm.ForkId memory) { return PhEvm.ForkId({forkType: 0, callIndex: 0}); }
    function _postTx() internal pure returns (PhEvm.ForkId memory) { return PhEvm.ForkId({forkType: 1, callIndex: 0}); }
    function _viewAt(address target, bytes memory data, PhEvm.ForkId memory fork) internal view returns (bytes memory resultData) {
        PhEvm.StaticCallResult memory result = ph.staticcallAt(target, data, FORK_VIEW_GAS, fork);
        require(result.ok, "staticcallAt failed");
        return result.data;
    }
    function _readUintAt(address target, bytes memory data, PhEvm.ForkId memory fork) internal view returns (uint256 value) {
        return abi.decode(_viewAt(target, data, fork), (uint256));
    }
    function _readAddressAt(address target, bytes memory data, PhEvm.ForkId memory fork) internal view returns (address value) {
        return abi.decode(_viewAt(target, data, fork), (address));
    }
    function _readBoolAt(address target, bytes memory data, PhEvm.ForkId memory fork) internal view returns (bool value) {
        return abi.decode(_viewAt(target, data, fork), (bool));
    }
}
""",
}


def solc() -> str | None:
    """A solc that accepts the pragma of the generated file, or None."""
    exe = which("solc")
    if exe is None:
        return None
    version = re.search(r"Version: 0\.8\.(\d+)", subprocess.run([exe, "--version"], capture_output=True, text=True).stdout)
    return exe if version and int(version.group(1)) >= 20 else None


def compiles(tmp_path: Path, export: X.PhylaxExport) -> None:
    """Parse the file on its own, then compile it against the stub. Skips when there is no suitable solc."""
    exe = solc()
    if exe is None:
        pytest.skip("no solc 0.8.20 or later on this machine")
    stub = tmp_path / "stub" / "credible-std"
    stub.mkdir(parents=True, exist_ok=True)
    for name, text in STUB.items():
        (stub / name).write_text(text)
    path = export.write(tmp_path / "out")["solidity"]
    parsed = subprocess.run([exe, "--stop-after", "parsing", str(path)], capture_output=True, text=True)
    assert parsed.returncode == 0, parsed.stderr
    built = subprocess.run([exe, f"credible-std/={stub}/", "--allow-paths", str(tmp_path), "--bin", str(path)],
                           capture_output=True, text=True)
    assert built.returncode == 0, built.stderr
    assert "Warning" not in built.stderr, built.stderr      # no unused locals, no shadowing


def functions_in(solidity: str) -> list[str]:
    return re.findall(r"^    function (assertion_\w+)\(\) external view \{$", solidity, flags=re.M)


def body_of(solidity: str, function: str) -> list[str]:
    start = solidity.index(f"    function {function}() external view {{")
    return [line.strip() for line in solidity[start:solidity.index("\n    }\n", start)].splitlines()[1:]]


# ------------------------------------------------------------------ the real spec
RULES = [
    {"id": "fee-recipient-set", "description": "The fee recipient is never the zero address, so fees are never burned.",
     "condition": "feeRecipient != address(0)", "captures": []},
    {"id": "caller-balance-bound", "description": "One call takes out no more ETH than the caller had on deposit before it.",
     "condition": "address(this).balance + callerDeposit >= vaultBefore",
     "captures": [{"name": "callerDeposit", "expression": "balances[msg.sender]", "type": "uint256"},
                  {"name": "vaultBefore", "expression": "address(this).balance", "type": "uint256"}]},
]


@pytest.fixture(scope="module")
def community(tmp_path_factory):
    """The guard spec of the CommunityVault sample as the audit's guard phase produces it, with the
    scripted auditor's two proposals (one is validated, one is rejected by the harness)."""
    if which("forge") is None:
        pytest.skip("Foundry is not installed")
    from breachzero.firewall import generate as G

    root = tmp_path_factory.mktemp("community")
    ws = Workspace.create(root / "run", [EXAMPLES / "contracts/CommunityVault.sol"],
                          [EXAMPLES / "tests/CommunityVault.functional.t.sol"])
    ws.snapshot(0)
    spec = G.generate_guard(run_dir=ws.run_dir, ws=ws, run_id="audit-20261129-cv", mode="scripted", findings=[], rules=RULES)
    assert spec.status == "generated", spec.reason
    return spec, ws.run_dir, (EXAMPLES / "contracts/CommunityVault.sol").read_text()


@needs_forge
def test_community_vault_gets_one_assertion_per_exportable_validated_invariant(community, tmp_path):
    spec, run_dir, source = community
    status = {i.id: i.status for i in spec.invariants}
    assert status == {"solvency": "validated", "admin.owner": "validated", "admin.feeRecipient": "validated",
                      "admin.feeBps": "validated", "admin.paused": "validated", "fee-recipient-set": "validated",
                      "caller-balance-bound": "rejected"}

    out = export_phylax(spec, source=source)
    m = out.manifest
    assert out.filename == "CommunityVaultBreachZero.a.sol" and m["assertion_contract"] == "CommunityVaultBreachZeroAssertions"
    # Exactly the validated invariants an assertion can express, and nothing for the rejected one.
    assert [(e["invariant"], e["assertion"]) for e in m["exported"]] == [
        ("solvency", "assertion_solvency"), ("fee-recipient-set", "assertion_fee_recipient_set")]
    assert functions_in(out.solidity) == ["assertion_solvency", "assertion_fee_recipient_set"]
    assert "caller-balance-bound" not in out.solidity.split("pragma solidity")[1]
    assert [n["invariant"] for n in m["not_exported"]] == ["admin.owner", "admin.feeRecipient", "admin.feeBps", "admin.paused"]
    for item in m["not_exported"]:
        assert item["reason"].startswith("It depends on msg.sender.") and "weaker statement than the invariant" in item["reason"]
        assert item["status"] == "validated" and "msg.sender == pre_owner" in item["condition"]
    assert [(n["invariant"], n["status"]) for n in m["not_validated"]] == [("caller-balance-bound", "rejected")]
    assert "test_sweepOnlyTakesExcess" in m["not_validated"][0]["reason"]
    # Every invariant of the spec is accounted for in exactly one list.
    listed = [x["invariant"] for key in ("exported", "not_exported", "not_validated") for x in m[key]]
    assert sorted(listed) == sorted(i.id for i in spec.invariants)

    # The conditions are the spec's, word for word, over values read after the transaction.
    assert body_of(out.solidity, "assertion_solvency") == [
        "address bzAdopter = ph.getAssertionAdopter();",
        "PhEvm.ForkId memory bzPost = _postTx();",
        'uint256 bzBalance = _readUintAt(BZ_MULTICALL3, abi.encodeWithSignature("getEthBalance(address)", bzAdopter), bzPost);',
        'uint256 totalDeposits = _readUintAt(bzAdopter, abi.encodeWithSignature("totalDeposits()"), bzPost);',
        'require(bzBalance >= totalDeposits, "BreachZero: solvency");']
    assert body_of(out.solidity, "assertion_fee_recipient_set") == [
        "address bzAdopter = ph.getAssertionAdopter();",
        "PhEvm.ForkId memory bzPost = _postTx();",
        'address feeRecipient = _readAddressAt(bzAdopter, abi.encodeWithSignature("feeRecipient()"), bzPost);',
        'require(feeRecipient != address(0), "BreachZero: fee-recipient-set");']
    assert "/// @dev Condition of the guard spec, copied unchanged: address(this).balance >= totalDeposits" in out.solidity
    solvency = m["exported"][0]
    assert solvency["reads_after"] == ["native balance", "totalDeposits()"] and solvency["reads_before"] == []
    assert "Multicall3 is deployed at 0xcA11bde05977b3631167028862bE2a173976CA11" in solvency["assumptions"][0]
    assert m["exported"][1]["assumptions"] == [] and m["exported"][1]["proposed_by"] == ["agent"]

    # Registered for the functions the spec marks as guarded, by the selectors the spec records.
    guarded = [(f.signature, f.selector) for f in spec.functions if f.guarded]
    assert [(t["signature"], t["selector"]) for t in m["trigger"]["functions"]] == guarded and len(guarded) == 7
    registered = re.findall(r"registerFnCallTrigger\(this\.(\w+)\.selector, bytes4\((0x[0-9a-f]{8})\)\);", out.solidity)
    assert registered == [(fn, sel) for _, sel in guarded for fn in ("assertion_solvency", "assertion_fee_recipient_set")]
    assert "receive()" not in out.solidity and m["trigger"]["registered_with"] == "registerFnCallTrigger"
    assert "registerCallTrigger" not in out.solidity and "forkPostTx" not in out.solidity      # legacy and deprecated
    assert "registerAssertionSpec(AssertionSpec.Reshiram);" in out.solidity
    assert "contract CommunityVaultBreachZeroAssertions is Assertion {" in out.solidity
    compiles(tmp_path, out)


@needs_forge
def test_header_and_manifest_say_where_it_came_from_and_what_was_not_checked(community):
    spec, run_dir, source = community
    out = export_phylax(spec, source=source)
    header = out.solidity.split("pragma solidity")[0]
    assert header.startswith("// SPDX-License-Identifier: MIT\n//\n// GENERATED BY BREACHZERO. REVIEW BEFORE USE.\n")
    assert all(line.startswith("//") or not line for line in header.splitlines())
    flat = " ".join(line.removeprefix("//").strip() for line in header.splitlines())
    for needle in ("exported from the guard spec of audit run audit-20261129-cv", "for the contract CommunityVault",
                   f"sha256 {hashlib.sha256(source.encode()).hexdigest()}", "NOT COMPILED AGAINST credible-std AND NOT RUN",
                   "cf04ce2c54e61b6acd70eeff049119f3b476716e", "test it with `pcl test` before it is used",
                   "solvency -> assertion_solvency()", "fee-recipient-set -> assertion_fee_recipient_set()",
                   "admin.owner: It depends on msg.sender.", "Not validated in the audit, so not exported: caller-balance-bound.",
                   "check the state before and after the whole transaction", "It does not mean the invariant is sufficient."):
        assert needle in flat, needle
    assert "—" not in out.solidity and "secure" not in out.solidity.lower()

    m = json.loads(out.manifest_json())
    assert m["version"] == 1 and m["run_id"] == "audit-20261129-cv" and m["contract"]["name"] == "CommunityVault"
    assert m["solidity_sha256"] == hashlib.sha256(out.solidity.encode()).hexdigest()
    assert m["checked"] == {"compiled_against_credible_std": False, "run_against_phylax": False,
                            "source_matches_spec_hash": True, "source_given": True}
    assert m["credible_std"]["commit"] == "cf04ce2c54e61b6acd70eeff049119f3b476716e" and m["credible_std"]["read_on"] == "2026-11-29"
    assert len(m["credible_std"]["sources"]) >= 4 and "not compiled" in m["credible_std"]["how_read"]
    assert m["snapshots"] == {"captures": "_preTx()", "condition": "_postTx()"} and m["assertion_spec"] == "Reshiram"
    assert all(re.fullmatch(r"0x[0-9a-f]{8}", e["selector"]) for e in m["exported"])


@needs_forge
def test_export_is_deterministic_and_the_same_from_the_run_directory(community, tmp_path):
    spec, run_dir, source = community
    first, second = export_phylax(spec, source=source), export_phylax(json.loads(spec.to_json()), source=source)
    assert first.solidity == second.solidity and first.manifest_json() == second.manifest_json()
    # From a finished run: the spec and the audited source are read from the run directory, and two files are written.
    from_run = export_run(run_dir)
    assert from_run.solidity == first.solidity and from_run.manifest == first.manifest
    written = sorted(p.name for p in (run_dir / "guard" / "phylax").iterdir())
    assert written == ["CommunityVaultBreachZero.a.sol", "CommunityVaultBreachZero.manifest.json"]
    assert (run_dir / "guard/phylax/CommunityVaultBreachZero.a.sol").read_text() == first.solidity
    assert json.loads((run_dir / "guard/phylax/CommunityVaultBreachZero.manifest.json").read_text()) == first.manifest
    paths = first.write(tmp_path)
    assert paths["solidity"].read_text() == first.solidity and paths["manifest"].read_text() == first.manifest_json()
    with pytest.raises(ExportError, match="has no guard spec"):
        export_run(tmp_path)


@needs_forge
def test_an_invariant_is_listed_as_not_exported_rather_than_typed_against_the_wrong_source(community, tmp_path):
    spec, run_dir, source = community
    # Another version of the contract: refused outright, because the names could mean something else there.
    with pytest.raises(ExportError, match="does not match the SHA-256"):
        export_phylax(spec, source=source + "\n// edited\n")
    # No source at all: nothing that reads contract state can be typed, and each such invariant says so.
    blind = export_phylax(spec)
    assert blind.manifest["exported"] == [] and blind.manifest["assertion_contract"] is None
    assert [n["invariant"] for n in blind.manifest["not_exported"]] == [
        "solvency", "admin.owner", "admin.feeRecipient", "admin.feeBps", "admin.paused", "fee-recipient-set"]
    assert "the contract's source was not given" in blind.manifest["not_exported"][0]["reason"]
    assert "pragma solidity" not in blind.solidity and "No invariant of this spec could be exported." in blind.solidity
    assert blind.solidity.startswith("// SPDX-License-Identifier: MIT\n//\n// GENERATED BY BREACHZERO. REVIEW BEFORE USE.\n")
    assert blind.manifest["checked"]["source_given"] is False

    # Without the Multicall3 assumption the balance invariant is not exported, and the file does not mention it.
    strict = export_phylax(spec, source=source, native_balance="skip")
    assert [e["invariant"] for e in strict.manifest["exported"]] == ["fee-recipient-set"]
    assert strict.manifest["not_exported"][0]["invariant"] == "solvency"
    assert "none for a native balance" in strict.manifest["not_exported"][0]["reason"]
    assert "MULTICALL3" not in strict.solidity and functions_in(strict.solidity) == ["assertion_fee_recipient_set"]
    compiles(tmp_path, strict)
    with pytest.raises(ValueError):
        export_phylax(spec, source=source, native_balance="guess")


# ------------------------------------------------------------------ every shape, by hand
POOL = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract Pool {
    address public owner;
    uint256 public totalShares;
    uint64 public lastUpdate;
    bytes32 public root;
    bool public frozen;
    uint256 internal reserve;                                             // no getter
    mapping(address => uint256) public sharesOf;
    mapping(address => mapping(address => uint256)) public allowance;     // nested
    string public name = "uint256 public fake;";                          // a string that looks like a declaration
    // uint256 public commented;
    /* address public alsoCommented; */

    function price() external view returns (uint256) { return 1; }
    function quote(uint256 x) public pure returns (uint256) { return x; }
    function deposit() external payable {}
    function withdraw(uint256) external {}
    receive() external payable {}
}
"""


def invariant(ident: str, condition: str, captures: list[tuple[str, str, str]] = (), status: str = "validated",
              description: str = "d", reason: str | None = None) -> Invariant:
    return Invariant(id=ident, description=description, condition=condition, status=status, reason=reason,
                     captures=[Capture(name=n, type=t, expression=e) for n, t, e in captures])


def pool_spec(invariants: list[Invariant], guarded: bool = True) -> GuardSpec:
    fn = lambda sig, sel, cls, on: GuardedFunction(signature=sig, selector=sel, cls=cls, scope="s" if on else None,
                                                   guarded=on, attestation_gated=False, reason="r")
    return GuardSpec(origin=Origin(run_id="run-pool", mode="tools", generated_at="2026-11-29T00:00:00+00:00"),
                     contract=SourceRef(name="Pool", file="src/Pool.sol", source_sha256=hashlib.sha256(POOL.encode()).hexdigest()),
                     functions=[fn("deposit()", "0xd0e30db0", "inflow", guarded), fn("withdraw(uint256)", "0x2e1a7d4d", "outflow", guarded),
                                fn("receive()", None, "inflow", True), fn("price()", "0xa035b1fe", "view", False)],
                     invariants=invariants)


def test_what_the_source_scan_takes_as_readable():
    names = scan_source(POOL).names
    assert {n: (g.type, g.key, g.call) for n, g in names.items()} == {
        "owner": ("address", None, False), "totalShares": ("uint256", None, False), "lastUpdate": ("uint64", None, False),
        "root": ("bytes32", None, False), "frozen": ("bool", None, False), "sharesOf": ("uint256", "address", False),
        "price": ("uint256", None, True)}
    # Declared twice with different types: not guessed.
    assert "x" not in scan_source("contract A { uint256 public x; } contract B { address public x; }").names
    assert scan_source("contract A { uint public x; address payable public y; }").names["x"].type == "uint256"
    assert scan_source("contract A { address payable public y; }").names["y"].type == "address"


def test_captures_are_read_before_the_transaction_and_the_condition_after_it(tmp_path):
    spec = pool_spec([
        invariant("shares-only-grow", "totalShares >= sharesBefore", [("sharesBefore", "uint256", "totalShares")]),
        invariant("balance-and-clock", "address(this).balance + 1 ether >= balanceBefore && lastUpdate >= updateBefore",
                  [("balanceBefore", "uint256", "address(this).balance"), ("updateBefore", "uint64", "lastUpdate")]),
        invariant("owner-keeps-half", "sharesOf[owner] >= ownerSharesBefore / 2 && price() > 0 && root != bytes32(0) && !frozen",
                  [("ownerSharesBefore", "uint256", "sharesOf[owner] + 0")]),
        invariant("self-is-not-owner", "owner != address(this) && uint160(owner) > type(uint8).max"),
    ])
    out = export_phylax(spec, source=POOL)
    assert functions_in(out.solidity) == ["assertion_shares_only_grow", "assertion_balance_and_clock",
                                          "assertion_owner_keeps_half", "assertion_self_is_not_owner"]
    assert out.manifest["not_exported"] == []
    assert body_of(out.solidity, "assertion_shares_only_grow") == [
        "address bzAdopter = ph.getAssertionAdopter();",
        "PhEvm.ForkId memory bzPre = _preTx();",
        "PhEvm.ForkId memory bzPost = _postTx();",
        'uint256 sharesBefore = _readUintAt(bzAdopter, abi.encodeWithSignature("totalShares()"), bzPre);',
        'uint256 totalShares = _readUintAt(bzAdopter, abi.encodeWithSignature("totalShares()"), bzPost);',
        'require(totalShares >= sharesBefore, "BreachZero: shares-only-grow");']
    clock = body_of(out.solidity, "assertion_balance_and_clock")
    assert clock[3:] == [
        'uint256 balanceBefore = _readUintAt(BZ_MULTICALL3, abi.encodeWithSignature("getEthBalance(address)", bzAdopter), bzPre);',
        'uint64 updateBefore = abi.decode(_viewAt(bzAdopter, abi.encodeWithSignature("lastUpdate()"), bzPre), (uint64));',
        'uint256 bzBalance = _readUintAt(BZ_MULTICALL3, abi.encodeWithSignature("getEthBalance(address)", bzAdopter), bzPost);',
        'uint64 lastUpdate = abi.decode(_viewAt(bzAdopter, abi.encodeWithSignature("lastUpdate()"), bzPost), (uint64));',
        'require(bzBalance + 1 ether >= balanceBefore && lastUpdate >= updateBefore, "BreachZero: balance-and-clock");']
    # A capture that is more than one read gets its own scope and its own names: the same variables are
    # read again afterwards, from the other snapshot.
    half = body_of(out.solidity, "assertion_owner_keeps_half")
    assert half[3:9] == [
        "uint256 ownerSharesBefore;",
        "{",
        'address bzPre_owner = _readAddressAt(bzAdopter, abi.encodeWithSignature("owner()"), bzPre);',
        'uint256 bzPre_sharesOf_1 = _readUintAt(bzAdopter, abi.encodeWithSignature("sharesOf(address)", bzPre_owner), bzPre);',
        "ownerSharesBefore = bzPre_sharesOf_1 + 0;",
        "}"]
    assert half[9:] == [
        'address owner = _readAddressAt(bzAdopter, abi.encodeWithSignature("owner()"), bzPost);',
        'uint256 bz_sharesOf_1 = _readUintAt(bzAdopter, abi.encodeWithSignature("sharesOf(address)", owner), bzPost);',
        'uint256 bz_price = _readUintAt(bzAdopter, abi.encodeWithSignature("price()"), bzPost);',
        'bytes32 root = abi.decode(_viewAt(bzAdopter, abi.encodeWithSignature("root()"), bzPost), (bytes32));',
        'bool frozen = _readBoolAt(bzAdopter, abi.encodeWithSignature("frozen()"), bzPost);',
        'require(bz_sharesOf_1 >= ownerSharesBefore / 2 && bz_price > 0 && root != bytes32(0) && !frozen, '
        '"BreachZero: owner-keeps-half");']
    assert body_of(out.solidity, "assertion_self_is_not_owner")[-1] == (
        'require(owner != bzAdopter && uint160(owner) > type(uint8).max, "BreachZero: self-is-not-owner");')
    exported = {e["invariant"]: e for e in out.manifest["exported"]}
    assert exported["owner-keeps-half"]["reads_before"] == ["owner()", "sharesOf(address)"]
    assert exported["owner-keeps-half"]["reads_after"] == ["owner()", "sharesOf(address)", "price()", "root()", "frozen()"]
    assert exported["balance-and-clock"]["assumptions"] and not exported["shares-only-grow"]["assumptions"]
    # receive() is guarded but has nothing to trigger on, and the manifest says so.
    assert out.manifest["trigger"]["guarded_without_selector"] == ["receive()"]
    assert any("receive() is guarded in the spec but has no selector" in n for n in out.manifest["notes"])
    assert out.solidity.count("registerFnCallTrigger(") == 2 * 4
    compiles(tmp_path, out)


def test_what_does_not_fit_the_model_is_listed_with_its_reason_and_never_weakened():
    cases = {
        "caller-is-owner": ("msg.sender == owner", (), "It depends on msg.sender."),
        "no-value": ("msg.value == 0 || totalShares > 0", (), "It depends on msg.value."),
        "origin": ("tx.origin != address(0)", (), "It depends on tx.origin, which an assertion run after the transaction"),
        "fresh": ("block.timestamp >= lastUpdate", (), "It depends on block.timestamp"),
        "reserve-covered": ("reserve <= totalShares", (), "It reads `reserve`, which is not a public state variable"),
        "allowance-zero": ("allowance[owner][owner] == 0", (), "It reads `allowance`, which is not a public state variable"),
        "quoted": ("quote(1) == 1", (), "It reads `quote`"),
        "uses-this": ("this.price() > 0", (), "It uses `this`, which has no meaning outside the contract."),
        "two-statements": ("totalShares >= 0; selfdestruct(payable(owner))", (), "It is not one plain expression"),
        "string-in-it": ('keccak256("x") != root', (), "It is not one plain expression"),
        "odd-character": ("totalShares # 1", (), "It contains `#`"),
        "no-key": ("sharesOf == 0", (), "It uses the mapping `sharesOf` without a key."),
        "called-variable": ("owner() != address(0)", (), "It uses `owner` as a function or an array."),
        "capture-by-sender": ("sharesOf[owner] >= mine", (("mine", "uint256", "sharesOf[msg.sender]"),),
                              "The capture `mine`: it depends on msg.sender."),
        "capture-clash": ("totalShares >= owner", (("owner", "uint256", "totalShares"),),
                          "The capture name `owner` is also a name of the contract."),
        "capture-reserved": ("totalShares >= ph", (("ph", "uint256", "totalShares"),),
                             "The capture name `ph` cannot be used as a local variable in the assertion."),
        "capture-type": ("totalShares >= 1", (("label", "string", "totalShares"),), "The capture `label` is not of a value type."),
        "Bad Id!": ("totalShares >= 1", (), "Its id is not a short ASCII name"),
    }
    spec = pool_spec([invariant(i, cond, caps) for i, (cond, caps, _) in cases.items()]
                     + [invariant("kept", "totalShares >= 1"), invariant("thrown-out", "frozen", status="rejected", reason="broke a test"),
                        invariant("never-checked", "frozen", status="unvalidated")])
    out = export_phylax(spec, source=POOL)
    reasons = {n["invariant"]: n["reason"] for n in out.manifest["not_exported"]}
    assert list(reasons) == list(cases)                                # every one of them, in the spec's order
    for ident, (_, _, start) in cases.items():
        assert reasons[ident].startswith(start), (ident, reasons[ident])
    assert [e["invariant"] for e in out.manifest["exported"]] == ["kept"] and functions_in(out.solidity) == ["assertion_kept"]
    assert [(n["invariant"], n["status"]) for n in out.manifest["not_validated"]] == [("thrown-out", "rejected"),
                                                                                    ("never-checked", "unvalidated")]
    assert "broke a test" in out.manifest["not_validated"][0]["reason"]
    # Nothing of a refused condition reaches the code; only its id and the first sentence of the reason reach the header.
    code = out.solidity.split("pragma solidity")[1]
    assert "selfdestruct" not in out.solidity and "msg.sender" not in code and "reserve" not in code
    assert "//   two-statements: It is not one plain expression (it has a statement, a block, a string or a" in out.solidity


def test_text_from_the_spec_cannot_break_out_of_a_comment(tmp_path):
    hostile = "ends here */ contract Evil {}\n@custom:oops and a second line\n// third"
    spec = pool_spec([invariant("kept", "totalShares >= 1", description=hostile)])
    spec.origin.run_id = "run\ncontract Evil2 {}"
    spec.functions[0].signature = "deposit()\nfunction evil() external {}"
    out = export_phylax(spec, source=POOL)
    assert "\ncontract Evil" not in out.solidity and "\nfunction evil" not in out.solidity
    assert "/// @notice kept: ends here * / contract Evil {} (at)custom:oops and a second line // third" in out.solidity
    assert re.findall(r"^contract (\w+)", out.solidity, flags=re.M) == ["PoolBreachZeroAssertions"]
    compiles(tmp_path, out)
    with pytest.raises(ExportError, match="is not a contract name"):
        bad = pool_spec([])
        bad.contract.name = "Pool {} contract X"
        export_phylax(bad, source=POOL)
    with pytest.raises(ExportError, match="names no contract"):
        export_phylax(GuardSpec(origin=Origin(run_id="r", mode="tools", generated_at="t"), status="failed"))


def test_without_a_guarded_selector_the_assertions_run_at_the_end_of_every_transaction(tmp_path):
    spec = pool_spec([invariant("kept", "totalShares >= 1"), invariant("kept", "frozen == false")], guarded=False)
    out = export_phylax(spec, source=POOL)
    # Two validated invariants with the same id still get two functions.
    assert functions_in(out.solidity) == ["assertion_kept", "assertion_kept_2"]
    assert "registerFnCallTrigger" not in out.solidity
    assert out.solidity.count("registerTxEndTrigger(this.assertion_kept") == 2
    assert out.manifest["trigger"]["registered_with"] == "registerTxEndTrigger" and out.manifest["trigger"]["functions"] == []
    assert any("registerTxEndTrigger" in n for n in out.manifest["notes"])
    compiles(tmp_path, out)
