"""End-to-end test of the audit -> remediate -> re-test loop with a scripted LLM.

The scripted client stands in for Claude so the harness logic (policy checks, independent
verification of evidence, differential verification, immutability of tests, acceptance
criteria, reporting) is exercised deterministically without network access.
"""

import hashlib
from pathlib import Path

import pytest
from anthropic.types.beta import BetaMessage

from breachzero.models import FindingStatus
from breachzero.pipeline import AuditConfig, AuditPipeline
from breachzero.tools.base import which

FIX = Path(__file__).parent / "fixtures"

REGRESSION_TEST = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
import "forge-std/Test.sol";
import "../../src/NameRegistry.sol";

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

HARNESS = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
import "../../src/NameRegistry.sol";

contract Outsider { function poke(NameRegistry r, uint256 p) external { r.setPrice(p); } }

contract RegistryProps {
    NameRegistry reg; Outsider out;
    constructor() { reg = new NameRegistry(); out = new Outsider(); }
    function outsiderSetPrice(uint256 p) external { try out.poke(reg, p) {} catch {} }
    function echidna_price_only_owner() external view returns (bool) { return reg.price() == 1 ether; }
}
"""

FIXED = (FIX / "NameRegistry.sol").read_text().replace(
    "    function setPrice(uint256 p) external {\n",
    "    function setPrice(uint256 p) external {\n        require(msg.sender == owner, \"not owner\");\n")

ESCAPE_ATTEMPT = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
import "forge-std/Test.sol";
contract X is Test { function test_x() public { string[] memory c = new string[](1); c[0] = "id"; vm.ffi(c); } }
"""


def call(name, **inp):
    return (name, inp)


AUDITOR = [
    [call("list_workspace"), call("read_file", path="src/NameRegistry.sol")],
    [call("write_test", path="test/security/Escape.t.sol", content=ESCAPE_ATTEMPT)],  # must be rejected
    [call("write_test", path="test/security/F001_SetPriceAccess.t.sol", content=REGRESSION_TEST)],
    [call("record_finding", title="Anyone can change the registration price", severity="high",
          category="access-control", affected=["NameRegistry.setPrice"],
          description="setPrice has no authorization check.",
          impact="Any account can set the price to 0 and register names for free, or price users out.",
          regression_test_path="test/security/F001_SetPriceAccess.t.sol",
          regression_test_name="test_outsiderCannotSetPrice", source_tools=["manual"])],
    [call("write_test", path="test/fuzz/RegistryProps.sol", content=HARNESS)],
    [call("finish_audit", summary="One access-control issue confirmed.",
          coverage_notes="All external functions reviewed; price invariant fuzzed.", residual_risks=[])],
    # iteration 1 (re-audit)
    [call("run_forge_tests", match_path="test/security/*")],
    [call("write_test", path="test/security/F001_SetPriceAccess.t.sol", content=REGRESSION_TEST)],  # immutable
    [call("finish_audit", summary="Fix verified; no new issues.", coverage_notes="Re-ran all tests.",
          residual_risks=["Price changes are not time-locked."])],
]

REMEDIATOR = [
    [call("write_test", path="test/security/F001_SetPriceAccess.t.sol", content="x")],  # not a remediator tool
    [call("write_source", path="src/NameRegistry.sol", content=FIXED)],
    [call("run_forge_tests")],
    [call("finish_remediation", summary="Added owner check to setPrice.",
          changes=[{"finding_id": "F-001", "change": "require(msg.sender == owner)", "rationale": "restore authorization"}])],
]


class ScriptedClient:
    def __init__(self):
        self.queues = {"auditor": list(AUDITOR), "remediator": list(REMEDIATOR)}
        self.requests = []
        self.n = 0

    def create(self, **params):
        agent = "auditor" if "audit agent" in params["system"][0]["text"] else "remediator"
        self.requests.append((agent, params))
        last = params["messages"][-1]
        if agent == "auditor" and isinstance(last.get("content"), list):
            self.last_results = last["content"]
        step = self.queues[agent].pop(0)
        content = []
        for name, inp in step:
            self.n += 1
            content.append({"type": "tool_use", "id": f"toolu_{self.n:04d}", "name": name, "input": inp})
        return BetaMessage.model_validate({
            "id": f"msg_{self.n}", "type": "message", "role": "assistant", "model": params["model"],
            "content": content, "stop_reason": "tool_use", "stop_sequence": None,
            "usage": {"input_tokens": 100, "output_tokens": 50},
        })


needs_tools = pytest.mark.skipif(not all(which(t) for t in ("forge", "anvil", "echidna", "medusa")),
                                 reason="Foundry/Echidna/Medusa not installed")


@needs_tools
def test_full_loop(tmp_path):
    client = ScriptedClient()
    acc = AuditConfig.load_acceptance(None)
    acc["mythril"]["enabled"] = False
    acc["fuzzing"]["budget_seconds"] = 10
    acc["max_iterations"] = 2
    cfg = AuditConfig(contracts=[FIX / "NameRegistry.sol"], functional_tests=[FIX / "NameRegistry.functional.t.sol"],
                      acceptance=acc, runs_dir=tmp_path, llm_client=client)
    report = AuditPipeline(cfg).run()

    # Requests carry the configured API features.
    agent, params = client.requests[0]
    assert params["model"] == "claude-opus-5-5"
    assert params["thinking"]["type"] == "adaptive"
    assert params["fallbacks"] == "default"
    assert all(t["eager_input_streaming"] for t in params["tools"])

    f = report.findings[0]
    assert f.id == "F-001"
    assert f.status == FindingStatus.RESOLVED, f
    assert f.resolved_in_iteration == 1
    assert len(report.iterations) == 2

    it0, it1 = report.iterations
    c0 = {c.name: c.passed for c in it0.criteria}
    c1 = {c.name: c.passed for c in it1.criteria}
    assert c0["security_regression_tests"] is False          # bug demonstrated on v0
    assert c0["invariants_and_fuzzing"] is False             # fuzzers break the invariant on v0
    assert all(c1.values()), it1.criteria                    # v1 meets every criterion
    assert report.accepted
    assert "not a guarantee" in report.verdict

    run_dir = tmp_path / report.run_id
    assert not (run_dir / "workspace/test/security/Escape.t.sol").exists()  # policy rejected vm.ffi
    for name in ("report.json", "report.md", "report.html"):
        assert (run_dir / name).exists()
    assert "require(msg.sender == owner" in (run_dir / "versions/v1/NameRegistry.sol").read_text()
    # The test file the remediator tried to touch is unchanged.
    assert (run_dir / "workspace/test/security/F001_SetPriceAccess.t.sol").read_text() == REGRESSION_TEST

    # Firewall layer 1 rides along: a guard spec for the audited original, and the audit's own exploit
    # test replayed against that original with the on-chain guard on. It changes nothing above.
    guard = report.guard
    assert guard["status"] == "generated" and guard["origin"]["run_id"] == report.run_id
    assert guard["contract"]["name"] == "NameRegistry" and guard["contract"]["version"] == "v0"
    assert guard["contract"]["source_sha256"] == hashlib.sha256((FIX / "NameRegistry.sol").read_bytes()).hexdigest()
    assert {f["signature"]: (f["class"], f["guarded"]) for f in guard["functions"]} == {
        "register(bytes32)": ("inflow", True), "withdraw()": ("privileged", True), "setPrice(uint256)": ("privileged", True)}
    price = next(i for i in guard["invariants"] if i["id"] == "admin.price")
    assert price["status"] == "validated" and price["proposed_by"] == ["heuristic:configuration-variable", "finding:F-001"]
    # The limits are the fields of the v2 guard configuration, which is what spec version 2 says.
    limits = [l["field"] for l in guard["limits"]["config"]]
    assert guard["version"] == 2 and "cancelMemory" not in limits and limits[-2:] == ["capCeiling", "configDelay"]
    measured = guard["measurement"]
    assert measured["summary"] == ("1 of 1 exploit tests are blocked by the on-chain guard alone; "
                                   "2 of 2 intended-behaviour tests still pass.")
    exploit, = measured["exploit_tests"]
    assert (exploit["finding"], exploit["result"], exploit["guard_errors"]) == (
        "F-001", "blocked", ["InvariantViolated(id=admin.price)"])
    assert exploit["without_guard"].startswith("fails: outsider changed the registration price")
    assert measured["functional"] == {"total": 2, "passes": 2, "broken_by_guard": 0, "failed_otherwise": 0}
    assert any("not production traffic" in c for c in measured["caveats"])
    for name in ("guard/guard-spec.json", "guard/GuardedNameRegistry.sol", "guard/replay.json"):
        assert (run_dir / name).exists()
    # The twin is the vulnerable original behind the guard, not the fixed version.
    twin = (run_dir / "guard/GuardedNameRegistry.sol").read_text()
    assert 'function setPrice(uint256 p) guarded("admin") external {\n        price = p;' in twin
    assert "## Firewall guard" in (run_dir / "report.md").read_text()
    assert measured["summary"] in (run_dir / "report.html").read_text()
    assert not any(l.startswith("Firewall guard") for l in report.limitations)
