import datetime as dt

import pytest
import yaml

from breachzero.policy import (LiveAuthorization, PolicyViolation, assert_sandbox_rpc, check_agent_solidity,
                          is_loopback_url, require_live_authorization)


def test_loopback_detection():
    assert is_loopback_url("http://127.0.0.1:8545")
    assert is_loopback_url("http://localhost:8545")
    assert is_loopback_url("http://[::1]:8545")
    assert not is_loopback_url("https://eth-mainnet.example.com/v2/key")
    assert not is_loopback_url("http://10.0.0.5:8545")


def test_sandbox_rpc_rules():
    assert_sandbox_rpc("http://127.0.0.1:8545", 31337)
    with pytest.raises(PolicyViolation):
        assert_sandbox_rpc("https://rpc.example.org", 31337)
    with pytest.raises(PolicyViolation):
        assert_sandbox_rpc("http://127.0.0.1:8545", 1)  # local fork of mainnet id is not a sandbox


@pytest.mark.parametrize("snippet", [
    'vm.ffi(cmd);', 'vm.createSelectFork("mainnet");', 'vm.envUint("PK");', 'vm.startBroadcast();',
    'vm.writeFile("x", "y");', 'vm.rpc("eth_x", "[]");', 'string memory u = "https://x.io";',
])
def test_guard_rejects_escape_cheatcodes(snippet):
    assert check_agent_solidity(f"contract T {{ function f() public {{ {snippet} }} }}")


def test_guard_allows_normal_test_code():
    src = "contract T { function f() public { vm.prank(a); vm.deal(a, 1 ether); vm.expectRevert(); vm.warp(1); } }"
    assert check_agent_solidity(src) == []


def _auth(tmp_path, **over):
    data = {"authorized_by": "security-lead", "chain_id": 1, "contracts": ["0x" + "ab" * 20],
            "actions": ["pause()"], "expires_at": (dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=1)).isoformat(),
            "reason": "incident 42"}
    data.update(over)
    p = tmp_path / "auth.yaml"
    p.write_text(yaml.safe_dump(data))
    return LiveAuthorization.load(p)


def test_live_action_requires_authorization(tmp_path):
    c = "0x" + "ab" * 20
    with pytest.raises(PolicyViolation):
        require_live_authorization(chain_id=1, contract=c, action="pause()", authorization=None)
    auth = _auth(tmp_path)
    with pytest.raises(PolicyViolation):  # wrong confirmation phrase
        require_live_authorization(chain_id=1, contract=c, action="pause()", authorization=auth, confirm=lambda _: "yes")
    with pytest.raises(PolicyViolation):  # action not authorized
        require_live_authorization(chain_id=1, contract=c, action="upgradeTo(address)", authorization=auth,
                                   confirm=lambda _: "AUTHORIZE upgradeTo(address) ababab")
    require_live_authorization(chain_id=1, contract=c, action="pause()", authorization=auth,
                               confirm=lambda _: f"AUTHORIZE pause() {c[-6:]}")
    expired = _auth(tmp_path, expires_at="2020-01-01T00:00:00+00:00")
    with pytest.raises(PolicyViolation):
        require_live_authorization(chain_id=1, contract=c, action="pause()", authorization=expired,
                                   confirm=lambda _: f"AUTHORIZE pause() {c[-6:]}")


def test_sandbox_chain_needs_no_authorization():
    require_live_authorization(chain_id=31337, contract="0x" + "00" * 20, action="pause()", authorization=None)
