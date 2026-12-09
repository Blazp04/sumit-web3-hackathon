"""The later-phase pieces of the firewall in the HTTP API and on the command line.

The apps are built by `create_app` on temporary storage and attach to a throwaway chain through a
manifest and the environment variable, as a real start-up does. Where a route is called by a
client library and not by a browser (the EIP-3668 gateway), the app is put on a real socket with
uvicorn for the length of the test. Every command and route is checked against the chain.
"""

from __future__ import annotations

import json
import re
import shutil
import socket
import time
from types import SimpleNamespace

import httpx
import pytest
from eth_abi import decode as abi_decode
from eth_account import Account
from fastapi import FastAPI
from fastapi.testclient import TestClient
from typer.testing import CliRunner
from web3 import Web3

from breachzero.cli import app as cli
from breachzero.firewall import abi as A
from breachzero.firewall import audit_record as AR
from breachzero.firewall import ccip as C
from breachzero.firewall import cre as CRE
from breachzero.firewall import deploy as D
from breachzero.firewall import extras as X
from breachzero.firewall import keys as K
from breachzero.marketplace.crypto import Vault
from breachzero.marketplace.service import Marketplace
from breachzero.sandbox.workspace import ROOT
from breachzero.server import firewall as F
from breachzero.server.app import _OPEN_API, create_app
from breachzero.server.firewall import (CCIP_SENDERS_ENV, MANIFEST_ENV, QUORUM_ENV, FirewallManager,
                                        quorum_dev_accounts)
from breachzero.store import Store

ETH = D.ETH
RUN = "20261129-150000-ab12cd"


# ------------------------------------------------------------------ fixtures and helpers
@pytest.fixture(autouse=True)
def environment(monkeypatch):
    """Nothing from the developer's shell decides what an app or a command in these tests works on."""
    for name in (MANIFEST_ENV, QUORUM_ENV, CCIP_SENDERS_ENV, AR.AUDITOR_ENV, "BREACHZERO_REQUIRE_AUTH",
                 "BREACHZERO_FIREWALL_DRAIN_PCT", "BREACHZERO_OPERATORS", "BREACHZERO_ENV"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("BREACHZERO_SIWE_DOMAINS", "testserver")


@pytest.fixture
def make_api(tmp_path):
    """Builds apps the way `breachzero serve` does, on temporary storage, and shuts them down."""
    made = []

    def make(**manager):
        home = tmp_path / f"app{len(made)}"
        store = Store(path=home / "bz.db")
        store.init()
        market = Marketplace(store, state_dir=home / "market", chain=None, vault=Vault([Vault.generate_key().encode()]))
        options = {"pace_s": 0, "verdict_interval": 0.2, "guardian_interval": 0.2, **manager}
        fw_manager = FirewallManager(runs_dir=home / "runs", store=store, **options)
        app = create_app(store, market, firewall=fw_manager)
        env = SimpleNamespace(app=app, client=TestClient(app), manager=fw_manager, store=store, home=home)
        made.append(env)
        return env

    yield make
    for env in made:
        env.manager.shutdown()
        env.store.close()


def wait_for(check, what: str, timeout: float = 30.0, interval: float = 0.05):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = check()
        if value:
            return value
        time.sleep(interval)
    pytest.fail(f"timed out waiting for {what}")


def attach(make_api, dep, tmp_path, monkeypatch, **manager):
    """An app started with the environment variable pointing at the manifest of `dep`."""
    manifest = dep.save(tmp_path / "firewall-31337.json")
    monkeypatch.setenv(MANIFEST_ENV, str(manifest))
    env = make_api(**manager)
    wait_for(lambda: env.manager.attached, "the app to attach")
    env.manifest = manifest
    return env


def send_raw(w3: Web3, sender: str, to: str, data: str = "0x", value: int = 0, gas: int = 3_000_000) -> dict:
    tx_hash = w3.eth.send_transaction({"from": sender, "to": to, "data": data, "value": value, "gas": gas})
    return dict(w3.eth.wait_for_transaction_receipt(tx_hash))


def revert_name(w3: Web3, receipt: dict) -> str | None:
    if receipt["status"] == 1:
        return None
    res = w3.provider.make_request("debug_traceTransaction", [Web3.to_hex(receipt["transactionHash"]),
                                                              {"tracer": "callTracer"}])
    return (A.decode_error(res["result"].get("output")) or {}).get("name")


def net(amount: int) -> int:
    return amount - amount * 50 // 10_000


def hold_status(guard, hold_id: int) -> str:
    """A hold's status by field name, whatever order the ABI has the fields in."""
    item = next(i for i in A.guard_abi() if i.get("type") == "function" and i.get("name") == "getHold")
    fields = dict(zip((c["name"] for c in item["outputs"][0]["components"]), guard.functions.getHold(hold_id).call()))
    return ("none", "pending", "released", "cancelled")[fields["status"]]


def flat(output: str) -> str:
    """Terminal output as one line of words: tables and long lines wrap at whatever width the console has."""
    return " ".join(re.sub(r"[│┃┏┓┗┛┡┩╇━─└┘┴┬┳┻╭╮╰╯]", " ", output).split())


def run_cli(*args: str):
    return CliRunner().invoke(cli, ["firewall", *args])


def port_open(port: int) -> bool:
    with socket.socket() as s:
        s.settimeout(1)
        return s.connect_ex(("127.0.0.1", port)) == 0


def deploy_lookup(fw, base: str):
    gov = fw.dep.roles["governance"]
    factory = fw.w3.eth.contract(abi=A.abi("AttestationLookup"), bytecode=A.bytecode("AttestationLookup"))
    receipt = fw.w3.eth.wait_for_transaction_receipt(factory.constructor(gov, C.url_templates(base)).transact({"from": gov}))
    return fw.w3.eth.contract(address=receipt["contractAddress"], abi=A.abi("AttestationLookup"))


def write_run(root, run_id: str = "20261129-120000-abc123"):
    """The two files an audit record is built from, written by hand (no audit, no Foundry)."""
    run = root / run_id
    (run / "guard").mkdir(parents=True)
    spec = {"version": 2, "status": "generated", "reason": None, "contract": {"name": "DemoVault"},
            "origin": {"run_id": run_id, "mode": "tools"}, "invariants": []}
    (run / "guard" / "guard-spec.json").write_text(json.dumps(spec))
    (run / "report.json").write_text(json.dumps({"run_id": run_id, "guard": spec}))
    return run


@pytest.fixture(scope="module")
def sample_runs(tmp_path_factory):
    """A runs folder holding one audit run with a real guard spec (the pipeline's guard phase on the
    CommunityVault sample; Foundry needed), generated once for the tests that export it."""
    from breachzero.tools.base import which

    if which("forge") is None:
        pytest.skip("Foundry is not installed")
    runs = tmp_path_factory.mktemp("runs")
    X.generate_sample_spec(runs / RUN, run_id=RUN)
    return runs


# ====================================================================== the EIP-3668 gateway of the app
def test_ccip_through_the_real_app_on_a_real_socket_ends_in_mined_withdrawals(make_api, fw, tmp_path, monkeypatch):
    w3, vault = fw.w3, fw.contract("GuardedVault")
    alice, bob, whale = (fw.dep.roles[r] for r in ("alice", "bob", "whale"))
    port = C._free_port()
    base = f"http://127.0.0.1:{port}"
    lookup = deploy_lookup(fw, base)
    fw.dep.contracts["AttestationLookup"] = lookup.address          # the manifest names the lookup the gateway serves
    env = attach(make_api, fw.dep, tmp_path, monkeypatch)
    env.manager.set_services(guardian=False)      # two 6 ETH exits in a row are what the guardian pauses for
    screener = env.manager._live.screener
    seen: list[dict] = []
    screen = screener.screen
    monkeypatch.setattr(screener, "screen", lambda *a, **kw: (seen.append(kw), screen(*a, **kw))[1])
    withdraw = vault.encode_abi("withdraw", [6 * ETH])

    with C.serve(env.app, port=port):
        assert revert_name(w3, send_raw(w3, alice, vault.address, withdraw)) == "AttestationRequired"
        # By hand: GET, callback, send. The withdrawal is mined and pays what the vault owes.
        found = C.resolve(w3, lookup.address, vault.address, alice, withdraw)
        assert (found.method, found.status) == ("GET", 200) and found.url == f"{base}/api/firewall/ccip/{{sender}}/{{data}}.json"
        wallet = w3.eth.get_balance(alice)
        receipt = send_raw(w3, alice, vault.address, found.calldata)
        assert receipt["status"] == 1 and vault.functions.balanceOf(alice).call() == 24 * ETH
        assert w3.eth.get_balance(alice) - wallet + receipt["gasUsed"] * receipt["effectiveGasPrice"] == net(6 * ETH)
        assert seen == [{"client": "127.0.0.1"}]                    # the caller's address is the second rate-limit key

        # web3.py's own client, over POST (the lookup is switched to its POST URL).
        send_raw(w3, fw.dep.roles["governance"], lookup.address, lookup.encode_abi("setGatewayUrls", [[C.url_templates(base)[1]]]))
        calldata = C.resolve_with_web3(fw.url, lookup.address, vault.address, whale, withdraw, allow_http=True, loopback=True)
        assert env.manager._live.gateway.requests(1)[0] == {**env.manager._live.gateway.requests(1)[0], "via": "POST", "status": 200}
        assert send_raw(w3, whale, vault.address, calldata)["status"] == 1
        assert vault.functions.balanceOf(whale).call() == 144 * ETH

        # A decline, a malformed request, a lookup contract the gateway does not serve.
        with pytest.raises(C.LookupFailed) as over:
            C.resolve(w3, lookup.address, vault.address, whale, vault.encode_abi("withdraw", [30 * ETH]))
        assert over.value.status == 403 and over.value.body["route"] == "hold" and over.value.body["code"] == "declined"
        request = "0x" + C.encode_request(31337, vault.address, bob, vault.encode_abi("withdraw", [ETH])).hex()
        with httpx.Client(timeout=15) as http:
            path = base + C.GATEWAY_PATH
            bad = http.post(path, json={"sender": lookup.address, "data": "0xdeadbeef"})
            assert bad.status_code == 400 and bad.json()["code"] == "bad_request" and bad.json()["message"] == bad.json()["detail"]
            assert http.get(f"{path}/{lookup.address.lower()}/0x00.json").status_code == 400
            foreign = http.post(path, json={"sender": alice, "data": request})
            assert foreign.status_code == 404 and foreign.json()["code"] == "unknown_sender"
            assert http.post(path, content=b"nope").status_code == 400

            # One rate limit for both doors: bob's requests through attest and through the gateway
            # count against the same two per minute.
            screener._limiter._state.clear()
            screener._limiter.per_minute = 2
            first = http.post(base + "/api/firewall/attest", json={"guard": vault.address, "from": bob,
                                                                   "data": vault.encode_abi("withdraw", [ETH])})
            assert first.status_code == 200 and first.json()["decision"] == "approve"
            assert http.get(f"{path}/{lookup.address.lower()}/{request}.json").status_code == 200
            limited = http.post(path, json={"sender": lookup.address, "data": request})
            assert limited.status_code == 429 and limited.json()["code"] == "rate_limited"
            assert "more than 2 requests of this account in the last minute" in limited.json()["message"]
            again = http.post(base + "/api/firewall/attest", json={"guard": vault.address, "from": bob,
                                                                   "data": vault.encode_abi("withdraw", [ETH])})
            assert again.status_code == 200 and [r["code"] for r in again.json()["reasons"]] == ["rate_limited"]

            # The gateway's decisions are the screener's: one log for both doors.
            log = http.get(base + "/api/firewall/decisions").json()
            assert log["counts"] == {"approve": 4, "decline": 3} and len(log["decisions"]) == 7
    assert not port_open(port)


def test_ccip_stays_open_behind_operator_auth_and_answers_503_when_it_cannot_decide(make_api, fw, tmp_path, monkeypatch):
    assert "/api/firewall/ccip" in _OPEN_API and "/api/firewall/attest" in _OPEN_API
    vault, alice = fw.contract("GuardedVault"), fw.dep.roles["alice"]
    request = "0x" + C.encode_request(31337, vault.address, alice, vault.encode_abi("withdraw", [6 * ETH])).hex()
    sender = "0x" + "11" * 20

    # Not attached: 503, which sends an EIP-3668 client on to the next URL, with the way that is still open.
    idle = make_api().client
    res = idle.get(f"/api/firewall/ccip/{sender}/{request}.json")
    assert res.status_code == 503 and res.json()["code"] == "not_attached" and res.json()["hold_path_open"] is True
    assert MANIFEST_ENV in res.json()["message"] and res.headers["access-control-allow-origin"] == "*"
    assert idle.post("/api/firewall/ccip", json={"sender": sender, "data": request}).status_code == 503

    monkeypatch.setenv("BREACHZERO_REQUIRE_AUTH", "true")
    env = attach(make_api, fw.dep, tmp_path, monkeypatch)
    c = env.client
    for path in ("/api/firewall/status", "/api/firewall/decisions", f"/api/runs/{RUN}/guard/phylax"):
        assert c.get(path).status_code == 401, path
    assert c.post("/api/firewall/replay-history", json={}).status_code == 401
    # A protocol's user, with no session at all, gets an answer from both forms. No sender list is
    # configured here, so any lookup contract is served.
    ok = c.get(f"/api/firewall/ccip/{sender}/{request}.json")
    assert ok.status_code == 200 and ok.json()["data"].startswith("0x")
    assert c.post("/api/firewall/ccip", json={"sender": sender, "data": request}).status_code == 200
    assert c.post("/api/firewall/ccip", json={"sender": sender, "data": "0x00"}).status_code == 400
    assert c.options("/api/firewall/ccip").status_code == 204
    # What came back is abi.encode(attestation, signatures) for exactly that call.
    att, signatures = abi_decode(["(address,address,bytes4,bytes32,uint256,uint256,uint64,uint64)", "bytes"],
                                 bytes.fromhex(ok.json()["data"][2:]))
    assert Web3.to_checksum_address(att[0]) == alice and Web3.to_checksum_address(att[1]) == vault.address
    assert att[2] == bytes.fromhex(vault.encode_abi("withdraw", [6 * ETH])[2:10]) and len(signatures) == 65

    # Switched off by an operator: 503 with the reason.
    env.manager.set_services(screener=False)
    off = c.get(f"/api/firewall/ccip/{sender}/{request}.json")
    assert off.status_code == 503 and off.json()["code"] == "screener_offline" and off.json()["route"] == "hold"


def test_the_gateway_serves_the_senders_the_manifest_and_the_environment_name(fw, monkeypatch):
    dep, alice, bob = fw.dep, fw.dep.roles["alice"], fw.dep.roles["bob"]
    assert FirewallManager._ccip_senders(dep) == []                               # nothing configured: any sender
    dep.contracts["AttestationLookup"] = alice
    monkeypatch.setenv(CCIP_SENDERS_ENV, f" {bob} , not-an-address ,")
    assert FirewallManager._ccip_senders(dep) == [bob, alice]


# ====================================================================== history replay
def test_replay_history_route_replays_the_attached_deployments_open_vault(make_api, fw, tmp_path, monkeypatch):
    w3, vault = fw.w3, fw.contract("OpenVault")
    alice, whale = fw.dep.roles["alice"], fw.dep.roles["whale"]
    idle = make_api().client
    assert idle.post("/api/firewall/replay-history").status_code == 503

    env = attach(make_api, fw.dep, tmp_path, monkeypatch)
    c = env.client
    small = send_raw(w3, alice, vault.address, vault.encode_abi("withdraw", [ETH]))
    large = send_raw(w3, whale, vault.address, vault.encode_abi("withdraw", [6 * ETH]))
    assert small["status"] == large["status"] == 1
    head = w3.eth.block_number

    res = c.post("/api/firewall/replay-history")
    assert res.status_code == 200
    report = res.json()
    assert report["kind"] == "history_replay" and report["source"]["address"] == vault.address
    assert report["counts"]["transactions"] == 5 and report["counts"]["passes"] == 4       # three seeding deposits
    assert report["counts"]["needs_attestation"] == 1 and report["counts"]["blocked"] == 0
    assert report["headline"]["text"].startswith("0 of 5 transactions that succeeded historically were blocked")
    rows = {r["hash"]: r for r in report["transactions"]}
    assert rows[Web3.to_hex(large["transactionHash"])]["result"] == "needs_attestation"
    assert rows[Web3.to_hex(small["transactionHash"])]["result"] == "passes" and report["screener"] is None
    # With the screener asked: the same call is re-sent with an attestation and goes through.
    screened = c.post("/api/firewall/replay-history", json={"screen": True, "placement": "relocated"}).json()
    assert screened["options"]["screen"] is True and screened["twin"]["placement"] != "same_address"
    assert screened["screener"] is not None
    assert {r["hash"]: r for r in screened["transactions"]}[Web3.to_hex(large["transactionHash"])]["screener"]["decision"] == "approve"
    earlier = c.post("/api/firewall/replay-history", json={"to_block": int(small["blockNumber"])}).json()
    assert earlier["counts"]["transactions"] == 4
    # Read-only for the chain, and nothing of it lands in the live decision log.
    assert w3.eth.block_number == head and c.get("/api/firewall/decisions").json()["decisions"] == []

    for body, why in [({"placement": "sideways"}, "placement must be"), ({"to_block": "soon"}, "to_block must be"),
                      ({"to_block": -1}, "to_block must be"), ({"speed": "fast"}, "unknown option"), ([1], "JSON object")]:
        bad = c.post("/api/firewall/replay-history", json=body)
        assert bad.status_code == 400 and why in bad.json()["detail"], body
    # One at a time.
    assert env.manager._replaying.acquire(blocking=False)
    try:
        busy = c.post("/api/firewall/replay-history")
        assert busy.status_code == 409 and "already running" in busy.json()["detail"]
    finally:
        env.manager._replaying.release()
    # Only for a sandbox deployment: the twin's roles are the node's own accounts.
    monkeypatch.setattr(K, "is_sandbox", lambda rpc_url, chain_id: False)
    refused = c.post("/api/firewall/replay-history")
    assert refused.status_code == 400 and "sandbox deployment" in refused.json()["detail"]


# ====================================================================== Phylax export of a run
def test_phylax_route_exports_the_guard_spec_of_a_run_into_its_own_folder(sample_runs, tmp_path):
    runs = tmp_path / "runs"
    shutil.copytree(sample_runs, runs, symlinks=True)
    app = FastAPI()
    F.mount(app, FirewallManager(runs_dir=runs, store=Store(path=tmp_path / "bz.db")), lambda log, after: None)
    c = TestClient(app)
    folder = runs / RUN / "guard" / "phylax"
    assert not folder.exists()

    res = c.get(f"/api/runs/{RUN}/guard/phylax")
    assert res.status_code == 200
    out = res.json()
    assert set(out) == {"run_id", "filename", "solidity", "manifest", "counts", "files"}
    assert out["run_id"] == RUN and out["filename"] == "CommunityVaultBreachZero.a.sol"
    assert out["counts"] == {"exported": 2, "not_exported": 4, "not_validated": 1}
    assert "contract CommunityVaultBreachZeroAssertions is Assertion {" in out["solidity"]
    assert "NOT COMPILED AGAINST credible-std" in " ".join(out["solidity"].split("pragma solidity")[0].replace("//", " ").split())
    assert [e["invariant"] for e in out["manifest"]["exported"]] == ["solvency", "fee-recipient-set"]
    assert all(n["reason"].startswith("It depends on msg.sender.") for n in out["manifest"]["not_exported"])
    assert out["manifest"]["checked"]["compiled_against_credible_std"] is False
    # Written into the run's own folder, and nowhere else in the run.
    assert out["files"] == {"solidity": "guard/phylax/CommunityVaultBreachZero.a.sol",
                            "manifest": "guard/phylax/CommunityVaultBreachZero.manifest.json"}
    assert sorted(p.name for p in folder.iterdir()) == ["CommunityVaultBreachZero.a.sol", "CommunityVaultBreachZero.manifest.json"]
    assert (folder / out["filename"]).read_text() == out["solidity"]
    assert json.loads((folder / "CommunityVaultBreachZero.manifest.json").read_text()) == out["manifest"]
    assert c.get(f"/api/runs/{RUN}/guard/phylax").json() == out                      # the same bytes every time

    assert c.get("/api/runs/20200101-000000-ffffff/guard/phylax").status_code == 404
    assert c.get("/api/runs/..%2F..%2Fetc/guard/phylax").status_code == 404
    assert c.get("/api/runs/not-a-run-id/guard/phylax").status_code == 404
    bare = runs / "20261129-160000-000000"
    bare.mkdir()
    no_spec = c.get(f"/api/runs/{bare.name}/guard/phylax")
    assert no_spec.status_code == 404 and no_spec.json()["detail"] == "the run has no guard spec"
    # The audited source no longer matches the hash in the spec: refused, not typed against other code.
    source = runs / RUN / "versions" / "v0" / "CommunityVault.sol"
    source.write_text(source.read_text() + "\n// edited after the audit\n")
    changed = c.get(f"/api/runs/{RUN}/guard/phylax")
    assert changed.status_code == 409 and "SHA-256" in changed.json()["detail"]


def test_phylax_route_of_the_real_app_resolves_runs_the_way_the_audit_routes_do(make_api):
    missing = "20000101-000000-ffffff"
    assert not (ROOT / "runs" / missing).exists()
    c = make_api().client
    assert c.get(f"/api/runs/{missing}/guard/phylax").status_code == 404
    assert c.get("/api/runs/nope/guard/phylax").status_code == 404
    assert c.get(f"/api/runs/{missing}").status_code == 404                            # the existing route, untouched


# ====================================================================== quorum mode
@pytest.fixture
def quorum_chain():
    """A chain whose guards want two of the three development node keys."""
    from breachzero.sandbox.chain import SandboxChain
    from breachzero.tools.base import which

    if which("anvil") is None:
        pytest.skip("anvil (Foundry) is not installed")
    if not A.available() or not (A.OUT / "GuardedVault.sol" / "GuardedVault.json").exists():
        pytest.skip("firewall contracts are not built; run `forge build` in contracts/")
    accounts = quorum_dev_accounts(3)
    with SandboxChain() as chain:
        w3 = chain.w3()
        dep = D.deploy_demo(w3, chain.url, attesters=[a.address for a in accounts], quorum=2)
        yield SimpleNamespace(w3=w3, url=chain.url, dep=dep, accounts=accounts,
                              vault=D.contract(w3, "GuardedVault", dep.contracts["GuardedVault"]))


def test_quorum_mode_answers_attest_and_ccip_from_in_process_nodes(make_api, quorum_chain, tmp_path, monkeypatch):
    q, w3, vault = quorum_chain, quorum_chain.w3, quorum_chain.vault
    alice, whale = q.dep.roles["alice"], q.dep.roles["whale"]
    assert [a.address for a in q.accounts] == [K.dev_account("attester").address, K.dev_account(11).address,
                                               K.dev_account(12).address]
    monkeypatch.setenv(QUORUM_ENV, "3")
    env = attach(make_api, q.dep, tmp_path, monkeypatch)
    env.manager.set_services(guardian=False)      # several 6 ETH exits in a row are what the guardian pauses for
    c = env.client
    service = c.get("/api/firewall/status").json()["services"]["screener"]
    assert service["available"] and service["enabled"] and service["mode"] == "quorum" and "rpc_url" not in service
    assert [n["name"] for n in service["nodes"]] == ["node-1", "node-2", "node-3"]
    assert sorted(service["signers"]) == sorted(a.address for a in q.accounts)
    assert len(env.manager._live.nodes) == 3

    withdraw = vault.encode_abi("withdraw", [6 * ETH])
    res = c.post("/api/firewall/attest", json={"guard": vault.address, "from": alice, "data": withdraw})
    assert res.status_code == 200
    decision = res.json()
    assert decision["decision"] == "approve" and decision["id"].startswith("qrm-")
    assert decision["quorum"]["needed"] == 2 and len(decision["quorum"]["used"]) == 2 and decision["quorum"]["nodes"] == 3
    assert len(decision["signatures"]) == 2 + 2 * 130                              # exactly the quorum, no more
    assert send_raw(w3, alice, vault.address, decision["attested_calldata"])["status"] == 1
    assert vault.functions.balanceOf(alice).call() == 24 * ETH

    # The gateway asks the same coordinator: two signatures come back, and the contract takes them.
    request = "0x" + C.encode_request(31337, vault.address, whale, withdraw).hex()
    ok = c.get(f"/api/firewall/ccip/{'0x' + '22' * 20}/{request}.json")
    assert ok.status_code == 200
    att, signatures = abi_decode(["(address,address,bytes4,bytes32,uint256,uint256,uint64,uint64)", "bytes"],
                                 bytes.fromhex(ok.json()["data"][2:]))
    assert len(signatures) == 130
    att = (Web3.to_checksum_address(att[0]), Web3.to_checksum_address(att[1]), *att[2:])
    staged = D.guard(w3, vault.address).encode_abi("attestedCall", [att, signatures, withdraw])
    assert send_raw(w3, whale, vault.address, staged)["status"] == 1
    assert c.get("/api/firewall/decisions").json()["counts"] == {"approve": 2, "decline": 0}

    # One node down: still two signatures. Two down: nothing, by either door, and the chain agrees.
    env.manager._live.nodes[2].enabled = False
    assert c.post("/api/firewall/attest", json={"guard": vault.address, "from": whale, "data": withdraw}).json()["decision"] == "approve"
    env.manager._live.nodes[1].enabled = False
    down = c.post("/api/firewall/attest", json={"guard": vault.address, "from": whale, "data": withdraw}).json()
    assert down["decision"] == "decline" and "quorum_unavailable" in [r["code"] for r in down["reasons"]] and down["route"] == "hold"
    unavailable = c.post("/api/firewall/ccip", json={"sender": "0x" + "22" * 20, "data": request})
    assert unavailable.status_code == 503 and unavailable.json()["code"] == "unavailable"
    assert revert_name(w3, send_raw(w3, whale, vault.address, withdraw)) == "AttestationRequired"

    off = c.post("/api/firewall/live/services", json={"screener": False}).json()["services"]["screener"]
    assert off["enabled"] is False and off["mode"] == "quorum"
    assert c.post("/api/firewall/attest", json={"guard": vault.address, "from": whale, "data": withdraw}).status_code == 503


def test_quorum_mode_that_cannot_work_is_reported_and_never_guessed(make_api, fw, quorum_chain, tmp_path, monkeypatch):
    def screener_of(dep, folder, value, sandbox=True):
        monkeypatch.setenv(QUORUM_ENV, value)
        monkeypatch.setattr(K, "is_sandbox", (lambda rpc_url, chain_id: True) if sandbox else (lambda rpc_url, chain_id: False))
        folder.mkdir(exist_ok=True)
        env = attach(make_api, dep, folder, monkeypatch)
        return env.client.get("/api/firewall/status").json()["services"]["screener"]

    for value, why in [("many", "must be a number of nodes"), ("1", "must be between 2 and 16"), ("17", "must be between 2 and 16")]:
        service = screener_of(fw.dep, tmp_path / f"bad-{value}", value)
        assert service == {"available": False, "enabled": False, "error": service["error"]} and why in service["error"]
    # Development nodes in the app's own process are for the sandbox only.
    service = screener_of(quorum_chain.dep, tmp_path / "remote", "3", sandbox=False)
    assert service["available"] is False and "local sandbox only" in service["error"] and "separate node processes" in service["error"]
    # A chain whose guards name other keys: nothing would ever be signed, so it says so at once.
    strangers = [Account.create().address for _ in range(3)]
    other = D.deploy_demo(fw.w3, fw.url, attesters=strangers, quorum=2)
    service = screener_of(other, tmp_path / "strangers", "3")
    assert service["available"] is False and "only 0 of those development keys are attesters" in service["error"]
    assert "dev-chain --attesters 3" in service["error"]
    # Without the variable the same app has the one-key screener it always had.
    monkeypatch.delenv(QUORUM_ENV)
    (tmp_path / "plain").mkdir()
    env = attach(make_api, fw.dep, tmp_path / "plain", monkeypatch)
    plain = env.client.get("/api/firewall/status").json()["services"]["screener"]
    assert plain["available"] and "mode" not in plain and plain["signers"] == [fw.dep.roles["attester"]]

    with pytest.raises(ValueError):
        quorum_dev_accounts(0)
    assert len({a.address for a in quorum_dev_accounts(16)}) == 16
    assert K.dev_account(AR.AUDITOR_DEV_INDEX).address not in {a.address for a in quorum_dev_accounts(16)}


# ====================================================================== command line
def manifest_of(fw, tmp_path, monkeypatch):
    manifest = fw.dep.save(tmp_path / "firewall-31337.json")
    monkeypatch.setenv(MANIFEST_ENV, str(manifest))
    return manifest


def test_cli_extras_prints_the_run_and_exits_2_when_a_step_failed(tmp_path, monkeypatch):
    calls: list[dict] = []

    def fake(ok: bool):
        def run_extras(run_dir, *, pace_s=0.0, stop=None, on_ready=None):
            calls.append({"run_dir": run_dir, "pace_s": pace_s})
            return SimpleNamespace(ok=ok, steps=[], summary={}, stopped=False)
        return run_extras

    monkeypatch.setattr(X, "run_extras", fake(True))
    done = run_cli("extras", "--out", str(tmp_path / "out"), "--pace", "0.5")
    assert done.exit_code == 0 and "result and files:" in done.output
    assert calls == [{"run_dir": tmp_path / "out", "pace_s": 0.5}]
    monkeypatch.setattr(X, "run_extras", fake(False))
    assert run_cli("extras", "--out", str(tmp_path / "out")).exit_code == 2
    # Without the compiled contracts it says what is missing and starts nothing.
    monkeypatch.setattr(X, "missing_artifacts", lambda: ["AuditRegistry"])
    missing = run_cli("extras", "--out", str(tmp_path / "out"))
    assert missing.exit_code == 1 and "AuditRegistry" in missing.output and "forge build" in missing.output and len(calls) == 2


def test_cli_extras_for_real_plays_every_piece_and_exits_0(tmp_path):
    from breachzero.tools.base import which

    if which("anvil") is None or which("forge") is None or not A.available() or X.missing_artifacts():
        pytest.skip("Foundry is not installed or the firewall contracts are not built")
    out = tmp_path / "extras"
    done = run_cli("extras", "--out", str(out))
    text = flat(done.output)
    assert done.exit_code == 0, text[-2000:]
    assert "24 of 24 steps passed: every step behaved as described." in text and "FAIL" not in text
    assert "What in this run was a mock or a test helper" in text and "What this run does not show:" in text
    assert "THE FORWARDER IS A MOCK" in text and f"result and files: {out}" in done.output.replace("\n", "")
    result = json.loads((out / "result.json").read_text())
    assert result["ok"] is True and len(result["steps"]) == 24 and all(p["shown"] for p in result["summary"]["pieces"])
    assert (out / "history-replay.json").is_file() and (out / "audit-run" / "guard" / "phylax").is_dir()


def test_cli_replay_history_prints_the_headline_as_text_or_json(fw, tmp_path, monkeypatch):
    manifest_of(fw, tmp_path, monkeypatch)
    w3, vault = fw.w3, fw.contract("OpenVault")
    assert send_raw(w3, fw.dep.roles["whale"], vault.address, vault.encode_abi("withdraw", [30 * ETH]))["status"] == 1
    head = w3.eth.block_number

    text = run_cli("replay-history")
    assert text.exit_code == 0 and "History replay: OpenVault" in text.output
    assert "0 of 4 transactions that succeeded historically were blocked by the guard" in flat(text.output)
    assert "needs hold 1" in flat(text.output) and "HoldRequired" in text.output and "Caveats:" in text.output
    saved = tmp_path / "out" / "replay.json"
    as_json = run_cli("replay-history", "--json", "--out", str(saved), "--placement", "relocated")
    assert as_json.exit_code == 0
    report = json.loads(as_json.output)
    assert report["counts"]["needs_hold"] == 1 and report["counts"]["transactions"] == 4 and json.loads(saved.read_text()) == report
    assert w3.eth.block_number == head                                            # nothing was sent to the chain
    assert run_cli("replay-history", "--placement", "sideways").exit_code != 0

    del fw.dep.contracts["OpenVault"]
    manifest_of(fw, tmp_path, monkeypatch)
    assert "no OpenVault" in run_cli("replay-history").output
    monkeypatch.setattr(K, "is_sandbox", lambda rpc_url, chain_id: False)
    refused = run_cli("replay-history")
    assert refused.exit_code == 1 and "not the local sandbox" in flat(refused.output)
    monkeypatch.setenv(MANIFEST_ENV, str(tmp_path / "none.json"))
    assert "no firewall deployment manifest" in flat(run_cli("replay-history").output)


def test_cli_export_phylax_writes_the_files_and_counts_what_was_and_was_not_exported(sample_runs, tmp_path):
    run = tmp_path / RUN
    shutil.copytree(sample_runs / RUN, run, symlinks=True)
    out = run_cli("export-phylax", str(run))
    text = flat(out.output)
    assert out.exit_code == 0 and "exported: 2 not exported: 4 not validated by the audit: 1" in text
    assert "exported solvency -> assertion_solvency()" in text and "not exported admin.owner: It depends on msg.sender." in text
    assert "not validated caller-balance-bound (rejected)" in text and "Not compiled against credible-std" in text
    folder = run / "guard" / "phylax"
    assert sorted(p.name for p in folder.iterdir()) == ["CommunityVaultBreachZero.a.sol", "CommunityVaultBreachZero.manifest.json"]
    assert str(folder / "CommunityVaultBreachZero.a.sol") in out.output.replace("\n", "")
    manifest = json.loads(run_cli("export-phylax", str(run), "--json").output)
    assert manifest == json.loads((folder / "CommunityVaultBreachZero.manifest.json").read_text())
    # Without the Multicall3 assumption the balance invariant is listed, not exported.
    strict = run_cli("export-phylax", str(run), "--native-balance", "skip")
    assert "exported: 1 not exported: 5" in flat(strict.output)
    assert run_cli("export-phylax", str(run), "--native-balance", "guess").exit_code != 0

    empty = tmp_path / "20261129-170000-111111"
    empty.mkdir()
    no_spec = run_cli("export-phylax", str(empty))
    assert no_spec.exit_code == 1 and "has no guard spec" in flat(no_spec.output)
    unknown = run_cli("export-phylax", "20000101-000000-ffffff")
    assert unknown.exit_code == 1 and "neither a directory nor an audit run" in flat(unknown.output)


def test_cli_audit_record_registers_on_the_sandbox_and_status_follows_the_guards_configuration(fw, tmp_path, monkeypatch):
    manifest = manifest_of(fw, tmp_path, monkeypatch)
    w3, vault = fw.w3, fw.contract("GuardedVault")
    run = write_run(tmp_path)
    assert "no audit registry is known" in flat(run_cli("audit-record", "status").output)

    done = run_cli("audit-record", "register", str(run), "--audit-uri", "ipfs://demo/report.json")
    text = flat(done.output)
    assert done.exit_code == 0 and "deployed an AuditRegistry at" in text and "registered as record 0" in text
    assert K.dev_account(AR.AUDITOR_DEV_INDEX).address in done.output and "guard spec written for DemoVault" in text
    assert "does not cover the contract's code" in text
    registry = json.loads(manifest.read_text())["contracts"]["AuditRegistry"]            # recorded for the next command
    contract = AR.registry_contract(w3, registry)
    assert contract.functions.auditCount(vault.address).call() == 1 and contract.functions.guardConfigMatches(vault.address).call()
    assert AR.status(w3, registry, vault.address)["record"]["audit_uri"] == "ipfs://demo/report.json"

    status = run_cli("audit-record", "status")
    assert status.exit_code == 0 and flat(status.output).startswith("matches The guard configuration that is live is the one")
    assert json.loads(run_cli("audit-record", "status", "--json").output)["config_matches"] is True
    # Registering again signs a new summary, issued now: a second record, and it matches too.
    again = run_cli("audit-record", "register", str(run))
    assert again.exit_code == 0 and "registered as record 1" in flat(again.output) and "deployed an AuditRegistry" not in again.output
    assert contract.functions.auditCount(vault.address).call() == 2

    guard = D.guard(w3, vault.address)
    config = {**D.config_dict(guard.functions.guardConfig().call()), "txCapBps": 1_000}
    roles = D.roles_dict(guard.functions.guardRoles().call())
    D.send(w3, guard.functions.scheduleConfig(D.config_tuple(config), D.roles_tuple(roles)), fw.dep.roles["governance"])
    D.warp(w3, fw.dep.config_delay)
    D.send(w3, guard.functions.applyConfig(D.config_tuple(config), D.roles_tuple(roles)), fw.dep.roles["bob"])
    changed = run_cli("audit-record", "status", "--guard", vault.address)
    assert changed.exit_code == 2 and "does not match" in flat(changed.output) and "NOT the one" in flat(changed.output)
    assert json.loads(run_cli("audit-record", "status", "--json").output)["config_matches"] is False

    assert run_cli("audit-record", "register", str(tmp_path / "nowhere")).exit_code == 1
    assert run_cli("audit-record", "register", str(run), "--guard", "NoSuchGuard").exit_code == 1
    assert run_cli("audit-record", "status", "--registry", "0x1234").exit_code != 0


def test_cli_audit_record_off_the_sandbox_signs_with_the_configured_key_and_sends_nothing(fw, tmp_path, monkeypatch):
    manifest_of(fw, tmp_path, monkeypatch)
    w3, vault, run = fw.w3, fw.contract("GuardedVault"), write_run(tmp_path)
    registry = AR.deploy_registry(w3, fw.url, fw.dep.roles["governance"], []).address
    monkeypatch.setattr(K, "is_sandbox", lambda rpc_url, chain_id: False)
    head = w3.eth.block_number

    assert "Pass --registry" in flat(run_cli("audit-record", "register", str(run)).output)
    no_key = run_cli("audit-record", "register", str(run), "--registry", registry)
    assert no_key.exit_code == 2 and AR.AUDITOR_ENV in no_key.output
    monkeypatch.setenv(AR.AUDITOR_ENV, K.dev_account(AR.AUDITOR_DEV_INDEX).key.hex())
    assert "development key" in flat(run_cli("audit-record", "register", str(run), "--registry", registry).output)

    key = Account.create()
    monkeypatch.setenv(AR.AUDITOR_ENV, key.key.hex())
    out = run_cli("audit-record", "register", str(run), "--registry", registry)
    text = flat(out.output)
    assert out.exit_code == 0 and "nothing was sent" in text and key.address in out.output and "not trusted by this registry" in text
    assert "register(" in out.output and registry in out.output
    assert w3.eth.block_number == head and AR.registry_contract(w3, registry).functions.auditCount(vault.address).call() == 0


def test_cli_ccip_deploys_a_lookup_and_reads_through_the_running_app(make_api, fw, tmp_path, monkeypatch):
    w3, vault = fw.w3, fw.contract("GuardedVault")
    alice, whale = fw.dep.roles["alice"], fw.dep.roles["whale"]
    env = attach(make_api, fw.dep, tmp_path, monkeypatch)
    withdraw = vault.encode_abi("withdraw", [6 * ETH])
    assert "no AttestationLookup is known" in flat(run_cli("ccip", "read", "--guard", "GuardedVault", "--from", alice,
                                                           "--data", withdraw).output)
    port = C._free_port()
    base = f"http://127.0.0.1:{port}"
    with C.serve(env.app, port=port):
        deployed = run_cli("ccip", "deploy-lookup", "--gateway", base)
        assert deployed.exit_code == 0 and "deployed AttestationLookup at" in flat(deployed.output)
        lookup = json.loads(env.manifest.read_text())["contracts"]["AttestationLookup"]
        contract = w3.eth.contract(address=lookup, abi=A.abi("AttestationLookup"))
        assert contract.functions.gatewayUrls().call() == C.url_templates(base)
        assert contract.functions.owner().call() == fw.dep.roles["governance"]
        # The app reads the manifest again and now serves exactly that sender.
        assert env.client.post("/api/firewall/live/attach").json()["attached"] is True
        assert env.manager._live.gateway.senders == {lookup.lower()}
        env.manager.set_services(guardian=False)   # two 6 ETH exits in a row are what the guardian pauses for

        # Printed, not sent ...
        shown = run_cli("ccip", "read", "--guard", "GuardedVault", "--from", alice, "--data", withdraw)
        assert shown.exit_code == 0 and "resolved by hand: GET" in flat(shown.output) and "send this calldata to" in flat(shown.output)
        assert vault.functions.balanceOf(alice).call() == 30 * ETH
        # ... and with --send mined, by hand and through web3.py's own client.
        sent = run_cli("ccip", "read", "--guard", "GuardedVault", "--from", alice, "--data", withdraw, "--send")
        assert sent.exit_code == 0 and "mined in block" in flat(sent.output)
        assert vault.functions.balanceOf(alice).call() == 24 * ETH
        by_web3 = run_cli("ccip", "read", "--guard", vault.address, "--from", whale, "--data", withdraw, "--web3", "--send")
        assert by_web3.exit_code == 0 and "web3.py" in by_web3.output and "loopback gateway check lifted" in flat(by_web3.output)
        assert vault.functions.balanceOf(whale).call() == 144 * ETH

        declined = run_cli("ccip", "read", "--guard", "GuardedVault", "--from", whale, "--data",
                           vault.encode_abi("withdraw", [30 * ETH]))
        assert declined.exit_code == 2 and "no calldata" in declined.output and "hold_required" in declined.output
        assert "hold path is open" in flat(declined.output)
        stranger = Account.create().address
        not_ours = run_cli("ccip", "read", "--guard", "GuardedVault", "--from", stranger, "--data",
                           vault.encode_abi("withdraw", [ETH // 2]), "--send")
        assert not_ours.exit_code in (1, 2) and vault.functions.totalDeposits().call() == 188 * ETH
    assert not port_open(port)

    # Off the sandbox nothing is deployed: the URL templates are printed for whoever deploys.
    monkeypatch.setattr(K, "is_sandbox", lambda rpc_url, chain_id: False)
    head = w3.eth.block_number
    printed = run_cli("ccip", "deploy-lookup", "--gateway", "https://gateway.example")
    assert "nothing was deployed" in flat(printed.output) and "https://gateway.example/api/firewall/ccip/{sender}/{data}.json" in printed.output
    assert w3.eth.block_number == head


def test_cli_cre_hands_the_verdict_role_over_and_delivers_through_the_mock_forwarder(fw, tmp_path, monkeypatch):
    manifest = manifest_of(fw, tmp_path, monkeypatch)
    w3, vault = fw.w3, fw.contract("GuardedVault")
    guard, whale = D.guard(w3, vault.address), fw.dep.roles["whale"]
    assert "Run `breachzero firewall cre setup` first" in flat(run_cli("cre", "deliver").output)

    scheduled = run_cli("cre", "setup")
    text = flat(scheduled.output)
    assert scheduled.exit_code == 0 and "MOCK: MockKeystoneForwarder, a test helper" in text
    assert "deployed MockKeystoneForwarder (MOCK) at" in text and "scheduled the roles change" in text
    assert "of the configuration delay are left" in text
    contracts = json.loads(manifest.read_text())["contracts"]
    receiver = contracts[CRE.RECEIVER]
    assert D.roles_dict(guard.functions.guardRoles().call())["verdictSigner"] == fw.dep.roles["verdictSigner"]   # not yet
    # Again with --warp: the same two contracts, the clock moved, the change applied.
    applied = run_cli("cre", "setup", "--warp")
    assert applied.exit_code == 0 and "moved the sandbox clock forward" in flat(applied.output) and "applied:" in applied.output
    assert json.loads(manifest.read_text())["contracts"][CRE.RECEIVER] == receiver
    assert D.roles_dict(guard.functions.guardRoles().call())["verdictSigner"] == receiver
    assert "already is the verdict signer" in flat(run_cli("cre", "setup").output)

    assert "no pending hold to rule on" in run_cli("cre", "deliver").output
    assert send_raw(w3, whale, vault.address, vault.encode_abi("requestWithdraw", [30 * ETH]))["status"] == 1
    wallet = w3.eth.get_balance(whale)
    delivered = run_cli("cre", "deliver")
    text = flat(delivered.output)
    assert delivered.exit_code == 0 and "MOCK" in text and "delivered hold 1 on GuardedVault: verdict approve" in text
    assert "paid out" in text
    assert hold_status(guard, 1) == "released" and w3.eth.get_balance(whale) - wallet == net(30 * ETH)
    assert w3.eth.get_transaction_count(fw.dep.roles["verdictSigner"]) == 2          # the route and the finalize, no verdict
    assert "no pending hold to rule on" in run_cli("cre", "deliver").output

    # A hold on a chain that is not the sandbox: judged, and the report printed instead of sent.
    assert send_raw(w3, fw.dep.roles["alice"], vault.address, vault.encode_abi("requestWithdraw", [10 * ETH]))["status"] == 1
    monkeypatch.setattr(K, "is_sandbox", lambda rpc_url, chain_id: False)
    refused = run_cli("cre", "setup")
    assert refused.exit_code == 1 and "nothing was sent" in flat(refused.output) and "Chainlink's forwarder" in flat(refused.output)
    head = w3.eth.block_number
    proposed = run_cli("cre", "deliver")
    assert proposed.exit_code == 0 and "not sent hold 2" in flat(proposed.output) and '"report"' in proposed.output
    assert w3.eth.block_number == head and hold_status(guard, 2) == "pending"


def test_cli_dev_chain_refuses_an_attester_set_that_cannot_work():
    for args in (["--attesters", "2", "--quorum", "3"], ["--attesters", "17", "--quorum", "2"], ["--quorum", "0"]):
        out = run_cli("dev-chain", "--port", "1", *args)
        assert out.exit_code == 1 and "--quorum must be at least 1" in flat(out.output), args
