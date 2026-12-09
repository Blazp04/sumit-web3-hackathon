"""The firewall's HTTP API: drill sessions, and the services of a live deployment.

Every app here is built by `create_app` on a temporary store, with a marketplace that has no chain
and a firewall manager that writes into the test's own folder. The live tests attach to a
deployment made in the test (fixture `fw`: a throwaway Anvil node), through the manifest file and
the environment variable, the way a real start-up does.
"""

from __future__ import annotations

import datetime as dt
import json
import re
import socket
import time
from types import SimpleNamespace

import pytest
from eth_account import Account
from eth_account.messages import encode_defunct
from fastapi.testclient import TestClient
from siwe import SiweMessage
from web3 import Web3

from breachzero.firewall import abi as A
from breachzero.firewall import deploy as D
from breachzero.marketplace.crypto import Vault
from breachzero.marketplace.service import Marketplace
from breachzero.server.app import create_app
from breachzero.server import firewall as server_firewall
from breachzero.server.firewall import MANIFEST_ENV, SESSION_ID, FirewallManager
from breachzero.server.monitors import MonitorManager
from breachzero.store import Store

ETH = D.ETH
OPERATOR = Account.create()
LIVE_GETS = ("/api/firewall/live", "/api/firewall/decisions", "/api/firewall/holds", "/api/firewall/pauses",
             "/api/firewall/guards/0x" + "11" * 20)


# ------------------------------------------------------------------ fixtures and helpers
@pytest.fixture(autouse=True)
def environment(monkeypatch):
    """Nothing from the developer's shell decides what an app in these tests attaches to."""
    for name in (MANIFEST_ENV, "BREACHZERO_REQUIRE_AUTH", "BREACHZERO_FIREWALL_DRAIN_PCT", "BREACHZERO_OPERATORS",
                 "BREACHZERO_ENV"):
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


def attach(make_api, fw, tmp_path, monkeypatch, **manager):
    """An app started with the environment variable pointing at the manifest of the `fw` chain."""
    manifest = fw.dep.save(tmp_path / "firewall-31337.json")
    monkeypatch.setenv(MANIFEST_ENV, str(manifest))
    env = make_api(**manager)
    wait_for(lambda: env.client.get("/api/firewall/status").json()["attached"], "the app to attach")
    return env


def send_raw(w3: Web3, sender: str, to: str, data: str, value: int = 0) -> dict:
    """A transaction from an unlocked sandbox account, mined whether or not it reverts."""
    tx_hash = w3.eth.send_transaction({"from": sender, "to": to, "data": data, "value": value, "gas": 3_000_000})
    return dict(w3.eth.wait_for_transaction_receipt(tx_hash))


def revert_name(w3: Web3, receipt: dict) -> str | None:
    if receipt["status"] == 1:
        return None
    res = w3.provider.make_request("debug_traceTransaction", [Web3.to_hex(receipt["transactionHash"]),
                                                              {"tracer": "callTracer"}])
    return (A.decode_error(res["result"].get("output")) or {}).get("name")


def closed_port_url() -> str:
    """A loopback URL nothing listens on."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return f"http://127.0.0.1:{s.getsockname()[1]}"


def sign_in(client: TestClient, account) -> None:
    nonce = client.get("/api/auth/nonce").json()["nonce"]
    issued = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    message = SiweMessage(domain="testserver", address=account.address, statement="Sign in to BreachZero.",
                          uri="http://testserver", version="1", chain_id=31337, nonce=nonce,
                          issued_at=issued).prepare_message()
    signature = "0x" + account.sign_message(encode_defunct(text=message)).signature.hex().removeprefix("0x")
    assert client.post("/api/auth/verify", json={"message": message, "signature": signature}).status_code == 200


# ------------------------------------------------------------------ no deployment
def test_status_without_a_manifest_and_every_live_route_says_not_attached(make_api):
    c = make_api().client
    status = c.get("/api/firewall/status").json()
    assert status["attached"] is False and status["attaching"] is False and status["deployment"] is None
    assert MANIFEST_ENV in status["reason"] and status["manifest"] is None and status["manifest_env"] == MANIFEST_ENV
    assert isinstance(status["artifacts_built"], bool) and isinstance(status["anvil"], bool)
    assert status["drill"]["running"] is None and status["drill"]["available"] == (status["drill"]["reason"] is None)
    assert [(layer["layer"], layer["name"]) for layer in status["layers"]] == [
        (1, "Audit to guard spec"), (2, "On-chain guard"), (3, "Threshold attestation"), (4, "Hold and verdict"),
        (5, "Monitor and scoped pause")]
    assert all(layer["where"] and layer["fails"] for layer in status["layers"])
    assert status["services"] == {name: {"available": False, "enabled": False, "error": "not attached"}
                                  for name in ("screener", "verdicts", "guardian")}

    for path in LIVE_GETS:
        res = c.get(path)
        assert res.status_code == 503, path
        assert res.json()["code"] == "not_attached" and MANIFEST_ENV in res.json()["detail"]
    assert c.post("/api/firewall/live/services", json={"all": False}).status_code == 503
    assert c.get("/api/firewall/guards/not-an-address").status_code == 400

    # The one route a protocol's users call tells them the way that is still open.
    res = c.post("/api/firewall/attest", json={"guard": "0x" + "11" * 20, "from": "0x" + "22" * 20, "data": "0x2e1a7d4d"})
    assert res.status_code == 503
    body = res.json()
    assert body["code"] == "not_attached" and body["hold_path_open"] is True and body["route"] == "hold"
    assert "hold path" in body["hint"] and "requestWithdraw" in body["hint"]
    assert c.post("/api/firewall/attest", json=["not", "an", "object"]).status_code == 400

    assert c.get("/api/firewall/sessions").json() == []
    assert c.get("/api/firewall/sessions/firewall-drill-20260101-000000").status_code == 404
    assert c.get("/api/firewall/sessions/monitor-drill-20260101-000000").status_code == 404
    assert c.get("/api/firewall/sessions/firewall-drill-20260101-000000/events").status_code == 404
    assert c.get("/api/firewall/sessions/firewall-drill-20260101-000000/stream").status_code == 404
    assert c.post("/api/firewall/sessions/firewall-drill-20260101-000000/stop").status_code == 404


def test_a_manifest_that_cannot_be_used_is_reported_and_never_stops_the_app(make_api, tmp_path, monkeypatch):
    # The file does not exist.
    monkeypatch.setenv(MANIFEST_ENV, str(tmp_path / "missing.json"))
    env = make_api()
    status = wait_for(lambda: (s := env.client.get("/api/firewall/status").json())["attaching"] is False and s,
                      "the attach attempt to finish")
    assert status["attached"] is False and "does not exist" in status["reason"]
    assert status["manifest"] == str(tmp_path / "missing.json")

    # The file is not a manifest.
    broken = tmp_path / "broken.json"
    broken.write_text("{ not json")
    monkeypatch.setenv(MANIFEST_ENV, str(broken))
    status = env.client.post("/api/firewall/live/attach").json()
    assert status["attached"] is False and "could not be read" in status["reason"]

    # Its chain does not answer. (A port nothing listens on; never a chain somebody else runs.)
    dead = tmp_path / "dead.json"
    dead.write_text(json.dumps({"chainId": 31337, "rpcUrl": closed_port_url(), "roles": {}, "config": {},
                                "contracts": {"GuardedVault": "0x" + "11" * 20}}))
    monkeypatch.setenv(MANIFEST_ENV, str(dead))
    status = env.client.post("/api/firewall/live/attach").json()
    assert status["attached"] is False and "did not answer" in status["reason"]
    assert env.client.get("/api/firewall/live").status_code == 503
    assert env.client.get("/api/health").json()["ok"] is True


def test_a_chain_without_the_manifests_contracts_is_not_attached(make_api, tmp_path, monkeypatch):
    from breachzero.sandbox.chain import SandboxChain
    from breachzero.tools.base import which

    if which("anvil") is None:
        pytest.skip("anvil (Foundry) is not installed")
    with SandboxChain() as chain:   # a fresh chain: the right chain id, nothing deployed
        stale = tmp_path / "stale.json"
        stale.write_text(json.dumps({"chainId": 31337, "rpcUrl": chain.url, "roles": {}, "config": {},
                                     "contracts": {"GuardedVault": "0x" + "11" * 20}}))
        monkeypatch.setenv(MANIFEST_ENV, str(stale))
        env = make_api()
        status = wait_for(lambda: (s := env.client.get("/api/firewall/status").json())["attaching"] is False and s,
                          "the attach attempt to finish")
        assert status["attached"] is False and "does not hold" in status["reason"] and "GuardedVault" in status["reason"]


# ------------------------------------------------------------------ the drill through the API
def test_drill_runs_through_the_api_and_is_not_a_monitoring_session(make_api, fw):
    # `fw` is only here for its skip conditions (Anvil and the artifacts); the drill has its own chain.
    env = make_api()
    c = env.client
    assert c.get("/api/firewall/status").json()["drill"] == {"available": True, "running": None, "reason": None}

    sid = c.post("/api/firewall/drill").json()["id"]
    assert SESSION_ID.fullmatch(sid) and sid.startswith("firewall-drill-")
    assert c.post("/api/firewall/drill").status_code == 409                    # one at a time
    assert c.get("/api/firewall/status").json()["drill"]["running"] == sid
    assert c.get(f"/api/firewall/sessions/{sid}").json()["summary"]["status"] == "running"

    feed = wait_for(lambda: (f := c.get(f"/api/firewall/sessions/{sid}/events").json())["closed"] and f,
                    "the drill to finish", timeout=180, interval=0.2)
    events = feed["events"]
    assert [e["seq"] for e in events] == list(range(len(events)))
    kinds = [e["type"] for e in events]
    assert kinds[:2] == ["drill.setup", "firewall.started"] and kinds[-1] == "firewall.finished"
    assert kinds.count("drill.step") == kinds.count("drill.result") == 40 and "firewall.failed" not in kinds
    assert kinds.count("drill.act") == 6
    assert {"drill.act", "firewall.tx", "firewall.decision", "firewall.hold", "firewall.verdict", "firewall.release",
            "firewall.watch", "firewall.pause", "monitor.alert", "firewall.services", "firewall.clock"} <= set(kinds)
    assert events[-1]["ok"] is True and events[-1]["steps_passed"] == 40

    detail = c.get(f"/api/firewall/sessions/{sid}").json()
    summary = detail["summary"]
    assert (summary["id"], summary["kind"], summary["status"], summary["error"]) == (sid, "firewall-drill", "finished", None)
    assert (summary["ok"], summary["stopped"], summary["steps_total"], summary["steps_passed"]) == (True, False, 40, 40)
    assert summary["chain_id"] == 31337 and summary["sandbox"] is True and summary["finished_at"]
    assert {"OpenVault", "GuardedVault"} <= {x["name"] for x in summary["contracts"]}
    assert "alerts" not in summary and "alerts_total" not in summary
    assert detail["info"]["chain_id"] == 31337 and detail["info"]["actors"]["alice"]
    result = detail["result"]
    assert result["ok"] is True and result["stopped"] is False and len(result["steps"]) == 40
    assert all(step["ok"] and step["expected"] and step["observed"] for step in result["steps"])
    # The two steps guard v2 added to act 4, as the web app gets them.
    by_id = {step["id"]: step for step in result["steps"]}
    assert by_id["4.11"]["facts"]["cancel_reason"] == "account" and by_id["4.11"]["facts"]["next_hold_forced"] is False
    assert by_id["4.12"]["facts"]["approve_error"] == "HoldMismatch" and by_id["4.12"]["facts"]["untouched"] is True
    assert [f["id"] for f in result["summary"]["liveness"]] == ["offline", "one_veto", "own_cancel", "verdict_binding",
                                                                 "bounded_pause", "window_cap", "same_block"]
    # The last act, as the web app gets it: the two layer-2 rules, met with every service off.
    assert detail["info"]["acts"][-1] == {"act": 6, "title": "Speed limits that need nobody", "layer": 2}
    assert by_id["6.1"]["facts"]["refused_error"] == "WindowOutflowCapExceeded" and by_id["6.1"]["act"] == 6
    assert by_id["6.2"]["facts"]["guarded_withdrawal_error"] == "SameBlockRoundTrip"
    assert by_id["6.2"]["facts"]["guarded_same_block"] is True and by_id["6.3"]["facts"]["same_block"] is True
    assert not any("reaches an outflow cap" in item for item in result["summary"]["limits"])
    assert detail["info"]["config"]["capCeiling"] == 0 and "cancelMemory" not in detail["info"]["config"]
    assert [e["stopped_by"] for e in result["summary"]["exploits"]] == [
        "GuardReentrancy", "InvariantViolated", "OracleDeviation", "AttestationRequired"]
    assert all(wei == "0" for e in result["summary"]["exploits"] for wei in (e["guarded"]["taken_wei"],))

    assert [s["id"] for s in c.get("/api/firewall/sessions").json()] == [sid]
    assert c.get("/api/firewall/status").json()["drill"]["running"] is None
    assert c.post(f"/api/firewall/sessions/{sid}/stop").status_code == 404     # it is over

    # The stream replays the session and ends.
    stream = c.get(f"/api/firewall/sessions/{sid}/stream?after={len(events) - 3}")
    assert stream.status_code == 200 and stream.headers["content-type"].startswith("text/event-stream")
    sent = [json.loads(line[6:]) for line in stream.text.splitlines() if line.startswith("data: {\"seq\"")]
    assert [e["seq"] for e in sent] == [len(events) - 2, len(events) - 1] and "event: end" in stream.text

    # It is not a monitoring session: not in that list, not readable through those routes, and a
    # monitoring manager on the same store does not see it, although the two share a table.
    assert sid not in [s["id"] for s in c.get("/api/monitor/sessions").json()]
    for suffix in ("", "/events", "/stream"):
        assert c.get(f"/api/monitor/sessions/{sid}{suffix}").status_code == 404
    assert c.post(f"/api/monitor/sessions/{sid}/stop").status_code == 404
    assert sid in env.store.session_ids()
    monitors = MonitorManager(runs_dir=env.home / "runs", store=env.store)
    assert monitors.sync_from_disk() == 0                                      # its folder is not imported either
    assert sid not in [s["id"] for s in monitors.list()] and monitors.detail(sid) is None and monitors.log_for(sid) is None

    # Recorded in the database and in the session folder: another process reads the same session.
    folder = env.home / "runs" / sid
    assert json.loads((folder / "meta.json").read_text())["status"] == "finished"
    assert len((folder / "events.jsonl").read_text().splitlines()) == len(events)
    assert json.loads((folder / "result.json").read_text())["ok"] is True
    later = FirewallManager(runs_dir=env.home / "runs", store=env.store)
    assert [s["id"] for s in later.list()] == [sid] and later.log_for(sid).closed
    assert [e["type"] for e in later.log_for(sid).events] == kinds
    assert later.detail(sid)["result"]["summary"] == result["summary"]


def test_a_running_drill_can_be_stopped(make_api, fw):
    env = make_api(pace_s=0.5)
    c = env.client
    sid = c.post("/api/firewall/drill").json()["id"]
    wait_for(lambda: any(e["type"] == "drill.step" for e in c.get(f"/api/firewall/sessions/{sid}/events").json()["events"]),
             "the first step", timeout=60)
    assert c.post(f"/api/firewall/sessions/{sid}/stop").json() == {"ok": True}
    feed = wait_for(lambda: (f := c.get(f"/api/firewall/sessions/{sid}/events").json())["closed"] and f,
                    "the drill to stop", timeout=60, interval=0.1)
    last = feed["events"][-1]
    assert last["type"] == "firewall.finished" and last["stopped"] is True and last["ok"] is False
    detail = c.get(f"/api/firewall/sessions/{sid}").json()
    assert detail["summary"]["status"] == "finished" and detail["summary"]["stopped"] is True
    assert detail["summary"]["ok"] is False and 0 < len(detail["result"]["steps"]) < 40
    assert c.post("/api/firewall/drill").status_code == 200                   # and another one can start
    wait_for(lambda: env.manager.running() is not None, "the second drill to be running", timeout=10)


# ------------------------------------------------------------------ live deployment
def test_live_state_of_an_attached_deployment(make_api, fw, tmp_path, monkeypatch):
    env = attach(make_api, fw, tmp_path, monkeypatch)
    c, dep = env.client, fw.dep
    vault, lender = dep.contracts["GuardedVault"], dep.contracts["GuardedLender"]

    status = c.get("/api/firewall/status").json()
    assert status["attached"] is True and status["reason"] is None and status["manifest"].endswith("firewall-31337.json")
    deployment = status["deployment"]
    assert (deployment["chain_id"], deployment["rpc"], deployment["sandbox"]) == (31337, fw.url, True)
    assert deployment["contracts"] == dep.contracts and deployment["roles"] == dep.roles
    assert [g["name"] for g in deployment["guards"]] == ["GuardedVault", "GuardedLender"]
    services = status["services"]
    assert all(s["available"] and s["enabled"] and s["error"] is None for s in services.values())
    assert services["screener"]["signers"] == [dep.roles["attester"]] and "rpc_url" not in services["screener"]
    assert services["verdicts"]["mode"] == "execute" and services["verdicts"]["signer"] == dep.roles["verdictSigner"]
    assert services["guardian"]["signer"] == dep.roles["guardian"]
    assert services["guardian"]["thresholds"] == {"drain_pct": 5.0}            # the drill's value, on the sandbox

    live = c.get("/api/firewall/live").json()
    assert live["attached"] is True and live["deployment"] == deployment and live["services"].keys() == services.keys()
    assert live["block"] == fw.w3.eth.block_number and live["now"] == fw.w3.eth.get_block("latest")["timestamp"]
    v, lend = live["guards"]
    assert (v["address"], v["name"], v["kind"]) == (vault, "GuardedVault", "vault") and v["version"] == "2"
    # Amounts beyond JavaScript's integers are decimal strings, small numbers stay numbers.
    assert v["config"]["attestThreshold"] == str(5 * ETH) and v["config"]["holdThreshold"] == str(25 * ETH)
    assert v["config"]["capFloor"] == str(10 * ETH) and v["config"]["txCapBps"] == 2_000 and v["config"]["enabled"] is True
    assert v["config"]["holdDelay"] == 3_600 and v["config_delay"] == 86_400 and v["pending_config"] is None
    # The configuration of guard v2, field for field as the contract has it.
    assert list(v["config"]) == ["enabled", "banSameBlockRoundTrip", "txCapBps", "blockCapBps", "windowCapBps",
                                 "windowSeconds", "holdDelay", "forcedHoldDelay", "maxPauseDuration", "pauseCooldown",
                                 "attestThreshold", "holdThreshold", "capFloor", "capCeiling"]
    assert v["config"]["capCeiling"] == 0 and v["config"]["windowSeconds"] == 3_600
    assert v["roles"] == {"governance": dep.roles["governance"], "verdictSigner": dep.roles["verdictSigner"],
                          "guardian": dep.roles["guardian"], "attesters": [dep.roles["attester"]], "attesterQuorum": 1}
    assert v["role_names"] == {dep.roles[r]: r for r in ("governance", "verdictSigner", "guardian", "attester")}
    assert v["guarded_assets_wei"] == str(200 * ETH)
    assert v["caps"]["tx"] == {"used_wei": "0", "cap_wei": str(40 * ETH), "resets_at": 0}     # 20% of 200 ETH
    assert v["caps"]["block"] == {"used_wei": "0", "cap_wei": str(50 * ETH), "resets_at": v["block"] + 1}
    # No outflow window is open (the seeding one has ended): the caps are quoted on the base the next
    # window would get, and its end is reported as one window from now.
    assert v["caps"]["window"] == {"used_wei": "0", "cap_wei": str(100 * ETH), "resets_at": v["now"] + 3_600}
    assert v["scopes"] == [{"name": n, "paused": False, "paused_until": 0, "pause_available_at": 0, "cooling_down": False}
                           for n in ("withdrawals", "deposits", "admin")]
    assert v["holds"] == {"count": 0, "pending_total_wei": "0", "items": []}
    assert (lend["address"], lend["name"], lend["kind"]) == (lender, "GuardedLender", "lender")
    assert [s["name"] for s in lend["scopes"]] == ["borrowing", "supply"] and lend["guarded_assets_wei"] == str(100 * ETH)

    one = c.get(f"/api/firewall/guards/{vault}").json()
    assert {k: one[k] for k in one if k not in ("block", "now")} == {k: v[k] for k in v if k not in ("block", "now")}
    assert c.get(f"/api/firewall/guards/{vault.lower()}").status_code == 200
    assert c.get(f"/api/firewall/guards/{dep.contracts['OpenVault']}").status_code == 404   # not a guard
    assert c.get("/api/firewall/guards/0x1234").status_code == 400

    assert c.get("/api/firewall/decisions").json() == {"enabled": True, "available": True,
                                                       "counts": {"approve": 0, "decline": 0}, "decisions": []}
    holds = c.get("/api/firewall/holds").json()
    assert holds == {"enabled": True, "available": True, "mode": "execute", "pending": [], "verdicts": []}
    pauses = c.get("/api/firewall/pauses").json()
    assert pauses["enabled"] and pauses["mode"] == "execute" and pauses["actions"] == [] and pauses["watched"] == []
    assert [(s["guard_name"], s["scope"], s["paused"]) for s in pauses["state"]] == [
        ("GuardedVault", "withdrawals", False), ("GuardedVault", "deposits", False), ("GuardedVault", "admin", False),
        ("GuardedLender", "borrowing", False), ("GuardedLender", "supply", False)]


def test_caps_report_the_window_of_guard_v2(make_api, fw, tmp_path, monkeypatch):
    """What `caps` means with guard v2, read through the API after real transactions: one base for
    all three caps, frozen when the window opens; `used` is what was counted, which leaves out what
    an account put in during the window; the window's `resets_at` is its end."""
    env = attach(make_api, fw, tmp_path, monkeypatch)
    c, w3, vault = env.client, fw.w3, fw.contract("GuardedVault")
    alice, bob = fw.dep.roles["alice"], fw.dep.roles["bob"]
    caps = lambda: c.get(f"/api/firewall/guards/{vault.address}").json()   # noqa: E731

    # The first guarded call opens a window. It is an outflow of money from an earlier window: counted.
    receipt = send_raw(w3, alice, vault.address, vault.encode_abi("withdraw", [ETH]))
    opened_at = w3.eth.get_block(receipt["blockNumber"])["timestamp"]
    state = caps()
    assert state["block"] == receipt["blockNumber"]
    assert state["caps"]["window"] == {"used_wei": str(ETH), "cap_wei": str(100 * ETH), "resets_at": opened_at + 3_600}
    assert state["caps"]["block"] == {"used_wei": str(ETH), "cap_wei": str(50 * ETH), "resets_at": state["block"] + 1}
    assert state["caps"]["tx"] == {"used_wei": "0", "cap_wei": str(40 * ETH), "resets_at": 0}   # no transaction in progress

    # A deposit during the window raises no cap (the base is frozen), and taking it out again is not counted.
    assert send_raw(w3, bob, vault.address, vault.encode_abi("deposit"), 4 * ETH)["status"] == 1
    assert send_raw(w3, bob, vault.address, vault.encode_abi("withdraw", [4 * ETH]))["status"] == 1
    state = caps()
    assert state["guarded_assets_wei"] == str(199 * ETH)
    assert state["caps"]["window"] == {"used_wei": str(ETH), "cap_wei": str(100 * ETH), "resets_at": opened_at + 3_600}
    assert state["caps"]["block"]["used_wei"] == "0" and state["caps"]["block"]["resets_at"] == state["block"] + 1
    # One wei more than bob put in is counted, as one wei.
    assert send_raw(w3, bob, vault.address, vault.encode_abi("withdraw", [1]))["status"] == 1
    assert caps()["caps"]["window"]["used_wei"] == str(ETH + 1)

    # Value promised to a hold stops counting towards the base at once: every cap shrinks with it.
    # (The verdict service is switched off first, so the hold is still pending when the caps are read.)
    env.manager.set_services(verdicts=False)
    assert send_raw(w3, alice, vault.address, vault.encode_abi("requestWithdraw", [10 * ETH]))["status"] == 1
    state = caps()
    assert state["holds"]["pending_total_wei"] == str(10 * ETH) and state["guarded_assets_wei"] == str(199 * ETH - 1)
    assert [state["caps"][k]["cap_wei"] for k in ("tx", "block", "window")] == [
        str(38 * ETH), str(475 * ETH // 10), str(95 * ETH)]                  # 20%, 25% and 50% of 190 ETH
    assert state["caps"]["window"]["used_wei"] == str(ETH + 1) and state["caps"]["window"]["resets_at"] == opened_at + 3_600
    # Taking the hold back makes the value count again.
    assert send_raw(w3, alice, vault.address, vault.encode_abi("cancelOwnHold", [1]))["status"] == 1
    assert caps()["caps"]["window"]["cap_wei"] == str(100 * ETH)

    # After the window's end nothing is open: nothing counted, and the next window would end an hour from now.
    D.warp(w3, 3_600)
    state = caps()
    assert state["now"] >= opened_at + 3_600
    assert state["caps"]["window"]["used_wei"] == "0" and state["caps"]["window"]["resets_at"] == state["now"] + 3_600


def test_a_deployment_of_another_guard_version_is_not_attached(make_api, fw, tmp_path, monkeypatch):
    """Guard v1's configuration has as many words as v2's, so it would be read without an error and
    into the wrong fields. No v1 contracts are built any more, so the check is turned round here:
    the app is told it works with another version than the one deployed."""
    monkeypatch.setattr(server_firewall, "SUPPORTED_GUARD_VERSION", "1")
    manifest = fw.dep.save(tmp_path / "firewall-31337.json")
    monkeypatch.setenv(MANIFEST_ENV, str(manifest))
    env = make_api()
    status = wait_for(lambda: (s := env.client.get("/api/firewall/status").json())["attaching"] is False and s,
                      "the attach attempt to finish")
    assert status["attached"] is False and status["deployment"] is None
    assert "not guard version 1" in status["reason"] and "GuardedVault is version 2" in status["reason"]
    assert "dev-chain" in status["reason"]
    assert env.client.get("/api/firewall/live").status_code == 503
    assert fw.w3.eth.get_transaction_count(fw.dep.roles["verdictSigner"]) == 0   # and no service was started


def test_attest_approves_declines_and_the_approved_call_really_goes_through(make_api, fw, tmp_path, monkeypatch):
    env = attach(make_api, fw, tmp_path, monkeypatch)
    c, w3, vault = env.client, fw.w3, fw.contract("GuardedVault")
    alice, attacker = fw.dep.roles["alice"], fw.dep.roles["attacker"]
    withdraw = vault.encode_abi("withdraw", [6 * ETH])

    # Without an attestation the chain refuses the call ...
    assert revert_name(w3, send_raw(w3, alice, vault.address, withdraw)) == "AttestationRequired"
    # ... the screener issues one for exactly this call ...
    seen: list[dict] = []
    screener = env.manager._live.screener
    screen = screener.screen
    monkeypatch.setattr(screener, "screen", lambda *a, **kw: (seen.append(kw), screen(*a, **kw))[1])
    res = c.post("/api/firewall/attest", json={"guard": vault.address, "from": alice, "data": withdraw})
    assert res.status_code == 200
    approved = res.json()
    assert set(approved) == {"id", "t", "guard", "guard_name", "account", "selector", "function", "decision", "route",
                             "reasons", "attestation", "signatures", "attested_calldata", "simulation", "latency_ms"}
    assert (approved["decision"], approved["guard"], approved["account"]) == ("approve", vault.address, alice)
    assert approved["function"] == "withdraw(uint256)" and approved["reasons"] == [] and approved["route"] is None
    assert approved["simulation"]["ok"] and approved["simulation"]["outflow_wei"] == str(6 * ETH)
    assert approved["attestation"]["value"] == "0" and isinstance(approved["attestation"]["nonce"], str)
    assert seen == [{"client": "testclient"}]            # the caller's address is the second rate-limit key
    # ... and the returned calldata, sent by the account, is mined.
    balance, wallet = w3.eth.get_balance(vault.address), w3.eth.get_balance(alice)
    receipt = send_raw(w3, approved["account"], approved["guard"], approved["attested_calldata"],
                       int(approved["attestation"]["value"]))
    assert receipt["status"] == 1
    assert balance - w3.eth.get_balance(vault.address) == 6 * ETH
    assert vault.functions.balanceOf(alice).call() == 24 * ETH
    paid = w3.eth.get_balance(alice) - wallet + receipt["gasUsed"] * receipt["effectiveGasPrice"]
    assert paid == 6 * ETH - 6 * ETH * 50 // 10_000
    # The attestation is spent: the same calldata does not work twice.
    assert revert_name(w3, send_raw(w3, alice, vault.address, approved["attested_calldata"])) == "AttestationReplayed"

    hijack = c.post("/api/firewall/attest", json={"guard": vault.address, "from": attacker, "value": "0",
                                                  "data": vault.encode_abi("setFeeRecipient", [attacker])})
    assert hijack.status_code == 200                      # a decline is an answer, not an error
    declined = hijack.json()
    assert declined["decision"] == "decline" and declined["attestation"] is None and declined["signatures"] is None
    assert declined["attested_calldata"] is None
    assert [r["code"] for r in declined["reasons"]] == ["privileged_untrusted_caller", "simulation_reverted"]
    assert vault.functions.feeRecipient().call() == fw.dep.roles["spare"]

    over = c.post("/api/firewall/attest", json={"guard": vault.address, "from": fw.dep.roles["whale"],
                                                "data": vault.encode_abi("withdraw", [30 * ETH])}).json()
    assert over["decision"] == "decline" and over["route"] == "hold"

    for body, why in [
        ({"guard": "nope", "from": alice, "data": withdraw}, "not a valid address"),
        ({"guard": fw.dep.contracts["OpenVault"], "from": alice, "data": withdraw}, "not a guarded contract"),
        ({"guard": vault.address, "from": alice}, "data must be"),
        ({"guard": vault.address, "from": alice, "data": "0x12"}, "selector"),
        ({"guard": vault.address, "data": withdraw}, "sender is not a valid address"),
        ({"guard": vault.address, "from": alice, "data": withdraw, "value": "a lot"}, "value is not a number"),
    ]:
        bad = c.post("/api/firewall/attest", json=body)
        assert bad.status_code == 400 and why in bad.json()["detail"], body

    log = c.get("/api/firewall/decisions").json()
    assert log["counts"] == {"approve": 1, "decline": 2}
    assert [d["id"] for d in log["decisions"]] == [over["id"], declined["id"], approved["id"]]   # newest first
    assert [d["id"] for d in c.get("/api/firewall/decisions?limit=1").json()["decisions"]] == [over["id"]]


def test_attest_for_a_routed_call_names_the_user_and_serves_nobody_else(make_api, fw, tmp_path, monkeypatch):
    env = attach(make_api, fw, tmp_path, monkeypatch)
    c, w3, vault, router = env.client, fw.w3, fw.contract("GuardedVault"), fw.contract("DemoRouter")
    alice, bob = fw.dep.roles["alice"], fw.dep.roles["bob"]
    for user in (alice, bob):
        assert send_raw(w3, user, router.address, router.encode_abi("deposit"), 10 * ETH)["status"] == 1
    D.mine(w3, 60)   # the screener sends a large exit of a contract younger than 50 blocks to the hold path
    amount = 8 * ETH
    bare = vault.encode_abi("withdraw", [amount])
    routed = Web3.to_hex(router.functions.withdrawCallData(bob, amount).call())
    as_args = lambda d: (tuple(  # noqa: E731
        Web3.to_bytes(hexstr=d["attestation"][k]) if k in ("selector", "callDataHash") else
        int(d["attestation"][k]) if k in ("value", "nonce") else d["attestation"][k]
        for k in ("account", "target", "selector", "callDataHash", "value", "nonce", "deadline", "maxBlock")),
        Web3.to_bytes(hexstr=d["signatures"]))

    # Asked with the bare call and the user: the user's address is appended here, as the router does.
    res = c.post("/api/firewall/attest", json={"guard": vault.address, "from": router.address, "data": bare, "user": bob})
    assert res.status_code == 200
    decision = res.json()
    assert (decision["decision"], decision["account"], decision["function"]) == ("approve", router.address,
                                                                                "withdraw(uint256)")
    assert decision["attestation"]["account"] == router.address
    assert decision["attestation"]["callDataHash"] == Web3.to_hex(Web3.keccak(hexstr=routed))
    assert decision["attestation"]["callDataHash"] != Web3.to_hex(Web3.keccak(hexstr=bare))
    # Asked with the router's own bytes and no `user`: the same call, so the same hash.
    same = c.post("/api/firewall/attest", json={"guard": vault.address, "from": router.address, "data": routed}).json()
    assert same["decision"] == "approve" and same["attestation"]["callDataHash"] == decision["attestation"]["callDataHash"]

    # The attestation is of use to bob alone, though alice has as much with the same router.
    attested = router.encode_abi("withdrawAttested", [amount, *as_args(decision)])
    assert revert_name(w3, send_raw(w3, alice, router.address, attested)) == "AttestationRequired"
    wallet = w3.eth.get_balance(bob)
    receipt = send_raw(w3, bob, router.address, attested)
    assert receipt["status"] == 1
    assert w3.eth.get_balance(bob) - wallet + receipt["gasUsed"] * receipt["effectiveGasPrice"] == amount - amount * 50 // 10_000
    assert router.functions.depositOf(bob).call() == 2 * ETH and router.functions.depositOf(alice).call() == 10 * ETH

    for body, why in [
        ({"guard": vault.address, "from": router.address, "data": bare, "user": "nobody"}, "user is not a valid address"),
        ({"guard": vault.address, "from": router.address, "data": "0x12", "user": bob}, "selector"),
        ({"guard": vault.address, "from": router.address, "user": bob}, "data must be"),
    ]:
        bad = c.post("/api/firewall/attest", json=body)
        assert bad.status_code == 400 and why in bad.json()["detail"], body


def test_services_can_be_switched_off_and_a_hold_waits_until_they_are_back(make_api, fw, tmp_path, monkeypatch):
    env = attach(make_api, fw, tmp_path, monkeypatch)
    c, w3, vault, alice = env.client, fw.w3, fw.contract("GuardedVault"), fw.dep.roles["alice"]
    withdraw = vault.encode_abi("withdraw", [6 * ETH])

    assert c.post("/api/firewall/live/services", json={}).status_code == 400
    off = c.post("/api/firewall/live/services", json={"all": False}).json()["services"]
    assert all(s["available"] and s["enabled"] is False for s in off.values())
    assert all(s["enabled"] is False for s in c.get("/api/firewall/status").json()["services"].values())

    # BreachZero is offline: no attestation, and the answer says which way is still open.
    res = c.post("/api/firewall/attest", json={"guard": vault.address, "from": alice, "data": withdraw})
    assert res.status_code == 503
    body = res.json()
    assert body["code"] == "screener_offline" and body["hold_path_open"] is True and body["route"] == "hold"
    assert "switched off" in body["detail"] and "hold path" in body["hint"]
    assert c.get("/api/firewall/decisions").json()["enabled"] is False

    # Small traffic and the hold path need no service.
    assert send_raw(w3, alice, vault.address, vault.encode_abi("withdraw", [ETH]))["status"] == 1
    assert send_raw(w3, alice, vault.address, vault.encode_abi("requestWithdraw", [10 * ETH]))["status"] == 1
    time.sleep(1.2)   # several rounds of the switched-off verdict service
    holds = c.get("/api/firewall/holds").json()
    assert holds["enabled"] is False and holds["verdicts"] == []
    [pending] = holds["pending"]
    assert (pending["hold_id"], pending["account"], pending["amount_wei"]) == (1, alice, str(10 * ETH))
    assert pending["status"] == "pending" and pending["approved"] is False and pending["verdict"] is None
    assert pending["releasable"] is False and 0 < pending["seconds_left"] <= 3_600
    # What a verdict for this hold has to carry, and what the account's next hold would be.
    digest = Web3.to_hex(vault.functions.holdDigest(1).call())
    assert pending["digest"] == digest and pending["next_hold"] == {"forced": False, "delay": 3_600}
    state = c.get(f"/api/firewall/guards/{vault.address}").json()["holds"]
    assert state["count"] == 1 and state["pending_total_wei"] == str(10 * ETH)
    assert (state["items"][0]["status"], state["items"][0]["account_name"]) == ("pending", "alice")
    assert state["items"][0]["digest"] == digest and state["items"][0]["next_hold"] == {"forced": False, "delay": 3_600}
    assert {k: v for k, v in pending.items() if k != "verdict"} == {
        k: v for k, v in state["items"][0].items() if k != "account_name"}   # one shape for a hold, both routes

    assert w3.eth.get_transaction_count(fw.dep.roles["verdictSigner"]) == 0   # it sent nothing

    # A cancelling verdict marks the account: the API shows that its next hold would be forced. An
    # account that takes its own hold back is not marked. (Sent by hand: the verdict service is off.)
    bob = fw.dep.roles["bob"]
    assert send_raw(w3, bob, vault.address, vault.encode_abi("requestWithdraw", [5 * ETH]))["status"] == 1
    assert send_raw(w3, bob, vault.address, vault.encode_abi("cancelOwnHold", [2]))["status"] == 1
    assert send_raw(w3, bob, vault.address, vault.encode_abi("requestWithdraw", [5 * ETH]))["status"] == 1
    wrong = vault.encode_abi("cancelHold", [3, A.scope_bytes("by hand"), vault.functions.holdDigest(2).call()])
    assert revert_name(w3, send_raw(w3, fw.dep.roles["verdictSigner"], vault.address, wrong)) == "HoldMismatch"
    items = {i["hold_id"]: i for i in c.get(f"/api/firewall/guards/{vault.address}").json()["holds"]["items"]}
    assert (items[2]["status"], items[3]["status"]) == ("cancelled", "pending")
    assert items[2]["next_hold"] == items[3]["next_hold"] == {"forced": False, "delay": 3_600}
    right = vault.encode_abi("cancelHold", [3, A.scope_bytes("by hand"), Web3.to_bytes(hexstr=items[3]["digest"])])
    assert send_raw(w3, fw.dep.roles["verdictSigner"], vault.address, right)["status"] == 1
    items = {i["hold_id"]: i for i in c.get(f"/api/firewall/guards/{vault.address}").json()["holds"]["items"]}
    assert items[3]["status"] == "cancelled" and items[3]["next_hold"] == {"forced": True, "delay": 21_600}
    assert items[1]["next_hold"] == {"forced": False, "delay": 3_600}      # alice's terms are her own
    assert [h["hold_id"] for h in c.get("/api/firewall/holds").json()["pending"]] == [1]

    # Back on, one service at a time: the verdict service catches up on the hold that waited.
    on = c.post("/api/firewall/live/services", json={"verdicts": True, "screener": True}).json()["services"]
    assert on["verdicts"]["enabled"] and on["screener"]["enabled"] and on["guardian"]["enabled"] is False
    verdicts = wait_for(lambda: c.get("/api/firewall/holds").json()["verdicts"], "the verdict")
    assert [(v["verdict"], v["hold_id"], v["executed"]) for v in verdicts] == [("approve", 1, True)]
    wait_for(lambda: vault.functions.getHold(1).call()[5] == 2, "the hold to be paid")   # HoldStatus.Released
    assert c.get("/api/firewall/holds").json()["pending"] == []
    listed = c.get(f"/api/firewall/guards/{vault.address}").json()["holds"]["items"]
    assert [(i["hold_id"], i["status"]) for i in listed] == [(3, "cancelled"), (2, "cancelled"), (1, "released")]
    assert c.post("/api/firewall/attest", json={"guard": vault.address, "from": alice, "data": withdraw}).status_code == 200


def test_a_pause_by_the_guardian_shows_in_pauses_and_in_the_guard_state(make_api, fw, tmp_path, monkeypatch):
    env = attach(make_api, fw, tmp_path, monkeypatch)
    c, w3, vault, roles = env.client, fw.w3, fw.contract("GuardedVault"), fw.dep.roles

    # Three ordinary withdrawals, each under the attestation threshold: 14.7 of 200 ETH in three blocks.
    for who in ("whale", "alice", "bob"):
        assert send_raw(w3, roles[who], vault.address, vault.encode_abi("withdraw", [49 * ETH // 10]))["status"] == 1
    pause = wait_for(lambda: next((a for a in c.get("/api/firewall/pauses").json()["actions"]
                                   if a["action"] == "pause" and a["executed"]), None), "the guardian's pause")
    assert (pause["guard"], pause["scope"], pause["duration"]) == (vault.address, "withdrawals", 900)
    assert pause["trigger"]["detector"] == "outflow_burst" and [r["code"] for r in pause["reasons"]] == ["burst_accumulation"]
    assert w3.eth.get_transaction_receipt(pause["tx"])["from"] == roles["guardian"]

    state = {(s["guard_name"], s["scope"]): s for s in c.get("/api/firewall/pauses").json()["state"]}
    paused = state[("GuardedVault", "withdrawals")]
    assert paused["paused"] is True and paused["paused_until"] == pause["until"]
    assert paused["pause_available_at"] == pause["until"] + 3_600
    assert not any(s["paused"] for key, s in state.items() if key != ("GuardedVault", "withdrawals"))
    scopes = {s["name"]: s for s in c.get(f"/api/firewall/guards/{vault.address}").json()["scopes"]}
    assert scopes["withdrawals"]["paused"] is True and scopes["withdrawals"]["paused_until"] == pause["until"]
    assert scopes["deposits"]["paused"] is False and scopes["admin"]["paused"] is False

    # What the API says is what the chain does.
    assert revert_name(w3, send_raw(w3, roles["alice"], vault.address, vault.encode_abi("withdraw", [ETH]))) == "ScopeIsPaused"
    assert send_raw(w3, roles["alice"], vault.address, vault.encode_abi("deposit"), ETH)["status"] == 1

    # Attaching again (a restarted chain, a changed manifest) replaces the services and their threads.
    before = env.manager._live
    assert c.post("/api/firewall/live/attach").json()["attached"] is True
    assert env.manager._live is not before and before.guardian._thread is None and before.verdicts._thread is None
    assert c.get("/api/firewall/pauses").json()["actions"] == []               # a new guardian, with a new log
    assert {s["name"]: s["paused"] for s in c.get(f"/api/firewall/guards/{vault.address}").json()["scopes"]}["withdrawals"]

    env.manager.shutdown()
    assert env.manager._live is None and c.get("/api/firewall/live").status_code == 503


# ------------------------------------------------------------------ behind the operator session
def test_with_auth_required_only_attest_stays_open(make_api, fw, tmp_path, monkeypatch):
    monkeypatch.setenv("BREACHZERO_REQUIRE_AUTH", "true")
    env = attach_behind_auth(make_api, fw, tmp_path, monkeypatch)
    c, vault, alice = env.client, fw.contract("GuardedVault"), fw.dep.roles["alice"]

    gets = ["/api/firewall/status", "/api/firewall/sessions", "/api/firewall/sessions/firewall-drill-20260101-000000",
            "/api/firewall/sessions/firewall-drill-20260101-000000/events",
            "/api/firewall/sessions/firewall-drill-20260101-000000/stream", "/api/firewall/live",
            "/api/firewall/decisions", "/api/firewall/holds", "/api/firewall/pauses",
            f"/api/firewall/guards/{vault.address}"]
    posts = ["/api/firewall/drill", "/api/firewall/sessions/firewall-drill-20260101-000000/stop",
             "/api/firewall/live/services", "/api/firewall/live/attach"]
    for path in gets:
        assert c.get(path).status_code == 401, path
    for path in posts:
        assert c.post(path, json={"all": False}).status_code == 401, path
    assert env.manager.running() is None and env.manager._live.screener.enabled is True   # nothing got through

    # A protocol's user, with no session at all, gets a decision.
    res = c.post("/api/firewall/attest", json={"guard": vault.address, "from": alice,
                                               "data": vault.encode_abi("withdraw", [6 * ETH])})
    assert res.status_code == 200 and res.json()["decision"] == "approve"
    assert c.post("/api/firewall/attest", json={"guard": "nope"}).status_code == 400
    assert c.get("/api/firewall/attest").status_code in (404, 405)   # open, and still only a POST

    # Signed in but not an operator: refused. An operator: let in.
    sign_in(c, OPERATOR)
    assert c.get("/api/firewall/status").status_code == 403
    monkeypatch.setenv("BREACHZERO_OPERATORS", OPERATOR.address)
    assert c.get("/api/firewall/status").json()["attached"] is True
    assert c.get("/api/firewall/decisions").json()["counts"] == {"approve": 1, "decline": 0}
    assert c.post("/api/firewall/live/services", json={"screener": False}).json()["services"]["screener"]["enabled"] is False
    assert c.post("/api/firewall/attest", json={"guard": vault.address, "from": alice,
                                                "data": vault.encode_abi("withdraw", [6 * ETH])}).status_code == 503


def attach_behind_auth(make_api, fw, tmp_path, monkeypatch):
    """As `attach`, but the status route needs a session, so wait on the manager itself."""
    manifest = fw.dep.save(tmp_path / "firewall-31337.json")
    monkeypatch.setenv(MANIFEST_ENV, str(manifest))
    env = make_api()
    wait_for(lambda: env.manager.attached, "the app to attach")
    return env


# ------------------------------------------------------------------ the command line
def flat(output: str) -> str:
    """Terminal output as one line of words: tables wrap their cells at whatever width the console has."""
    return " ".join(re.sub(r"[│┃┏┓┗┛┡┩╇━─└┘┴┬┳┻╭╮╰╯]", " ", output).split())


def test_cli_reads_asks_and_sends_on_the_sandbox(fw, tmp_path, monkeypatch):
    from typer.testing import CliRunner

    from breachzero.cli import app as cli

    manifest = fw.dep.save(tmp_path / "firewall-31337.json")
    monkeypatch.setenv(MANIFEST_ENV, str(manifest))
    run = lambda *args: CliRunner().invoke(cli, ["firewall", *args])   # noqa: E731
    w3, vault, alice = fw.w3, fw.contract("GuardedVault"), fw.dep.roles["alice"]

    status = run("status")
    assert status.exit_code == 0 and "connected" in flat(status.output) and "local sandbox" in flat(status.output)
    assert vault.address in status.output and fw.dep.roles["guardian"] in status.output
    assert "guard version 2, attestation from 5 ETH, hold from 25 ETH, enabled" in flat(status.output)
    assert "50% per window of 3600 s" in flat(status.output) and "(at least 10 ETH, no ceiling)" in flat(status.output)

    # attest: an approval prints calldata that really works; a decline exits with 2.
    approved = run("attest", "--guard", "GuardedVault", "--from", alice, "--data",
                   vault.encode_abi("withdraw", [6 * ETH]), "--json")
    assert approved.exit_code == 0
    decision = json.loads(approved.output)
    assert decision["decision"] == "approve"
    assert send_raw(w3, alice, vault.address, decision["attested_calldata"])["status"] == 1
    declined = run("attest", "--guard", vault.address, "--from", fw.dep.roles["whale"], "--data",
                   vault.encode_abi("withdraw", [30 * ETH]))
    assert declined.exit_code == 2 and "HoldRequired" in declined.output and "hold path is open" in flat(declined.output)
    assert run("attest", "--guard", "NoSuchGuard", "--from", alice, "--data", "0x2e1a7d4d").exit_code == 1
    # attest for a routed call: --user appends the user's address to the calldata, as the router does.
    router, bob = fw.contract("DemoRouter"), fw.dep.roles["bob"]
    assert send_raw(w3, bob, router.address, router.encode_abi("deposit"), 2 * ETH)["status"] == 1
    D.mine(w3)
    routed = run("attest", "--guard", "GuardedVault", "--from", router.address, "--data",
                 vault.encode_abi("withdraw", [ETH]), "--user", bob, "--json")
    assert routed.exit_code == 0
    assert json.loads(routed.output)["attestation"]["callDataHash"] == Web3.to_hex(
        Web3.keccak(router.functions.withdrawCallData(bob, ETH).call()))
    spoken = run("attest", "--guard", "GuardedVault", "--from", router.address, "--data",
                 vault.encode_abi("withdraw", [ETH]), "--user", bob)
    assert spoken.exit_code == 0 and f"routed call for {bob}" in flat(spoken.output)
    assert "withdrawAttested(amount, attestation, signatures)" in flat(spoken.output)
    assert "send this calldata" not in flat(spoken.output)
    assert run("attest", "--guard", "GuardedVault", "--from", router.address, "--data", "0x2e1a7d4d",
               "--user", "nobody").exit_code == 1
    help_text = flat(run("attest", "--help").output)
    assert "--user" in help_text and "withdrawCallData" in help_text and "router" in help_text

    # holds and finalize: nothing is due before the delay, the hold is paid after it.
    assert "no pending holds" in flat(run("holds").output)
    assert send_raw(w3, alice, vault.address, vault.encode_abi("requestWithdraw", [10 * ETH]))["status"] == 1
    listed = run("holds")
    assert "alice" in listed.output and "10 ETH" in flat(listed.output) and "withdrawals" in listed.output
    assert "no hold is due" in flat(run("finalize").output) and vault.functions.getHold(1).call()[5] == 1   # pending
    D.warp(w3, 3_601)
    paid = run("finalize")
    assert paid.exit_code == 0 and "sent hold 1" in flat(paid.output)
    assert vault.functions.getHold(1).call()[5] == 2                                               # released

    # pause: sent with the guardian key, bounded by the contract.
    scope = A.scope_bytes("deposits")
    done = run("pause", "--guard", "GuardedVault", "--scope", "deposits", "--duration", "60")
    assert done.exit_code == 0 and "paused deposits" in flat(done.output)
    assert vault.functions.pausedUntil(scope).call() == w3.eth.get_block("latest")["timestamp"] + 60
    again = run("pause", "--guard", "GuardedVault", "--scope", "deposits", "--duration", "60")
    assert again.exit_code == 2 and "PauseCoolingDown" in again.output
    assert run("pause", "--guard", "GuardedVault", "--scope", "admin", "--duration", "99999").exit_code == 2
    assert run("pause", "--guard", "GuardedVault", "--scope", "no-such-scope").exit_code == 1


def test_cli_sends_nothing_when_the_chain_is_not_the_sandbox(fw, tmp_path, monkeypatch):
    """A real non-sandbox chain cannot be had in a test, so the one question the commands ask,
    `keys.is_sandbox`, is answered "no" for the same local chain. Nothing may be sent then."""
    from typer.testing import CliRunner

    from breachzero.cli import app as cli
    from breachzero.firewall import keys

    manifest = fw.dep.save(tmp_path / "firewall-31337.json")
    monkeypatch.setenv(MANIFEST_ENV, str(manifest))
    w3, vault, alice = fw.w3, fw.contract("GuardedVault"), fw.dep.roles["alice"]
    assert send_raw(w3, alice, vault.address, vault.encode_abi("requestWithdraw", [10 * ETH]))["status"] == 1
    D.warp(w3, 3_601)   # the hold is due
    monkeypatch.setattr(keys, "is_sandbox", lambda rpc_url, chain_id: False)
    sent = lambda: sum(w3.eth.get_transaction_count(fw.dep.roles[r]) for r in ("guardian", "verdictSigner"))  # noqa: E731
    before, head = sent(), w3.eth.block_number

    pause = CliRunner().invoke(cli, ["firewall", "pause", "--guard", "GuardedVault", "--scope", "withdrawals"])
    assert pause.exit_code == 0 and "nothing was sent" in flat(pause.output)
    assert "guardianPause(bytes32,uint32)" in pause.output
    assert vault.encode_abi("guardianPause", [A.scope_bytes("withdrawals"), 900]) in pause.output.replace("\n", "")
    assert vault.functions.pausedUntil(A.scope_bytes("withdrawals")).call() == 0

    finalize = CliRunner().invoke(cli, ["firewall", "finalize"])
    assert "nothing will be sent" in flat(finalize.output) and "not sent hold 1" in flat(finalize.output)
    assert "finalizeHold(uint256)" in finalize.output
    assert vault.functions.getHold(1).call()[5] == 1                           # still pending
    assert sent() == before and w3.eth.block_number == head                    # not one transaction


def test_cli_without_a_deployment_says_how_to_get_one(tmp_path, monkeypatch):
    from typer.testing import CliRunner

    from breachzero.cli import app as cli

    monkeypatch.setenv(MANIFEST_ENV, str(tmp_path / "none.json"))
    status = CliRunner().invoke(cli, ["firewall", "status"])
    assert status.exit_code == 0 and "no manifest" in flat(status.output) and "dev-chain" in status.output
    for command in (["holds"], ["finalize"], ["pause", "--guard", "GuardedVault", "--scope", "withdrawals"],
                    ["attest", "--guard", "GuardedVault", "--from", "0x" + "11" * 20, "--data", "0x2e1a7d4d"]):
        result = CliRunner().invoke(cli, ["firewall", *command])
        assert result.exit_code == 1 and "no firewall deployment manifest" in flat(result.output), command


def test_session_ids_of_the_two_kinds_never_overlap():
    assert SESSION_ID.fullmatch("firewall-drill-20261129-101500")
    assert not SESSION_ID.fullmatch("monitor-drill-20261129-101500")
    assert not re.fullmatch(r"monitor-[a-z]+-[0-9]{8}-[0-9]{6}", "firewall-drill-20261129-101500")
