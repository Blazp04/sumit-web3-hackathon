"""The later-phase pieces of the firewall, each on real contracts on a throwaway chain.

CCIP Read (the gateway and both clients), the ERC-7512 style audit record, verdicts delivered as
CRE reports through the MOCK forwarder, the proxy retrofit of the test helper vault, and the one
run that plays all of them together with the quorum, the history replay and the Phylax export.
An action only counts once the chain shows it: after every step the contracts are read back.

The HTTP routes and the command line are in test_firewall_extras_api.py.
"""

from __future__ import annotations

import io
import json
import re
import socket
import threading
from types import SimpleNamespace

import httpx
import pytest
from eth_account import Account
from rich.console import Console
from web3 import Web3
from web3.logs import DISCARD

from breachzero import events
from breachzero.firewall import abi as A
from breachzero.firewall import audit_record as AR
from breachzero.firewall import ccip as C
from breachzero.firewall import cre as CRE
from breachzero.firewall import deploy as D
from breachzero.firewall import extras as X
from breachzero.firewall import keys as K
from breachzero.firewall import retrofit as RF
from breachzero.firewall.attestation import Attestation, sign
from breachzero.firewall.drill import forwarder_init
from breachzero.firewall.screener import Screener, ScreenerOffline
from breachzero.firewall.verdicts import VerdictService
from breachzero.policy import PolicyViolation

ETH = D.ETH
HOLD_STATUS = {"pending": 1, "released": 2, "cancelled": 3}
STEP_IDS = [f"1.{n}" for n in range(1, 5)] + [f"2.{n}" for n in range(1, 5)] + [f"3.{n}" for n in range(1, 5)] \
    + [f"4.{n}" for n in range(1, 8)] + ["5.1", "5.2", "6.1", "6.2", "7.1"]
TX_KEYS = {"step", "label", "actor", "from", "to", "target", "twin", "protected", "call", "value_wei", "status",
           "error", "error_text", "gas_used", "fee_wei", "tx_hash", "block", "created", "legitimate", "balances"}


def net(amount: int) -> int:
    return amount - amount * 50 // 10_000


def send_raw(w3: Web3, sender: str, to: str, data: str = "0x", value: int = 0, gas: int = 3_000_000) -> dict:
    """A transaction from an unlocked sandbox account, mined whether or not it reverts."""
    tx_hash = w3.eth.send_transaction({"from": sender, "to": to, "data": data, "value": value, "gas": gas})
    return dict(w3.eth.wait_for_transaction_receipt(tx_hash))


def trace_of(w3: Web3, receipt: dict) -> dict:
    res = w3.provider.make_request("debug_traceTransaction", [Web3.to_hex(receipt["transactionHash"]),
                                                              {"tracer": "callTracer"}])
    return res["result"]


def revert_name(w3: Web3, receipt: dict) -> str | None:
    if receipt["status"] == 1:
        return None
    return (A.decode_error(trace_of(w3, receipt).get("output")) or {}).get("name")


def create(w3: Web3, name: str, sender: str, *args, source: str | None = None):
    factory = w3.eth.contract(abi=A.abi(name, source), bytecode=A.bytecode(name, source))
    receipt = w3.eth.wait_for_transaction_receipt(factory.constructor(*args).transact({"from": sender}))
    assert receipt["status"] == 1
    return w3.eth.contract(address=receipt["contractAddress"], abi=A.abi(name, source))


def one_block(w3: Web3, txs: list[dict]) -> list[dict]:
    """Several transactions mined together in ONE block, in the order given."""
    w3.provider.make_request("evm_setAutomine", [False])
    try:
        hashes = [w3.eth.send_transaction({"gas": 3_000_000, **tx}) for tx in txs]
        w3.provider.make_request("evm_mine", [])
    finally:
        w3.provider.make_request("evm_setAutomine", [True])
    receipts = [dict(w3.eth.wait_for_transaction_receipt(h)) for h in hashes]
    assert len({r["blockNumber"] for r in receipts}) == 1
    return receipts


def hold(guard, hold_id: int) -> dict:
    item = next(i for i in A.guard_abi() if i.get("type") == "function" and i.get("name") == "getHold")
    return dict(zip((c["name"] for c in item["outputs"][0]["components"]), guard.functions.getHold(hold_id).call()))


def port_open(url: str) -> bool:
    with socket.socket() as s:
        s.settimeout(1)
        return s.connect_ex(("127.0.0.1", int(url.rsplit(":", 1)[1]))) == 0


# ====================================================================== CCIP Read
@pytest.fixture
def gw(fw):
    """A gateway on a real socket in front of the demo deployment's screener, and a lookup contract
    that points at it."""
    screener = Screener.from_deployment(fw.dep)
    gateway = C.CcipGateway(screener.screen, fw.dep.chain_id)
    with C.serve(C.gateway_app(gateway)) as base:
        lookup = create(fw.w3, "AttestationLookup", fw.dep.roles["governance"], fw.dep.roles["governance"],
                        C.url_templates(base))
        gateway.serve_sender(lookup.address)
        yield SimpleNamespace(base=base, gateway=gateway, screener=screener, lookup=lookup, w3=fw.w3, dep=fw.dep,
                              vault=fw.contract("GuardedVault"), url=fw.url)
    assert not port_open(base)                       # the server is gone with the fixture


def test_request_and_response_are_encoded_as_the_lookup_contract_does(gw):
    w3, vault, alice = gw.w3, gw.vault, gw.dep.roles["alice"]
    data = vault.encode_abi("withdraw", [6 * ETH])
    found = C.read_lookup(w3, gw.lookup.address, vault.address, alice, data, 7)

    assert C.OFFCHAIN_LOOKUP_SELECTOR == Web3.keccak(text="OffchainLookup(address,string[],bytes,bytes4,bytes)")[:4].hex()
    assert found.sender == gw.lookup.address and found.urls == C.url_templates(gw.base)
    assert found.urls[0].endswith("/api/firewall/ccip/{sender}/{data}.json") and found.urls[1].endswith("/api/firewall/ccip")
    assert found.callback == Web3.keccak(text="lookupCallback(bytes,bytes)")[:4]
    # The question for the gateway is byte for byte what this module encodes, and it reads back.
    assert found.call_data == C.encode_request(31337, vault.address, alice, data, 7)
    assert found.call_data[:4].hex() == "314598bb"
    assert C.decode_request(found.call_data) == C.AttestRequest(31337, vault.address, alice, bytes.fromhex(data[2:]), 7)
    assert tuple(gw.lookup.functions.decodeRequest(found.extra_data).call())[:2] == (vault.address, alice)
    # The answer is what the contract's own decoder takes.
    block = w3.eth.get_block("latest")
    att = Attestation.for_call(alice, vault.address, data, 7, nonce=3, deadline=block["timestamp"] + 60,
                               max_block=block["number"] + 5)
    signatures = sign(att, 31337, K.dev_account("attester"))
    decoded_att, decoded_signatures = gw.lookup.functions.decodeResponse(C.encode_response(att.as_tuple(), signatures)).call()
    assert tuple(decoded_att) == att.as_tuple() and decoded_signatures == signatures

    for bad in ("0x", "nope", "0x12345678", "0x314598bb" + "00" * 31, found.call_data[:-1]):
        with pytest.raises(ValueError):
            C.decode_request(bad)


def test_lookup_by_hand_ends_in_a_mined_withdrawal(gw):
    w3, vault, alice = gw.w3, gw.vault, gw.dep.roles["alice"]
    data = vault.encode_abi("withdraw", [6 * ETH])
    assert revert_name(w3, send_raw(w3, alice, vault.address, data)) == "AttestationRequired"

    found = C.resolve(w3, gw.lookup.address, vault.address, alice, data)
    assert (found.method, found.status, found.url) == ("GET", 200, C.url_templates(gw.base)[0])
    assert (found.guard, found.account, found.value) == (vault.address, alice, 0)
    assert found.calldata.startswith("0x" + Web3.keccak(text=A._signature(next(
        i for i in A.guard_abi() if i.get("name") == "attestedCall")))[:4].hex())
    assert [r["via"] for r in gw.gateway.requests()] == ["GET"] and gw.gateway.requests()[0]["status"] == 200

    before, wallet = w3.eth.get_balance(vault.address), w3.eth.get_balance(alice)
    receipt = send_raw(w3, found.account, found.guard, found.calldata, found.value)
    assert receipt["status"] == 1
    assert before - w3.eth.get_balance(vault.address) == 6 * ETH and vault.functions.balanceOf(alice).call() == 24 * ETH
    assert w3.eth.get_balance(alice) - wallet + receipt["gasUsed"] * receipt["effectiveGasPrice"] == net(6 * ETH)
    # Spent: the same calldata does not work twice, and the callback now refuses that answer.
    assert revert_name(w3, send_raw(w3, alice, vault.address, found.calldata)) == "AttestationReplayed"
    # Another account sending it gets nothing out of alice's attestation.
    whale = gw.dep.roles["whale"]
    stolen = C.resolve(w3, gw.lookup.address, vault.address, alice, data)
    assert revert_name(w3, send_raw(w3, whale, vault.address, stolen.calldata)) == "AttestationRequired"


def test_a_routed_withdrawal_gets_its_attestation_from_the_gateway_for_the_routers_exact_call(gw):
    """Guard v2: the router appends the user's address to its vault call, so the question for the gateway
    names the router as the account and those exact bytes as the call."""
    w3, vault, dep = gw.w3, gw.vault, gw.dep
    alice, bob = dep.roles["alice"], dep.roles["bob"]
    router = D.contract(w3, "DemoRouter", dep.contracts["DemoRouter"])
    for user in (alice, bob):
        D.send(w3, router.functions.deposit(), user, value=8 * ETH)
    D.mine(w3, 55)                  # a large exit of a contract deployed moments ago goes to the hold path
    amount = 6 * ETH
    data = router.functions.withdrawCallData(alice, amount).call()
    ask = lambda payload: "0x" + C.encode_request(31337, vault.address, router.address, payload).hex()   # noqa: E731
    with httpx.Client(timeout=15) as http:
        answer = http.post(gw.base + C.GATEWAY_PATH, json={"sender": gw.lookup.address, "data": ask(data)})
        bare = http.post(gw.base + C.GATEWAY_PATH, json={"sender": gw.lookup.address,
                                                         "data": ask(vault.encode_abi("withdraw", [amount]))})
    assert answer.status_code == bare.status_code == 200
    att, signatures = gw.lookup.functions.decodeResponse(answer.json()["data"]).call()
    assert (att[0], att[1], bytes(att[3]), att[4]) == (router.address, vault.address, bytes(Web3.keccak(data)), 0)
    staged = lambda who, a, sigs: send_raw(w3, who, router.address, router.encode_abi("withdrawAttested", [amount, a, sigs]))   # noqa: E731
    # An attestation over the bare withdraw(amount) is signed, and matches no call the router makes.
    assert revert_name(w3, staged(alice, *gw.lookup.functions.decodeResponse(bare.json()["data"]).call())) == "AttestationRequired"
    # Alice's attestation in bob's hands: the router builds the call from its caller's own address.
    assert revert_name(w3, staged(bob, att, signatures)) == "AttestationRequired"
    wallet = w3.eth.get_balance(alice)
    receipt = staged(alice, att, signatures)
    assert receipt["status"] == 1 and router.functions.depositOf(alice).call() == 2 * ETH
    assert w3.eth.get_balance(alice) - wallet + receipt["gasUsed"] * receipt["effectiveGasPrice"] == net(amount)
    assert router.functions.depositOf(bob).call() == 8 * ETH


def test_web3s_own_client_follows_the_lookup_once_its_loopback_check_is_lifted(gw):
    w3, vault, whale, owner = gw.w3, gw.vault, gw.dep.roles["whale"], gw.dep.roles["governance"]
    data = vault.encode_abi("withdraw", [6 * ETH])
    facts = C.web3_client_facts()
    assert facts["enabled_by_default"] is True and facts["allow_http_by_default"] is False   # web3 7.x as installed
    assert "127.0.0.0/8" in facts["blocked_networks"]

    # As installed web3 never reaches a gateway on this machine: plain http is skipped, and with
    # http allowed the loopback host is refused. Nothing was asked of the gateway.
    from web3.exceptions import MultipleFailedRequests

    for options in ({}, {"allow_http": True}):
        with pytest.raises(MultipleFailedRequests):
            C.resolve_with_web3(gw.url, gw.lookup.address, vault.address, whale, data, **options)
    assert gw.gateway.requests() == []
    # The check is only ever lifted on the sandbox.
    import web3.utils.exception_handling as handling

    original = handling.validate_ccip_url_host
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(K, "is_sandbox", lambda rpc_url, chain_id: False)
        with pytest.raises(PolicyViolation):
            C.resolve_with_web3(gw.url, gw.lookup.address, vault.address, whale, data, allow_http=True, loopback=True)

    # GET (the first URL), then POST (the only URL left), both by web3's own code.
    for expected in ("GET", "POST"):
        calldata = C.resolve_with_web3(gw.url, gw.lookup.address, vault.address, whale, data, allow_http=True, loopback=True)
        assert gw.gateway.requests(1)[0]["via"] == expected
        before = w3.eth.get_balance(vault.address)
        assert send_raw(w3, whale, vault.address, calldata)["status"] == 1
        assert before - w3.eth.get_balance(vault.address) == 6 * ETH
        send_raw(w3, owner, gw.lookup.address, gw.lookup.encode_abi("setGatewayUrls", [[C.url_templates(gw.base)[1]]]))
    assert vault.functions.balanceOf(whale).call() == 138 * ETH
    assert handling.validate_ccip_url_host is original          # put back after every call

    # A decline reaches web3's caller as the gateway's 4xx.
    import requests

    with pytest.raises(requests.HTTPError, match="403"):
        C.resolve_with_web3(gw.url, gw.lookup.address, vault.address, whale, vault.encode_abi("withdraw", [30 * ETH]),
                            allow_http=True, loopback=True)


def test_decline_malformed_request_and_wrong_sender_get_the_errors_the_eip_expects(gw):
    w3, vault, dep = gw.w3, gw.vault, gw.dep
    alice, whale, attacker = dep.roles["alice"], dep.roles["whale"], dep.roles["attacker"]
    path, sender = gw.base + C.GATEWAY_PATH, gw.lookup.address.lower()
    good = "0x" + C.encode_request(31337, vault.address, alice, vault.encode_abi("withdraw", [6 * ETH])).hex()
    balance = w3.eth.get_balance(vault.address)

    # Declined: 403, the reasons, the route, and the client stops with no calldata.
    with pytest.raises(C.LookupFailed) as over:
        C.resolve(w3, gw.lookup.address, vault.address, whale, vault.encode_abi("withdraw", [30 * ETH]))
    body = over.value.body
    assert over.value.status == 403 and body["code"] == "declined" and body["decision"] == "decline" and body["route"] == "hold"
    assert [r["code"] for r in body["reasons"]] == ["simulation_reverted", "hold_required"]
    assert "hold path is open" in body["message"] and body["message"] == body["detail"] and body["id"].startswith("scr-")
    with pytest.raises(C.LookupFailed) as hijack:
        C.resolve(w3, gw.lookup.address, vault.address, attacker, vault.encode_abi("setFeeRecipient", [attacker]))
    assert hijack.value.status == 403 and hijack.value.body["route"] is None
    assert "privileged_untrusted_caller" in [r["code"] for r in hijack.value.body["reasons"]]

    with httpx.Client(timeout=15) as http:
        ok = http.get(f"{path}/{sender}/{good}.json")
        assert ok.status_code == 200 and set(ok.json()) == {"data"} and ok.json()["data"].startswith("0x")
        assert ok.headers["access-control-allow-origin"] == "*" and ok.headers["content-type"].startswith("application/json")
        assert http.post(path, json={"sender": gw.lookup.address, "data": good}).status_code == 200   # any letter case

        wrong_chain = "0x" + C.encode_request(1, vault.address, alice, "0x2e1a7d4d").hex()
        not_a_guard = "0x" + C.encode_request(31337, dep.contracts["OpenVault"], alice, "0x2e1a7d4d" + "00" * 32).hex()
        no_selector = "0x" + C.encode_request(31337, vault.address, alice, "0x12").hex()
        for payload, status, code, why in [
            ({"sender": sender, "data": "0x1234"}, 400, "bad_request", "not a call of attest"),
            ({"sender": sender, "data": "zz"}, 400, "bad_request", "0x-prefixed hex"),
            ({"sender": sender, "data": good[:-2]}, 400, "bad_request", "does not decode"),
            ({"sender": sender}, 400, "bad_request", "data must be"),
            ({"sender": "0x1234", "data": good}, 400, "bad_request", "sender must be the address"),
            ({"data": good}, 400, "bad_request", "sender must be the address"),
            ({"sender": sender, "data": wrong_chain}, 400, "wrong_chain", "this gateway serves chain 31337"),
            ({"sender": sender, "data": not_a_guard}, 400, "bad_request", "not a guarded contract"),
            ({"sender": sender, "data": no_selector}, 400, "bad_request", "selector"),
            ({"sender": alice, "data": good}, 404, "unknown_sender", "does not answer lookups"),
        ]:
            res = http.post(path, json=payload)
            assert (res.status_code, res.json()["code"]) == (status, code) and why in res.json()["message"], payload
            assert res.json()["detail"] == res.json()["message"]
        assert http.get(f"{path}/{alice.lower()}/{good}.json").status_code == 404           # the GET form as well
        assert http.get(f"{path}/{sender}/0x1234.json").status_code == 400
        for raw in (b"not json", b"[1, 2]", b""):
            res = http.post(path, content=raw, headers={"content-type": "application/json"})
            assert res.status_code == 400 and "JSON object" in res.json()["message"]
        preflight = http.options(path, headers={"Origin": "https://dapp.example", "Access-Control-Request-Method": "POST"})
        assert preflight.status_code == 204 and "POST" in preflight.headers["access-control-allow-methods"]

    assert w3.eth.get_balance(vault.address) == balance                # nothing above moved anything
    # Only what reached the screener is in its log; refused requests are in the gateway's.
    assert gw.screener.status()["decisions"] == {"approve": 2, "decline": 2}
    statuses = [r["status"] for r in gw.gateway.requests(200)]
    assert (statuses.count(400), statuses.count(404), statuses.count(403), statuses.count(200)) == (10, 2, 2, 2)
    # A gateway that serves no particular sender answers anyone's lookup contract.
    gw.gateway.senders.clear()
    assert gw.gateway.answer(alice, good)["data"].startswith("0x")


def test_gateway_maps_what_the_screener_says_to_a_status(fw):
    """No chain traffic: `screen` is a stand-in that returns or raises what the test names."""
    vault, alice = fw.dep.contracts["GuardedVault"], fw.dep.roles["alice"]
    data = "0x" + C.encode_request(31337, vault, alice, "0x2e1a7d4d" + "00" * 32).hex()
    seen: list[dict] = []

    def decision(*codes, route=None):
        reasons = [SimpleNamespace(code=c, detail=f"detail of {c}") for c in codes]
        return SimpleNamespace(approved=False, reasons=reasons, route=route, id="scr-test")

    def gateway(result):
        def screen(guard, sender, payload, value, *, client=None):
            seen.append({"guard": guard, "sender": sender, "value": value, "client": client})
            if isinstance(result, Exception):
                raise result
            return result
        return C.CcipGateway(screen, 31337)

    for result, status, code in [(decision("rate_limited"), 429, "rate_limited"),
                                 (decision("simulation_unavailable", route="hold"), 503, "unavailable"),
                                 (decision("quorum_unavailable", "node_unreachable", route="hold"), 503, "unavailable"),
                                 (decision("reentrancy_pattern"), 403, "declined"),
                                 (ScreenerOffline("the screener is switched off"), 503, "screener_offline"),
                                 (ValueError("data is larger than 131072 bytes"), 400, "bad_request")]:
        with pytest.raises(C.GatewayError) as e:
            gateway(result).answer(alice, data, client="203.0.113.7", via="POST")
        assert (e.value.status, e.value.code) == (status, code), code
        assert set(e.value.body()) >= {"message", "detail", "code"}
    # The request's own fields reach the screener unchanged, with the caller's address as rate-limit key.
    assert seen[0] == {"guard": vault, "sender": alice, "value": 0, "client": "203.0.113.7"}
    with pytest.raises(C.GatewayError, match="at most"):
        gateway(decision()).answer(alice, "0x" + "00" * (C.MAX_REQUEST_CHARS // 2))


def test_client_follows_the_eips_rules_for_urls_and_statuses(gw):
    """The by-hand client against stand-in gateways: which URL is asked how, and when it stops."""
    w3, vault, alice = gw.w3, gw.vault, gw.dep.roles["alice"]
    found = C.read_lookup(w3, gw.lookup.address, vault.address, alice, vault.encode_abi("withdraw", [6 * ETH]))
    answer = {"data": "0x" + "ab" * 8}

    def run(urls, handler):
        calls: list[httpx.Request] = []

        def record(request: httpx.Request) -> httpx.Response:
            calls.append(request)
            return handler(request)

        lookup = C.OffchainLookup(found.sender, urls, found.call_data, found.callback, found.extra_data)
        tried: list[dict] = []
        with httpx.Client(transport=httpx.MockTransport(record)) as http:
            try:
                return C.fetch(lookup, http=http, tried=tried), calls, tried
            except C.LookupFailed as e:
                return e, calls, tried

    get, post = "https://a.example/gw/{sender}/{data}.json", "https://b.example/gw"
    # A template with {data} is fetched with GET and both placeholders filled in, lower case.
    (data, how), calls, _ = run([get, post], lambda r: httpx.Response(200, json=answer))
    assert data == bytes.fromhex("ab" * 8) and how["method"] == "GET" and len(calls) == 1
    assert calls[0].method == "GET" and str(calls[0].url) == f"https://a.example/gw/{found.sender.lower()}/0x{found.call_data.hex()}.json"
    # Any other template gets a POST with data and sender in a JSON body.
    (data, how), calls, _ = run([post], lambda r: httpx.Response(200, json=answer))
    assert calls[0].method == "POST" and json.loads(calls[0].content) == {"data": "0x" + found.call_data.hex(),
                                                                         "sender": found.sender.lower()}
    # 5xx and a dead host: on to the next URL. 4xx: stop, and the second URL is never asked.
    (data, how), calls, tried = run([get, post], lambda r: httpx.Response(503) if r.method == "GET" else httpx.Response(200, json=answer))
    assert how["url"] == post and [t.get("status") for t in tried] == [503, 200]

    def dead_then_alive(r):
        if r.url.host == "a.example":
            raise httpx.ConnectError("refused")
        return httpx.Response(200, json=answer)
    (data, how), calls, tried = run([get, post], dead_then_alive)
    assert how["url"] == post and tried[0]["error"] == "ConnectError"
    failed, calls, _ = run([get, post], lambda r: httpx.Response(403, json={"message": "declined"}))
    assert isinstance(failed, C.LookupFailed) and failed.status == 403 and failed.body == {"message": "declined"} and len(calls) == 1
    # An error body that is not JSON is not parsed as JSON.
    failed, _, _ = run([get], lambda r: httpx.Response(404, text='{"message": "looks like json"}'))
    assert failed.status == 404 and failed.body is None
    # Every URL failed, no URL at all, an answer without data, plain http to a host that is not this machine.
    assert "no gateway URL answered" in str(run([get, post], lambda r: httpx.Response(500))[0])
    assert "names no gateway URL" in str(run([], lambda r: httpx.Response(200, json=answer))[0])
    assert "no `data` field" in str(run([get], lambda r: httpx.Response(200, json={"result": "0x"}))[0])
    failed, calls, tried = run(["http://gateway.example/{sender}/{data}.json"], lambda r: httpx.Response(200, json=answer))
    assert isinstance(failed, C.LookupFailed) and calls == [] and tried[0]["skipped"] == "not https"
    # A request too large for a URL cannot be asked by GET at all: the client moves on to the POST URL.
    huge = C.OffchainLookup(found.sender, [get, post], C.encode_request(31337, vault.address, alice, "0x2e1a7d4d" + "00" * 40_000),
                            found.callback, found.extra_data)
    posted: list[httpx.Request] = []
    with httpx.Client(transport=httpx.MockTransport(lambda r: (posted.append(r), httpx.Response(200, json=answer))[1])) as http:
        _, how = C.fetch(huge, http=http, tried=(log := []))
    assert how["url"] == post and log[0]["error"] == "InvalidURL" and [r.method for r in posted] == ["POST"]
    assert C.url_templates("https://gw.example/", get=False) == ["https://gw.example/api/firewall/ccip"]


def test_callback_refuses_an_answer_for_another_call_and_an_error_from_a_nested_contract_is_not_followed(gw):
    w3, vault, alice, bob = gw.w3, gw.vault, gw.dep.roles["alice"], gw.dep.roles["bob"]
    data = vault.encode_abi("withdraw", [6 * ETH])
    for_alice = C.read_lookup(w3, gw.lookup.address, vault.address, alice, data)
    for_bob = C.read_lookup(w3, gw.lookup.address, vault.address, bob, data)
    answer, _ = C.fetch(for_bob)
    with pytest.raises(C.LookupFailed) as wrong:
        C.callback(w3, for_alice, answer)                        # bob's attestation handed to alice's lookup
    assert wrong.value.revert["name"] == "AttestationMismatch" and wrong.value.revert["args"] == {"field": "account"}
    with pytest.raises(C.LookupFailed) as garbage:
        C.callback(w3, for_alice, b"\x01\x02")
    assert garbage.value.revert["name"] == "ResponseMalformed"
    assert C.callback(w3, for_bob, answer)[:4] == Web3.keccak(text=A._signature(next(
        i for i in A.guard_abi() if i.get("name") == "attestedCall")))[:4]
    # A contract that does not raise OffchainLookup at all, and one whose error names another sender.
    with pytest.raises(C.LookupFailed, match="reverted with|returned instead|refused"):
        C.read_lookup(w3, vault.address, vault.address, alice, data)
    with pytest.raises(ValueError, match="not OffchainLookup"):
        C.decode_offchain_lookup("0x08c379a0" + "00" * 64)


# ====================================================================== audit record
def write_run(root, run_id: str = "20261129-120000-abc123", *, status: str = "generated", contract: str = "DemoVault"):
    """The two files of an audit run a record is built from, written by hand."""
    run = root / run_id
    (run / "guard").mkdir(parents=True)
    spec = {"version": 2, "status": status, "reason": None if status == "generated" else "no value-moving function",
            "contract": {"name": contract, "file": f"src/{contract}.sol", "source_sha256": "00" * 32},
            "origin": {"run_id": run_id, "mode": "tools", "generated_at": "2026-11-29T12:00:00+00:00"}, "invariants": []}
    (run / "guard" / "guard-spec.json").write_text(json.dumps(spec, indent=2))
    (run / "report.json").write_text(json.dumps({"run_id": run_id, "target": f"{contract}.sol", "guard": spec}, indent=2))
    return run


def encode_type(types: dict, primary: str) -> str:
    """EIP-712 `encodeType`: the primary type, then every type it reaches, by name."""
    def reached(name: str, seen: set[str]) -> set[str]:
        for f in types[name]:
            base = f["type"].removesuffix("[]")
            if base in types and base not in seen:
                seen.add(base)
                reached(base, seen)
        return seen
    render = lambda name: f"{name}({','.join(f['type'] + ' ' + f['name'] for f in types[name])})"   # noqa: E731
    return render(primary) + "".join(render(n) for n in sorted(reached(primary, set())))


@pytest.fixture
def audited(fw, tmp_path):
    """A registry that trusts the sandbox auditor key, and an audit run to register."""
    gov = fw.dep.roles["governance"]
    auditor = AR.auditor_account(fw.url, fw.dep.chain_id)
    registry = AR.deploy_registry(fw.w3, fw.url, gov, [auditor.address])
    vault = fw.contract("GuardedVault")
    return SimpleNamespace(w3=fw.w3, url=fw.url, dep=fw.dep, gov=gov, auditor=auditor, registry=registry, vault=vault,
                           guard=D.guard(fw.w3, vault.address), run=write_run(tmp_path))


def test_typed_data_and_hashes_are_the_registrys_own(audited):
    a, w3, registry = audited, audited.w3, audited.registry
    assert a.auditor.address == K.dev_account(10).address == K.dev_account(AR.AUDITOR_DEV_INDEX).address
    assert a.auditor.address not in K.dev_roles().values()            # a key of its own, in no shared table

    types = AR.eip712_types()
    assert registry.functions.GUARDED_AUDIT_SUMMARY_TYPEHASH().call() == Web3.keccak(text=encode_type(types, "GuardedAuditSummary"))
    assert registry.functions.AUDIT_SUMMARY_TYPEHASH().call() == Web3.keccak(text=encode_type(types, "AuditSummary"))
    assert registry.functions.AUDITOR_TYPEHASH().call() == Web3.keccak(text=encode_type(types, "Auditor"))
    assert registry.functions.CONTRACT_TYPEHASH().call() == Web3.keccak(text=encode_type(types, "Contract"))
    assert (registry.functions.DOMAIN_NAME().call(), registry.functions.DOMAIN_VERSION().call()) == (
        AR.DOMAIN["name"], AR.DOMAIN["version"])

    draft = AR.build(a.run, w3, a.vault.address, ercs=[20, 4626], authors=["audit agent v1", "Ada Reviewer"],
                     audit_uri="ipfs://breachzero-demo/audit-1.json", auditor_uri="https://breachzero.example/auditors/agent")
    summary = draft.audit["summary"]
    assert summary["auditHash"] == Web3.keccak((a.run / "report.json").read_bytes())
    assert draft.audit["guardSpecHash"] == Web3.keccak((a.run / "guard" / "guard-spec.json").read_bytes())
    assert summary["auditedContract"] == {"chainId": (31337).to_bytes(32, "big"), "deployment": a.vault.address}
    assert summary["issuedAt"] == w3.eth.get_block("latest")["timestamp"] and summary["ercs"] == [20, 4626]
    # The configuration hash three ways: computed here from the ABI's types, by the registry, and
    # from the demo configuration the deployment was made with.
    on_chain = registry.functions.liveGuardConfigHash(a.vault.address).call()
    assert draft.audit["guardConfigHash"] == on_chain == AR.live_config_hash(w3, a.vault.address)
    assert on_chain == AR.guard_config_hash(a.dep.config, D.roles_struct(a.dep.roles))
    # The digest computed off-chain is the one the registry computes, and the signature recovers to the auditor.
    assert draft.digest == registry.functions.auditDigest(AR.audit_tuple(draft.audit)).call()
    signature = AR.sign(draft, a.auditor)
    assert len(signature) == 65 and signature[64] in (27, 28)
    assert Account._recover_hash(draft.digest, signature=signature[:64] + bytes([signature[64] - 27])) == a.auditor.address
    info = draft.to_json()
    assert info["audited_source_contract"] == "DemoVault" and info["digest"] == "0x" + draft.digest.hex()
    assert any("code" in line for line in info["does_not_cover"]) and len(info["covers"]) == 3


def test_record_matches_until_a_different_configuration_goes_through_the_timelock(audited):
    a, w3, registry, guard = audited, audited.w3, audited.registry, audited.guard
    bob = a.dep.roles["bob"]
    assert AR.status(w3, registry.address, a.vault.address)["reading"] == "No audit record is registered for this address."

    draft = AR.build(a.run, w3, a.vault.address)
    out = AR.register(w3, a.url, registry.address, draft, sender=bob)
    assert out["executed"] and out["index"] == 0 and out["trusted"] and out["proposed"] is None
    assert w3.eth.get_transaction_receipt(out["tx"])["from"] == bob          # anyone may submit
    assert registry.functions.auditCount(a.vault.address).call() == 1
    state = AR.status(w3, registry.address, a.vault.address)
    assert state["records"] == 1 and state["trusted"] and state["index"] == 0 and state["config_matches"] is True
    assert state["live_config_hash"] == state["audited_config_hash"] == "0x" + draft.audit["guardConfigHash"].hex()
    assert state["pending_config_hash"] is None and state["pending_matches"] is False
    record = state["record"]
    assert record["auditor_key"] == a.auditor.address and record["digest"] == out["digest"] == "0x" + draft.digest.hex()
    assert record["guard_spec_hash"] == "0x" + draft.audit["guardSpecHash"].hex()
    assert registry.functions.guardConfigMatches(a.vault.address).call() is True
    assert "is the one the current record was written for" in state["reading"] and "does not cover the contract's code" in state["reading"]

    # Governance schedules a looser limit. Nothing has changed yet, and the registry shows what is coming.
    config = D.config_dict(guard.functions.guardConfig().call())
    roles = D.roles_dict(guard.functions.guardRoles().call())
    changed = {**config, "attestThreshold": 2 * config["attestThreshold"]}
    args = (D.config_tuple(changed), D.roles_tuple(roles))
    D.send(w3, guard.functions.scheduleConfig(*args), a.gov)
    state = AR.status(w3, registry.address, a.vault.address)
    assert state["config_matches"] is True and state["pending_matches"] is False
    assert state["pending_config_hash"] == "0x" + AR.guard_config_hash(changed, roles).hex()
    assert "once it is applied this will no longer hold" in state["reading"]

    # Before the delay it cannot be applied; after it anyone can, and the record no longer matches.
    assert revert_name(w3, send_raw(w3, bob, guard.address, guard.encode_abi("applyConfig", list(args)))) == "ConfigNotReady"
    D.warp(w3, a.dep.config_delay)
    assert send_raw(w3, bob, guard.address, guard.encode_abi("applyConfig", list(args)))["status"] == 1
    assert D.config_dict(guard.functions.guardConfig().call())["attestThreshold"] == 10 * ETH
    state = AR.status(w3, registry.address, a.vault.address)
    assert state["config_matches"] is False and state["trusted"] and state["records"] == 1
    assert state["live_config_hash"] == "0x" + AR.guard_config_hash(changed, roles).hex() != state["audited_config_hash"]
    assert registry.functions.guardConfigMatches(a.vault.address).call() is False
    assert "NOT the one the current record was written for" in state["reading"]

    # A new audit of the new configuration is a second record, and it matches again.
    again = AR.register(w3, a.url, registry.address, AR.build(a.run, w3, a.vault.address), sender=bob)
    assert again["index"] == 1
    state = AR.status(w3, registry.address, a.vault.address)
    assert state["records"] == 2 and state["index"] == 1 and state["config_matches"] is True
    # A roles change alone breaks the match too: the record covers who may sign, not only the limits.
    roles["guardian"] = bob
    D.send(w3, guard.functions.scheduleConfig(D.config_tuple(changed), D.roles_tuple(roles)), a.gov)
    D.warp(w3, a.dep.config_delay)
    D.send(w3, guard.functions.applyConfig(D.config_tuple(changed), D.roles_tuple(roles)), bob)
    assert AR.status(w3, registry.address, a.vault.address)["config_matches"] is False


def test_what_cannot_be_registered_is_refused_by_name(audited, tmp_path):
    a, w3, registry = audited, audited.w3, audited.registry
    stranger = Account.create()
    draft = AR.build(a.run, w3, a.vault.address)
    with pytest.raises(AR.AuditRecordError, match="UnknownAuditor"):
        AR.register(w3, a.url, registry.address, draft, signer=stranger)
    assert registry.functions.auditCount(a.vault.address).call() == 0

    with pytest.raises(AR.AuditRecordError, match="has no audit report"):
        AR.build(tmp_path, w3, a.vault.address)
    (tmp_path / "report.json").write_text("{}")
    with pytest.raises(AR.AuditRecordError, match="has no guard spec"):
        AR.build(tmp_path, w3, a.vault.address)
    refused = write_run(tmp_path, "20261129-130000-def456", status="refused")
    with pytest.raises(AR.AuditRecordError, match="status 'refused'"):
        AR.build(refused, w3, a.vault.address)
    with pytest.raises(AR.AuditRecordError, match="does not answer guardConfig"):
        AR.build(a.run, w3, a.dep.contracts["OpenVault"])
    with pytest.raises(AR.AuditRecordError, match="has no code"):
        AR.build(a.run, w3, stranger.address)
    mixed = write_run(tmp_path, "20261129-140000-0a0b0c")
    (mixed / "report.json").write_text(json.dumps({"run_id": "another-run"}))
    with pytest.raises(AR.AuditRecordError, match="of run another-run"):
        AR.build(mixed, w3, a.vault.address)
    # A record that is not newer than the one registered is the registry's to refuse.
    first = AR.register(w3, a.url, registry.address, draft)
    assert first["index"] == 0
    with pytest.raises(AR.AuditRecordError, match="AuditNotNewer"):
        AR.register(w3, a.url, registry.address, draft)
    assert registry.functions.auditCount(a.vault.address).call() == 1


def test_off_the_sandbox_no_development_key_signs_and_nothing_is_sent(audited, monkeypatch):
    a, w3, registry = audited, audited.w3, audited.registry
    real = Account.create()
    with monkeypatch.context() as mp:
        mp.setattr(K, "is_sandbox", lambda rpc_url, chain_id: False)
        mp.delenv(AR.AUDITOR_ENV, raising=False)
        with pytest.raises(PolicyViolation, match=AR.AUDITOR_ENV):
            AR.auditor_account(a.url, 31337)
        mp.setenv(AR.AUDITOR_ENV, K.dev_account(AR.AUDITOR_DEV_INDEX).key.hex())
        with pytest.raises(PolicyViolation, match="development key"):
            AR.auditor_account(a.url, 31337)
        with pytest.raises(PolicyViolation, match="development key"):
            AR.register(w3, a.url, registry.address, AR.build(a.run, w3, a.vault.address), signer=K.dev_account(3))

        mp.setenv(AR.AUDITOR_ENV, real.key.hex())
        assert AR.auditor_account(a.url, 31337).address == real.address
        head = w3.eth.block_number
        out = AR.register(w3, a.url, registry.address, AR.build(a.run, w3, a.vault.address))
        assert out["executed"] is False and out["tx"] is None and out["auditor"] == real.address and out["trusted"] is False
        assert w3.eth.block_number == head and registry.functions.auditCount(a.vault.address).call() == 0
        proposed = out["proposed"]
        assert proposed["to"] == registry.address and proposed["signer"] == "anyone" and proposed["function"].startswith("register(")
    # The proposal is the exact call: once the registry's owner trusts the key, anyone can send it.
    D.send(w3, registry.functions.setAuditor(real.address, True), a.gov)
    assert send_raw(w3, a.dep.roles["bob"], proposed["to"], proposed["data"])["status"] == 1
    state = AR.status(w3, registry.address, a.vault.address)
    assert state["records"] == 1 and state["config_matches"] and state["record"]["auditor_key"] == real.address


# ====================================================================== CRE-delivered verdicts
@pytest.fixture
def cre(fw):
    """The demo vault with a `CREVerdictReceiver` behind the MOCK forwarder as its verdict signer,
    handed over through the guard's own timelock."""
    w3, dep = fw.w3, fw.dep
    gov, vault = dep.roles["governance"], fw.contract("GuardedVault")
    guard = D.guard(w3, vault.address)
    forwarder = CRE.deploy_mock_forwarder(w3, fw.url, gov)
    workflow = CRE.Workflow(owner=gov)
    receiver = CRE.deploy_receiver(w3, fw.url, gov, forwarder.address, workflow, [vault.address])
    config, roles = CRE.handover_arguments(w3, vault.address, receiver.address)
    D.send(w3, guard.functions.scheduleConfig(config, roles), gov)
    D.warp(w3, dep.config_delay)
    D.send(w3, guard.functions.applyConfig(config, roles), dep.roles["bob"])
    runner = CRE.CreVerdictRunner.from_deployment(dep, forwarder.address, receiver.address)
    return SimpleNamespace(w3=w3, url=fw.url, dep=dep, vault=vault, guard=guard, forwarder=forwarder, receiver=receiver,
                           workflow=workflow, runner=runner)


def request_hold(env, who: str, amount: int) -> int:
    before = env.guard.functions.holdCount().call()
    assert send_raw(env.w3, who, env.vault.address, env.vault.encode_abi("requestWithdraw", [amount]))["status"] == 1
    assert env.guard.functions.holdCount().call() == before + 1
    return before + 1


def test_report_format_is_what_the_receiver_decodes(cre):
    w3, receiver, vault = cre.w3, cre.receiver, cre.vault
    assert CRE.workflow_name(CRE.DEMO_WORKFLOW_NAME) == receiver.functions.encodeWorkflowName(CRE.DEMO_WORKFLOW_NAME).call()
    assert (receiver.functions.ACTION_APPROVE().call(), receiver.functions.ACTION_CANCEL().call()) == (
        CRE.ACTIONS["approve"], CRE.ACTIONS["cancel"])
    assert D.roles_dict(cre.guard.functions.guardRoles().call())["verdictSigner"] == receiver.address
    # The hand-over changed the one role and nothing else.
    assert D.config_dict(cre.guard.functions.guardConfig().call()) == cre.dep.config
    assert receiver.functions.FORWARDER().call() == cre.forwarder.address and receiver.functions.workflowPinned().call()
    # The delivery echoes the identity the receiver pins: read from the receiver, not configured twice.
    assert cre.runner.delivery.workflow == cre.workflow

    hold_id = request_hold(cre, cre.dep.roles["whale"], 30 * ETH)
    digest = receiver.functions.holdDigest(vault.address, hold_id).call()
    report = CRE.encode_report(31337, vault.address, hold_id, "cancel", "fresh_contract", digest, 1_900_000_000)
    assert len(report) == 224
    assert tuple(receiver.functions.decodeVerdict(report).call()) == (
        vault.address, hold_id, 2, A.scope_bytes("fresh_contract"), digest, 1_900_000_000)
    assert CRE.decode_report(report) == {"chainId": 31337, "guard": vault.address, "holdId": hold_id, "action": "cancel",
                                         "reason": "fresh_contract", "holdDigest": "0x" + digest.hex(),
                                         "validUntil": 1_900_000_000}
    # The receiver's digest is the guard's own (guard v2 has the view, and takes the digest with a verdict),
    # and the verdict service computes the same value off-chain.
    from breachzero.firewall.verdicts import hold_digest

    state = hold(cre.guard, hold_id)
    assert digest == cre.guard.functions.holdDigest(hold_id).call() == hold_digest(
        state["account"], state["amount"], state["requestedAt"], state["scope"])
    by_hand = {"verdict": "approve", "guard": vault.address, "hold_id": hold_id,
               "reasons": [{"code": "noted"}, {"code": "clean"}, {"code": "propose_only"}]}
    built = CRE.verdict_report(w3, receiver, by_hand)
    now = w3.eth.get_block("latest")["timestamp"]
    assert built["fields"] == {**CRE.decode_report(report), "action": "approve", "reason": "clean",
                               "validUntil": now + CRE.DEFAULT_VALIDITY}
    # A verdict written by hand names no hold beyond its id, and the report says where its digest is from.
    assert built["digest_of"] == CRE.DIGEST_OF_CURRENT and CRE.judged_digest(w3, by_hand) is None
    with pytest.raises(ValueError, match="only approve and cancel"):
        CRE.verdict_report(w3, receiver, {"verdict": "leave", "guard": vault.address, "hold_id": hold_id, "reasons": []})
    with pytest.raises(ValueError, match="propose-only"):
        CRE.CreVerdictRunner(VerdictService.from_deployment(cre.dep), cre.runner.delivery)


def test_an_approval_arrives_as_a_report_and_the_old_verdict_key_is_refused(cre):
    w3, vault, guard, whale = cre.w3, cre.vault, cre.guard, cre.dep.roles["whale"]
    with_key = VerdictService.from_deployment(cre.dep)         # still signs with the development verdict key
    hold_id = request_hold(cre, whale, 30 * ETH)

    [by_key] = with_key.poll()
    assert by_key["verdict"] == "approve" and by_key["executed"] is False and by_key["tx"] is None
    assert "NotVerdictSigner" in next(r["detail"] for r in by_key["reasons"] if r["code"] == "action_failed")
    assert hold(guard, hold_id)["status"] == HOLD_STATUS["pending"] and hold(guard, hold_id)["approved"] is False

    wallet = w3.eth.get_balance(whale)
    [verdict] = cre.runner.poll()
    delivery = verdict["delivery"]
    assert verdict["verdict"] == "approve" and verdict["executed"] is False        # the service itself sent nothing
    assert delivery["delivered"] and delivery["executed"] and delivery["rejected_with"] is None
    assert delivery["forwarder_kind"].startswith("MOCK") and "not Chainlink's contract" in delivery["forwarder_kind"]
    assert (delivery["action"], delivery["reason"], delivery["hold_id"], delivery["guard"]) == ("approve", "clean", hold_id, vault.address)
    # The report names the hold by the digest the service put into the call it proposed, and that call is
    # guard v2's approveHold(id, digest).
    assert verdict["proposed"]["function"] == "approveHold(uint256,bytes32)"
    assert delivery["hold_digest_of"] == CRE.DIGEST_OF_JUDGED
    assert delivery["hold_digest"] == verdict["proposed"]["args"][1] == "0x" + CRE.judged_digest(w3, verdict).hex()
    # On-chain: the forwarder called the receiver, the receiver the guard, and the hold was paid out.
    receipt = w3.eth.get_transaction_receipt(delivery["tx"])
    assert receipt["to"] == cre.forwarder.address and receipt["from"] == cre.dep.roles["verdictSigner"]
    [delivered] = cre.receiver.events.VerdictDelivered().process_receipt(receipt, errors=DISCARD)
    assert (delivered["args"]["guard"], delivered["args"]["holdId"], delivered["args"]["action"]) == (vault.address, hold_id, 1)
    assert [e["args"]["id"] for e in guard.events.HoldApproved().process_receipt(receipt, errors=DISCARD)] == [hold_id]
    state = hold(guard, hold_id)
    assert state["status"] == HOLD_STATUS["released"] and state["approved"] is True
    assert w3.eth.get_balance(whale) - wallet == net(30 * ETH)
    assert w3.eth.get_transaction_receipt(delivery["finalize_tx"])["status"] == 1
    assert cre.runner.poll() == [] and len(cre.runner.verdicts()) == 1 and len(cre.runner.delivery.deliveries()) == 1


def test_a_cancellation_arrives_as_a_report_and_credits_the_account_back(cre):
    w3, vault, guard, attacker = cre.w3, cre.vault, cre.guard, cre.dep.roles["attacker"]
    # A contract deployed a moment ago asks for a large hold: the verdict service's cancel case.
    caller = w3.eth.wait_for_transaction_receipt(
        w3.eth.send_transaction({"from": attacker, "data": forwarder_init(vault.address)}))["contractAddress"]
    assert send_raw(w3, attacker, caller, vault.encode_abi("deposit"), 30 * ETH, gas=500_000)["status"] == 1
    assert send_raw(w3, attacker, caller, vault.encode_abi("requestWithdraw", [30 * ETH]), gas=500_000)["status"] == 1
    assert vault.functions.balanceOf(caller).call() == 0 and guard.functions.pendingHoldTotal().call() == 30 * ETH

    [verdict] = cre.runner.poll()
    delivery = verdict["delivery"]
    assert verdict["verdict"] == "cancel" and delivery["delivered"] and delivery["finalize_tx"] is None
    assert (delivery["action"], delivery["reason"]) == ("cancel", "fresh_contract")
    receipt = w3.eth.get_transaction_receipt(delivery["tx"])
    [cancelled] = guard.events.HoldCancelled().process_receipt(receipt, errors=DISCARD)
    assert cancelled["args"]["id"] == 1 and cancelled["args"]["reason"] == A.scope_bytes("fresh_contract")
    assert hold(guard, 1)["status"] == HOLD_STATUS["cancelled"]
    assert vault.functions.balanceOf(caller).call() == 30 * ETH and w3.eth.get_balance(caller) == 0
    assert guard.functions.pendingHoldTotal().call() == 0
    # The guard's own rules still show through a report: the next hold is forced and cannot be cancelled.
    assert send_raw(w3, attacker, caller, vault.encode_abi("requestWithdraw", [30 * ETH]), gas=500_000)["status"] == 1
    assert hold(guard, 2)["forced"] is True
    digest = cre.receiver.functions.holdDigest(vault.address, 2).call()
    now = w3.eth.get_block("latest")["timestamp"]
    again = cre.runner.delivery.deliver_report(CRE.encode_report(31337, vault.address, 2, "cancel", "again", digest, now + 600))
    assert again["delivered"] is False and again["rejected_with"]["name"] == "HoldNotCancellable"
    assert hold(guard, 2)["status"] == HOLD_STATUS["pending"]


def test_a_verdict_given_for_one_hold_is_not_delivered_for_another_id(cre):
    """What the digest is for. Hold ids are a counter, so after a chain reorganisation an id can belong to
    another hold. A reorganisation cannot be staged here, so the id is moved instead: the verdict the service
    gave for hold 1, pointed at hold 2. The report must carry the digest of the hold that was JUDGED; a report
    built from whatever is stored under the id at delivery time would be accepted and release the wrong hold."""
    w3, guard, whale, alice = cre.w3, cre.guard, cre.dep.roles["whale"], cre.dep.roles["alice"]
    judged = request_hold(cre, whale, 30 * ETH)
    monkey = pytest.MonkeyPatch()
    monkey.setattr(cre.runner.delivery, "deliver", lambda verdict: None)      # judge now, deliver below
    try:
        [verdict] = cre.runner.poll()
    finally:
        monkey.undo()
    assert verdict["verdict"] == "approve" and verdict["hold_id"] == judged
    other = request_hold(cre, alice, 10 * ETH)
    digest = CRE.judged_digest(w3, verdict)
    assert digest == guard.functions.holdDigest(judged).call() != guard.functions.holdDigest(other).call()

    moved = {**verdict, "hold_id": other, "proposed": {**verdict["proposed"], "data": guard.encode_abi(
        "approveHold", [other, digest])}}
    wrong = cre.runner.delivery.deliver(moved)
    assert wrong["hold_digest"] == "0x" + digest.hex() and wrong["hold_digest_of"] == CRE.DIGEST_OF_JUDGED
    assert wrong["delivered"] is False and wrong["rejected_with"]["name"] == "HoldMismatch"
    assert hold(guard, other)["status"] == HOLD_STATUS["pending"] and hold(guard, other)["approved"] is False
    # A verdict whose proposed call is for another hold than the verdict names is not turned into a report at all.
    with pytest.raises(ValueError, match="for hold"):
        CRE.verdict_report(w3, cre.receiver, {**verdict, "hold_id": other})
    # The guard itself refuses the same thing when its verdict signer calls it directly. The receiver is that
    # signer here, so the call is simulated with the receiver as its sender.
    refused = w3.provider.make_request("eth_call", [{"from": cre.receiver.address, "to": guard.address,
                                                     "data": guard.encode_abi("approveHold", [other, digest])}, "latest"])
    assert A.decode_error(refused["error"]["data"])["name"] == "HoldMismatch"
    # The verdict as it was given is delivered for the hold it was given for.
    right = cre.runner.delivery.deliver(verdict)
    assert right["delivered"] and hold(guard, judged)["status"] == HOLD_STATUS["released"]
    assert hold(guard, other)["status"] == HOLD_STATUS["pending"]


def test_a_scheduled_handover_that_was_left_too_long_has_expired(fw):
    """Guard v2 applies a scheduled change from its eta and for 14 days after. `cre setup` asks this before it
    tries to apply a hand-over somebody scheduled earlier, and the audit record's reading says it too."""
    w3, dep = fw.w3, fw.dep
    gov, vault = dep.roles["governance"], fw.contract("GuardedVault")
    guard = D.guard(w3, vault.address)
    forwarder = CRE.deploy_mock_forwarder(w3, fw.url, gov)
    receiver = CRE.deploy_receiver(w3, fw.url, gov, forwarder.address, CRE.Workflow(owner=gov), [vault.address])
    config, roles = CRE.handover_arguments(w3, vault.address, receiver.address)
    assert AR.scheduled_change(w3, vault.address) == {"hash": None, "eta": None, "expires_at": None, "expired": False}
    scheduled = D.send(w3, guard.functions.scheduleConfig(config, roles), gov)
    eta = w3.eth.get_block(scheduled["blockNumber"])["timestamp"] + dep.config_delay
    D.warp(w3, dep.config_delay + AR.CONFIG_GRACE - 60)
    assert AR.scheduled_change(w3, vault.address) == {                             # the last minute it can be applied in
        "hash": "0x" + AR.guard_config_hash(config, roles).hex(), "eta": eta, "expires_at": eta + 14 * 86_400, "expired": False}
    D.warp(w3, 120)
    assert AR.scheduled_change(w3, vault.address)["expired"] is True
    late = send_raw(w3, dep.roles["bob"], guard.address, guard.encode_abi("applyConfig", [config, roles]))
    assert revert_name(w3, late) == "ConfigExpired"
    assert A.decode_error(trace_of(w3, late)["output"])["args"] == {"expiredAt": eta + AR.CONFIG_GRACE}
    # A registry that still reports the pending change is read with that in mind.
    registry = AR.deploy_registry(w3, fw.url, gov, [AR.auditor_account(fw.url, dep.chain_id).address])
    assert AR.status(w3, registry.address, vault.address)["pending_expired"] is True
    for matches in (True, False):
        told = AR.reading({"records": 1, "trusted": True, "config_matches": matches, "pending_matches": False,
                           "pending_config_hash": "0x01", "pending_expired": True})
        assert "has expired and cannot be applied unless it is scheduled again" in told
    # Scheduling again replaces it and restarts the delay.
    D.send(w3, guard.functions.scheduleConfig(config, roles), gov)
    assert AR.scheduled_change(w3, vault.address)["expired"] is False
    D.warp(w3, dep.config_delay)
    D.send(w3, guard.functions.applyConfig(config, roles), dep.roles["bob"])
    assert D.roles_dict(guard.functions.guardRoles().call())["verdictSigner"] == receiver.address


def test_reports_the_receiver_rejects_change_nothing(cre):
    w3, vault, guard, receiver, delivery = cre.w3, cre.vault, cre.guard, cre.receiver, cre.runner.delivery
    alice, attacker = cre.dep.roles["alice"], cre.dep.roles["attacker"]
    first = request_hold(cre, cre.dep.roles["bob"], 6 * ETH)
    hold_id = request_hold(cre, alice, 10 * ETH)
    digest = receiver.functions.holdDigest(vault.address, hold_id).call()
    other = receiver.functions.holdDigest(vault.address, first).call()
    now = w3.eth.get_block("latest")["timestamp"]
    good = CRE.encode_report(31337, vault.address, hold_id, "approve", "clean", digest, now + 600)

    cases = [
        ("WorkflowNotAllowed", good, CRE.Workflow(owner=attacker)),
        ("WorkflowNotAllowed", good, CRE.Workflow(owner=cre.workflow.owner, name=CRE.workflow_name("another_workflow"))),
        ("VerdictExpired", CRE.encode_report(31337, vault.address, hold_id, "approve", "clean", digest, now - 1), None),
        ("HoldMismatch", CRE.encode_report(31337, vault.address, hold_id, "approve", "clean", other, now + 600), None),
        ("WrongChain", CRE.encode_report(1, vault.address, hold_id, "approve", "clean", digest, now + 600), None),
        ("GuardNotServed", CRE.encode_report(31337, cre.dep.contracts["GuardedLender"], hold_id, "approve", "clean",
                                             digest, now + 600), None),
        ("UnknownAction", CRE.encode_report(31337, vault.address, hold_id, 3, "clean", digest, now + 600), None),
        ("ReportMalformed", good[:-1], None),
    ]
    for wanted, report, workflow in cases:
        out = delivery.deliver_report(report, workflow=workflow)
        assert out["executed"] and out["delivered"] is False and out["rejected_with"]["name"] == wanted, wanted
        assert w3.eth.get_transaction_receipt(out["tx"])["status"] == 1      # the forwarder swallows it, as Chainlink's does
        state = hold(guard, hold_id)
        assert state["status"] == HOLD_STATUS["pending"] and state["approved"] is False, wanted
    # Only the forwarder may call the receiver, and the old key may not call the guard.
    metadata = cre.forwarder.functions.metadataOf(cre.workflow.as_tuple(), b"\x00\x00").call()
    direct = send_raw(w3, attacker, receiver.address, receiver.encode_abi("onReport", [metadata, good]))
    assert revert_name(w3, direct) == "NotForwarder"
    assert hold(guard, hold_id)["approved"] is False

    # The very report that was refused under another workflow identity is accepted under the pinned one.
    accepted = delivery.deliver_report(good, finalize=True)
    assert accepted["delivered"] and hold(guard, hold_id)["status"] == HOLD_STATUS["released"]
    assert [d["delivered"] for d in delivery.deliveries(1)] == [True] and len(delivery.deliveries(50)) == len(cases) + 1
    # Delivered once: the same report again fails at the guard, which decides a hold only once.
    replay = delivery.deliver_report(good)
    assert replay["delivered"] is False and replay["rejected_with"]["name"] == "HoldNotPending"


def test_off_the_sandbox_a_delivery_only_proposes(cre, monkeypatch):
    hold_id = request_hold(cre, cre.dep.roles["whale"], 30 * ETH)
    monkeypatch.setattr(K, "is_sandbox", lambda rpc_url, chain_id: False)
    head = cre.w3.eth.block_number
    [verdict] = cre.runner.poll()
    delivery = verdict["delivery"]
    assert verdict["verdict"] == "approve" and delivery["executed"] is False and delivery["delivered"] is False
    assert delivery["tx"] is None and delivery["transmitter"] is None
    assert delivery["proposed"]["report"] == delivery["report"] and "nothing was sent" in delivery["proposed"]["note"]
    assert CRE.decode_report(delivery["report"])["holdId"] == hold_id
    assert cre.w3.eth.block_number == head and hold(cre.guard, hold_id)["approved"] is False


# ====================================================================== proxy retrofit
@pytest.fixture
def retro(fw):
    """The test helper vault behind a proxy, funded, with the demo's attack contract as a member."""
    w3, roles = fw.w3, fw.dep.roles
    r, receipts = RF.deploy_vault(w3, fw.url, roles)
    assert len(receipts) == 5 and all(x["status"] == 1 for x in receipts)
    thief = create(w3, "ReentrancyAttacker", roles["attacker"], r.proxy)
    assert send_raw(w3, roles["attacker"], thief.address, thief.encode_abi("prime"), 20 * ETH)["status"] == 1
    members = [roles["whale"], roles["alice"], roles["bob"], thief.address]
    return SimpleNamespace(w3=w3, url=fw.url, roles=roles, r=r, thief=thief, members=members)


def test_retrofit_blocks_the_exploit_and_leaves_everything_else_as_it_was(retro):
    w3, r, roles, thief = retro.w3, retro.r, retro.roles, retro.thief
    alice, bob, whale, attacker, treasury = (roles[x] for x in ("alice", "bob", "whale", "attacker", "spare"))
    vault = r.vault
    assert r.implementation() == r.logic and not r.installed()
    before = r.state(retro.members)
    assert before["eth_wei"] == str(220 * ETH) and before["owner"] == roles["governance"] and before["fee_recipient"] == treasury
    assert before["balances_wei"][whale] == str(150 * ETH) and before["balances_wei"][thief.address] == str(20 * ETH)

    # Before: the exploit works. Shown on a snapshot, so the retrofit meets the vault as it was.
    snapshot = w3.provider.make_request("evm_snapshot", [])["result"]
    attack = send_raw(w3, attacker, thief.address, thief.encode_abi("attack"), gas=8_000_000)
    assert attack["status"] == 1 and w3.eth.get_balance(r.proxy) == 0 and w3.eth.get_balance(thief.address) == net(220 * ETH)
    assert RF.external_reentry(trace_of(w3, attack), r.proxy) is True        # another contract called back in
    assert w3.provider.make_request("evm_revert", [snapshot])["result"] is True
    assert r.state(retro.members) == before

    # The retrofit: three transactions, the last one the upgrade with its initialisation.
    receipts = RF.install(r)
    assert len(receipts) == 3 and receipts[-1]["from"] == roles["governance"] and receipts[-1]["to"] == r.proxy
    D.mine(w3)
    assert r.installed() and r.implementation() == r.firewall and r.fw.functions.firewallLogic().call() == r.logic
    assert r.state(retro.members) == before                                  # slots, balances and ETH: untouched
    policies, policy_hash = r.fw.functions.firewallPolicies().call()
    assert [bytes(p[0]) for p in policies[0]] == sorted(Web3.keccak(text=sig)[:4] for sig in RF.POLICIES)
    assert policies[1] == r.module and policy_hash != bytes(32)
    config = D.config_dict(r.guard.functions.guardConfig().call())
    assert config["holdThreshold"] == RF.HOLD_OFF and config["attestThreshold"] == 5 * ETH     # no hold path
    assert D.roles_dict(r.guard.functions.guardRoles().call())["governance"] == roles["governance"]
    assert {A.scope_name(s) for s in r.guard.functions.guardScopes().call()} == {"withdrawals", "deposits", "admin"}
    # It is guard v2 behind the proxy: its configuration has a ceiling and no cancel memory, the firewall
    # reserves 45 selectors, and plain ETH is served by its payable fallback (the ABI has no receive entry).
    assert r.guard.functions.guardVersion().call() == "2"
    assert config["capCeiling"] == 0 and config["capFloor"] == 10 * ETH and "cancelMemory" not in config
    assert len(r.fw.functions.firewallSelectors().call()) == 45
    assert not any(i["type"] == "receive" for i in A.abi(RF.FIREWALL)) and any(i["type"] == "fallback" for i in A.abi(RF.FIREWALL))
    # The vault was funded before the retrofit, so the first outflow window will open on the funded vault and
    # the caps are percentages from the start: 20%, 25% and 50% of 220 ETH. (A contract that is deployed with
    # the guard opens its first window empty, and until that window ends its caps are the floor.)
    per_tx, per_block, per_window = r.guard.functions.capUsage().call()
    assert (per_tx[1], per_block[1], per_window[1]) == (44 * ETH, 55 * ETH, 110 * ETH)

    # After: the same exploit reverts with the guard's named error and moves nothing.
    blocked = send_raw(w3, attacker, thief.address, thief.encode_abi("attack"), gas=8_000_000)
    assert revert_name(w3, blocked) == "GuardReentrancy" and r.state(retro.members) == before

    # Ordinary traffic and a view. msg.sender reaches the logic, the fee is the vault's own.
    assert send_raw(w3, alice, r.proxy, vault.encode_abi("deposit"), ETH)["status"] == 1
    wallet, fees = w3.eth.get_balance(alice), w3.eth.get_balance(treasury)
    out = send_raw(w3, alice, r.proxy, vault.encode_abi("withdraw", [2 * ETH]))
    assert out["status"] == 1 and vault.functions.balanceOf(alice).call() == 29 * ETH
    assert w3.eth.get_balance(alice) - wallet + out["gasUsed"] * out["effectiveGasPrice"] == net(2 * ETH)
    assert w3.eth.get_balance(treasury) - fees == 2 * ETH - net(2 * ETH)
    assert [Web3.to_hex(log["topics"][0]) for log in out["logs"]] == [Web3.to_hex(Web3.keccak(text="Withdrawn(address,uint256,uint256)"))]
    assert vault.functions.whoAmI().call({"from": bob}) == [bob, r.proxy] and vault.functions.version().call() == "v1"
    assert r.fw.functions.firewallPolicyOf(Web3.keccak(text="balanceOf(address)")[:4]).call()[0] == 0
    # Alice's deposit opened the window on the 220 ETH that were there before it, and of her 2 ETH out only
    # the one she had not just put in is counted against the caps.
    per_tx, per_block, per_window = r.guard.functions.capUsage().call()
    assert (per_window[0], per_window[1], per_tx[1]) == (1 * ETH, 110 * ETH, 44 * ETH)
    # The attestation threshold applies through the proxy.
    assert revert_name(w3, send_raw(w3, whale, r.proxy, vault.encode_abi("withdraw", [6 * ETH]))) == "AttestationRequired"
    # The invariant module: the rebate that is never booked would leave the vault short.
    rebate = send_raw(w3, bob, r.proxy, vault.encode_abi("claimLoyaltyRebate"))
    assert revert_name(w3, rebate) == "InvariantViolated"
    assert A.decode_error(trace_of(w3, rebate)["output"])["args"] == {"id": "solvency"}
    assert w3.eth.get_balance(r.proxy) == 219 * ETH
    # So does the same-block rule, from the attestation threshold up: bob's 2 ETH in and 1 ETH out in one
    # block go through, the whale's 6 ETH in and 1 ETH out do not.
    put = lambda who, amount: {"from": who, "to": r.proxy, "data": vault.encode_abi("deposit"), "value": amount}   # noqa: E731
    take = lambda who, amount: {"from": who, "to": r.proxy, "data": vault.encode_abi("withdraw", [amount])}        # noqa: E731
    small = one_block(w3, [put(bob, 2 * ETH), take(bob, 1 * ETH)])
    assert [x["status"] for x in small] == [1, 1]
    large = one_block(w3, [put(whale, 6 * ETH), take(whale, 1 * ETH)])
    assert large[0]["status"] == 1 and revert_name(w3, large[1]) == "SameBlockRoundTrip"
    assert send_raw(w3, whale, r.proxy, vault.encode_abi("withdraw", [1 * ETH]))["status"] == 1      # a block later

    # Uninstall: one transaction of governance, no delay, and the original is back, defects included.
    assert revert_name(w3, send_raw(w3, attacker, r.proxy, r.fw.encode_abi("firewallUninstall", [r.logic]))) == "NotGovernance"
    balances = r.state(retro.members)["balances_wei"]
    assert RF.uninstall(r)["status"] == 1
    assert r.implementation() == r.logic and not r.installed() and r.state(retro.members)["balances_wei"] == balances
    with pytest.raises(Exception):
        r.guard.functions.guardVersion().call()
    assert send_raw(w3, bob, r.proxy, vault.encode_abi("claimLoyaltyRebate"))["status"] == 1
    assert send_raw(w3, whale, r.proxy, vault.encode_abi("withdraw", [6 * ETH]))["status"] == 1     # no attestation asked
    assert send_raw(w3, attacker, thief.address, thief.encode_abi("attack"), gas=8_000_000)["status"] == 1
    assert w3.eth.get_balance(r.proxy) < 20 * ETH                                                  # drained again


def test_screener_serves_the_retrofitted_proxy_and_still_declines_a_real_reentry(retro):
    w3, r, roles, thief = retro.w3, retro.r, retro.roles, retro.thief
    whale, attacker = roles["whale"], roles["attacker"]
    RF.install(r)
    D.mine(w3)
    data = r.vault.encode_abi("withdraw", [6 * ETH])

    # Behind a proxy `attestedCall` makes the proxy call itself through its implementation. The
    # monitor's re-entrancy detector must not read that as a re-entry, or the screener would
    # decline every attested call on a retrofitted proxy.
    screener = RF.screener_for(r)
    assert type(screener) is Screener
    assert screener.status()["guards"][0]["address"] == r.proxy and roles["governance"].lower() in screener.status()["guards"][0]["trusted_admins"]
    decision = screener.screen(r.proxy, whale, data)
    assert decision.approved and decision.reasons == [] and decision.attestation["target"] == r.proxy
    assert decision.simulation.outflow_wei == str(6 * ETH)
    wallet = w3.eth.get_balance(whale)
    receipt = send_raw(w3, whale, r.proxy, decision.attested_calldata)
    assert receipt["status"] == 1 and r.vault.functions.balanceOf(whale).call() == 144 * ETH
    assert w3.eth.get_balance(whale) - wallet + receipt["gasUsed"] * receipt["effectiveGasPrice"] == net(6 * ETH)
    assert RF.external_reentry(trace_of(w3, receipt), r.proxy) is False     # the proxy calling itself is not a re-entry
    # An attestation for the logic address is for the wrong target: the guard lives at the proxy.
    block = w3.eth.get_block("latest")
    att = Attestation.for_call(whale, r.logic, data, 0, nonce=9, deadline=block["timestamp"] + 60, max_block=block["number"] + 5)
    wrong = r.guard.encode_abi("attestedCall", [att.as_tuple(), sign(att, 31337, K.dev_account("attester")), data])
    assert revert_name(w3, send_raw(w3, whale, r.proxy, wrong)) == "AttestationWrongTarget"

    # What the screener still refuses on the proxy: the attack contract, a stranger's administrative
    # call (the module's post-condition), and a privileged call needs its attestation.
    drain = screener.screen(r.proxy, thief.address, r.vault.encode_abi("withdraw", [20 * ETH]))
    assert not drain.approved and drain.simulation.revert["name"] == "GuardReentrancy"
    hijack = screener.screen(r.proxy, attacker, r.vault.encode_abi("setFeeRecipient", [attacker]))
    assert [x.code for x in hijack.reasons] == ["privileged_untrusted_caller", "simulation_reverted"]
    assert hijack.simulation.revert == {"name": "InvariantViolated", "signature": "InvariantViolated(bytes32)",
                                        "args": {"id": "admin-auth"}}
    fee = r.vault.encode_abi("setFee", [100])
    assert revert_name(w3, send_raw(w3, roles["governance"], r.proxy, fee)) == "AttestationRequired"
    allowed = screener.screen(r.proxy, roles["governance"], fee)
    assert allowed.approved and send_raw(w3, roles["governance"], r.proxy, allowed.attested_calldata)["status"] == 1
    assert r.vault.functions.feeBps().call() == 100


def test_external_reentry_tells_a_self_call_from_a_call_back():
    v, impl, other = ("0x" + c * 40 for c in "abc")
    frame = lambda kind, frm, to, calls=(): {"type": kind, "from": frm, "to": to, "calls": list(calls)}   # noqa: E731
    # proxy -> implementation -> proxy (its own delegatecall) -> implementation -> a payout
    own = frame("CALL", other, v, [frame("DELEGATECALL", v, impl, [frame("DELEGATECALL", v, v, [
        frame("DELEGATECALL", v, impl, [frame("CALL", v, other)])])])])
    assert RF.external_reentry(own, v) is False
    # ... and the recipient of that payout calling back in.
    back = frame("CALL", other, v, [frame("DELEGATECALL", v, impl, [frame("CALL", v, other, [frame("CALL", other, v)])])])
    assert RF.external_reentry(back, v) is True
    reading = frame("CALL", other, v, [frame("CALL", v, other, [frame("STATICCALL", other, v)])])
    assert RF.external_reentry(reading, v) is False
    assert RF.external_reentry(None, v) is False and RF.external_reentry(frame("CALL", other, v), v) is False


def test_retrofit_states_its_limits_and_names_its_test_helpers():
    text = " ".join(RF.LIMITS)
    assert "No hold path" in text and "no delay" in text and "Only selectors with a policy" in text
    assert set(RF.TEST_HELPERS) == {RF.LOGIC, RF.MODULE} and all("test helper" in v for v in RF.TEST_HELPERS.values())
    assert RF.retrofit_config({"txCapBps": 1})["holdThreshold"] == 2 ** 128 - 1
    policies, module = RF.policy_set(None)
    assert module == "0x" + "00" * 20 and [p[0] for p in policies] == sorted(p[0] for p in policies) and len(policies) == 5
    assert {p[1] for p in policies} == {1, 2}


# ====================================================================== the whole run
def _require_sandbox() -> None:
    from breachzero.tools.base import which

    if which("anvil") is None or which("forge") is None:
        pytest.skip("Foundry (anvil and forge) is not installed")
    if not A.available() or X.missing_artifacts():
        pytest.skip("firewall contracts are not built; run `forge build` in contracts/")


@pytest.fixture(scope="module")
def run(tmp_path_factory):
    """Every later-phase piece, once, flat out, with the terminal rendering captured next to the events."""
    _require_sandbox()
    out = tmp_path_factory.mktemp("firewall-extras")
    seen: list[tuple[str, dict]] = []
    screen = io.StringIO()
    render = X.console_sink(Console(file=screen, width=200, force_terminal=False, color_system=None))

    def sink(kind: str, data: dict) -> None:
        seen.append((kind, data))
        render(kind, data)

    with events.capture(sink):
        result = X.run_extras(out, pace_s=0)
    return SimpleNamespace(result=result, events=seen, dir=out, text=screen.getvalue(),
                           facts=lambda sid: result.step(sid).facts)


def test_every_step_of_the_run_behaved_as_described(run):
    result = run.result
    assert [s.id for s in result.steps] == STEP_IDS
    failed = [(s.id, s.title, s.observed) for s in result.steps if not s.ok]
    assert failed == [] and result.ok is True and result.stopped is False
    assert all(s.expected and s.observed and s.expected != s.observed for s in result.steps)
    pieces = result.summary["pieces"]
    assert [p["id"] for p in pieces] == ["ccip", "audit_record", "cre", "retrofit", "quorum", "history", "phylax"]
    assert all(p["shown"] for p in pieces) and sorted(i for p in pieces for i in p["steps"]) == sorted(STEP_IDS)
    saved = json.loads((run.dir / "result.json").read_text())
    assert saved["ok"] is True and [s["id"] for s in saved["steps"]] == STEP_IDS
    json.dumps(result.to_json())                                             # plain data all the way down


def test_the_run_says_what_was_a_mock_and_never_that_anything_is_secure(run):
    summary = run.result.summary
    mocks = {m["what"]: m for m in summary["mocks"]}
    assert "verifies no signature" in mocks["MockKeystoneForwarder"]["note"]
    assert "No Chainlink forwarder" in mocks["MockKeystoneForwarder"]["note"]
    assert "deliberate defects" in mocks["RetrofitVaultLogic and RetrofitVaultInvariants"]["note"]
    assert "stand-in" in mocks["The audit run"]["note"] and "index 10" in mocks["The auditor key"]["note"]
    limits = " ".join(summary["limits"])
    for needle in ("the forwarder is a mock", "does not cover the contract's code", "No hold path", "no delay",
                   "Only selectors with a policy", "not a false-positive rate", "not compiled against credible-std",
                   "The chain was rewound once"):
        assert needle in limits, needle
    # Every delivery of act 3 carries the label, and the act's own text says it too.
    assert run.facts("3.1")["forwarder_kind"].startswith("MOCK") and run.facts("3.2")["forwarder_kind"].startswith("MOCK")
    assert "THE FORWARDER IS A MOCK" in next(d["summary"] for k, d in run.events if k == "drill.act" and d["act"] == 3)
    assert "test helper" in next(d["summary"] for k, d in run.events if k == "drill.act" and d["act"] == 4)
    spoken = " ".join([summary["wording"], *limits.split(), *(s.expected + " " + s.observed for s in run.result.steps),
                       *(m["note"] for m in summary["mocks"]), run.text]).lower()
    assert "secure" not in spoken and "—" not in spoken and "safe" not in re.findall(r"[a-z]+", spoken)
    assert "not a statement that any contract has no defects" in summary["wording"]


def test_ccip_read_in_the_run(run):
    one, two, three, four = (run.facts(f"1.{n}") for n in range(1, 5))
    assert one["direct_error"] == "AttestationRequired" and len(one["urls"]) == 2 and one["request"]["chain_id"] == 31337
    assert (two["method"], two["http_status"], two["served_via"], two["status"]) == ("GET", 200, "GET", "mined")
    assert int(two["received_wei"]) == net(6 * ETH) and int(two["vault_delta_wei"]) == -6 * ETH
    assert three["served_via"] == "POST" and three["status"] == "mined" and int(three["received_wei"]) == net(6 * ETH)
    assert three["as_installed"].startswith("MultipleFailedRequests") and three["enabled_by_default"] is True
    assert (four["http_status"], four["route"], four["bad_request_status"], four["foreign_sender_status"]) == (403, "hold", 400, 404)
    assert "hold_required" in four["codes"] and four["vault_delta_wei"] == "0"
    assert four["screener_decisions"] == {"approve": 2, "decline": 1}
    # The gateway of the run is gone.
    assert not port_open(two["url"].split("/api/")[0])


def test_audit_record_in_the_run(run):
    one, two, three, four = (run.facts(f"2.{n}") for n in range(1, 5))
    assert one["index"] == 0 and one["trusted"] and one["auditor_key"] == K.dev_account(AR.AUDITOR_DEV_INDEX).address
    assert one["spec_is_of"] == "CommunityVault" and one["registered_for"] == "GuardedVault" and one["report_is_stand_in"]
    assert "not the contract at this address" in run.result.step("2.1").observed
    assert two["config_matches"] is True and two["live_config_hash"] == two["audited_config_hash"] == two["computed_here"]
    assert three["config_matches"] is True and three["pending_matches"] is False
    assert three["pending_config_hash"] == three["expected_pending_hash"] != two["live_config_hash"]
    assert four["config_matches"] is False and four["trusted"] is True and four["records"] == 1
    assert four["live_config_hash"] == three["pending_config_hash"] and four["attest_threshold_wei"] == str(10 * ETH)
    report = json.loads((run.dir / "audit-run" / "report.json").read_text())
    assert report["stand_in"] is True and "No audit ran" in report["note"]


def test_cre_delivery_in_the_run(run):
    one, two, three, four = (run.facts(f"3.{n}") for n in range(1, 5))
    assert one["verdict_signer"] == one["receiver"] != one["former_key"] and one["workflow_pinned"] and one["serves_guard"]
    assert two["key_verdict"] == "approve" and two["key_executed"] is False and "NotVerdictSigner" in two["key_refusal"]
    assert two["approved_after_key"] is False and two["service_sent_nothing"] is True and two["delivered"] is True
    assert two["report_hold_digest"] == two["guard_hold_digest"] and two["report_hold_digest_of"] == CRE.DIGEST_OF_JUDGED
    assert CRE.decode_report(two["report"])["holdDigest"] == two["guard_hold_digest"]
    assert (two["report_action"], two["hold_status"]) == ("approve", "released") and int(two["received_wei"]) == net(30 * ETH)
    assert (three["verdict"], three["report_action"], three["report_reason"], three["hold_status"]) == (
        "cancel", "cancel", "fresh_contract", "cancelled")
    assert three["credited_back_wei"] == str(30 * ETH) and three["paid_out_wei"] == "0"
    assert [(r["rejected_with"], r["delivered"], r["hold_status"]) for r in four["rejected"]] == [
        ("WorkflowNotAllowed", False, "pending"), ("VerdictExpired", False, "pending"), ("HoldMismatch", False, "pending")]
    assert four["direct_error"] == "NotForwarder" and four["hold_status"] == "released" and int(four["received_wei"]) == net(10 * ETH)
    deliveries = [d["delivery"] for k, d in run.events if k == "firewall.cre"]
    assert [d["delivered"] for d in deliveries] == [True, True, False, False, False, True]
    assert all(d["forwarder_kind"].startswith("MOCK") for d in deliveries)
    # The three reports the service's verdicts became name the hold the service judged; the three written by
    # hand in step 3.4 carry whatever digest they were given.
    assert [d["hold_digest_of"] for d in deliveries] == [CRE.DIGEST_OF_JUDGED] * 2 + [None] * 3 + [CRE.DIGEST_OF_JUDGED]
    # The verdict key sent the forwarder transactions and never a verdict of its own.
    routed = [t for k, t in run.events if k == "firewall.tx" and (t["call"] or "").startswith("MockKeystoneForwarder.route")]
    assert len(routed) == 6 and {t["actor"] for t in routed} == {"report transmitter"} and all(t["status"] == "mined" for t in routed)


def test_retrofit_in_the_run(run):
    f = {n: run.facts(f"4.{n}") for n in range(1, 8)}
    assert f[1]["status"] == "mined" and int(f[1]["lost_wei"]) == 180 * ETH and f[1]["rewound"] and f[1]["state_restored"]
    assert f[1]["implementation_is_logic"] is True
    assert f[2]["implementation"] == f[2]["firewall"] and f[2]["firewall_logic"] == f[2]["logic"] and f[2]["state_unchanged"]
    assert f[2]["policies"] == 5 and f[2]["hold_path"] is False and f[2]["eth_wei"] == str(219 * ETH)
    assert f[2]["guard_version"] == "2"
    assert (f[3]["status"], f[3]["error"], f[3]["proxy_delta_wei"]) == ("reverted", "GuardReentrancy", "0")
    assert f[4]["same_payout"] and f[4]["same_fee"] and f[4]["same_events"] and f[4]["view_policy_mode"] == 0
    assert f[4]["view_self"] == f[2]["implementation"] or f[4]["view_self"] != f[2]["firewall"]   # the logic runs as the proxy
    assert f[4]["gas_after"] > f[4]["gas_before"]                                # the guard is not free, and the run says so
    assert f[5]["direct_error"] == "AttestationRequired" and f[5]["target"] == f[5]["proxy"] and f[5]["status"] == "mined"
    assert int(f[5]["received_wei"]) == net(6 * ETH)
    assert (f[6]["error"], f[6]["invariant"], f[6]["proxy_delta_wei"]) == ("InvariantViolated", "solvency", "0")
    assert f[7]["implementation"] == f[7]["logic"] and f[7]["guard_surface_gone"] and f[7]["balances_unchanged"]
    assert f[7]["rebate_status"] == "mined" and int(f[7]["rebate_paid_wei"]) > 0
    summary = next(d["summary"] for k, d in run.events if k == "drill.act" and d["act"] == 4)
    assert "no hold path" in summary and "undo it at once" in summary and "only selectors with a policy" in summary


def test_quorum_history_and_export_in_the_run(run):
    up, down = run.facts("5.1"), run.facts("5.2")
    assert up["on_chain_quorum"] == 2 and up["attesters"] == 3 and up["signatures"] == 2 and up["status"] == "mined"
    assert up["nodes"] == {"node-1": "signed", "node-2": "signed", "node-3": "unreachable"} and len(up["used"]) == 2
    assert down["decision"] == "decline" and "quorum_unavailable" in down["codes"] and down["route"] == "hold"
    assert (down["single_signature"], down["single_status"], down["single_error"]) == ("sign", "reverted", "AttestationBadSignature")

    traffic, replay = run.facts("6.1"), run.facts("6.2")
    assert traffic["mined"] == traffic["transactions"] == 11 and traffic["same_block_pair"] is True
    assert (traffic["same_block_pairs"], traffic["small_pair_in_wei"], traffic["large_pair_in_wei"]) == (2, str(2 * ETH), str(6 * ETH))
    assert (replay["blocked"], replay["of"], replay["misclassified"], replay["seed_transactions"]) == (2, 14, 0, 3)
    assert replay["counts"]["needs_attestation"] == 1 and replay["counts"]["needs_hold"] == 1 and replay["counts"]["passes"] == 10
    assert replay["headline"] == "2 of 14 transactions that succeeded historically were blocked by the guard (14.29%)."
    assert replay["guard_errors"]["SameBlockRoundTrip"] == 1 and replay["guard_errors"]["GuardReentrancy"] == 1
    # Each of the two blocked transactions by the rule the step names, and the same-block rule at the amount
    # guard v2 applies it from: the pair with 2 ETH in passed, the pair with 6 ETH in did not.
    assert replay["blocked_by"] == {"round_trip": "SameBlockRoundTrip", "attack": "GuardReentrancy"}
    assert replay["round_trip_applies_from_wei"] == str(5 * ETH) and replay["guard_version"] == "2"
    saved = json.loads((run.dir / "history-replay.json").read_text())
    assert saved["headline"]["text"] == replay["headline"] and len(saved["transactions"]) == 14
    pairs = [(t["function"], t["value_wei"], t["result"], t["guard_error"]) for t in saved["transactions"][-6:-2]]
    assert pairs == [("deposit()", str(2 * ETH), "passes", None), ("withdraw(uint256)", "0", "passes", None),
                     ("deposit()", str(6 * ETH), "passes", None), ("withdraw(uint256)", "0", "blocked", "SameBlockRoundTrip")]
    assert "is below that threshold and passes" in run.result.step("6.2").expected
    assert run.result.summary["history"]["headline"] == replay["headline"]

    export = run.facts("7.1")
    assert export["contract"] == "CommunityVault" and export["exported"] == ["solvency", "fee-recipient-set"]
    assert [n["invariant"] for n in export["not_exported"]] == ["admin.owner", "admin.feeRecipient", "admin.feeBps", "admin.paused"]
    assert all(n["reason"].startswith("It depends on msg.sender.") for n in export["not_exported"])
    assert export["not_validated"] == ["caller-balance-bound"] and export["invariants"] == 7
    assert export["compiled_against_credible_std"] is False and export["run_against_phylax"] is False
    folder = run.dir / "audit-run" / "guard" / "phylax"
    assert sorted(p.name for p in folder.iterdir()) == export["files"] == [
        "CommunityVaultBreachZero.a.sol", "CommunityVaultBreachZero.manifest.json"]
    assert "It depends on msg.sender" in run.result.step("7.1").observed
    assert run.result.summary["phylax"] == {"exported": 2, "not_exported": 4, "not_validated": 1,
                                            "reasons": ["It depends on msg.sender"], "files": export["files"]}


def test_events_are_the_drills_in_a_usable_order(run):
    kinds = [k for k, _ in run.events]
    assert kinds[0] == "drill.setup" and kinds[1] == "firewall.started" and kinds[-1] == "firewall.finished"
    assert kinds.count("firewall.started") == 1 and kinds.count("firewall.finished") == 1
    assert set(kinds) <= {"drill.setup", "firewall.started", "drill.act", "drill.step", "firewall.tx", "firewall.clock",
                          "drill.result", "firewall.finished", "firewall.decision", "firewall.hold", "firewall.verdict",
                          "firewall.cre"}
    started = run.events[1][1]
    assert started["extras"] is True and started["sandbox"] is True and started["chain_id"] == 31337
    assert {"contracts", "actors", "guards", "config", "config_delay", "signers", "layers", "acts"} <= set(started)
    assert [a["act"] for a in started["acts"]] == [1, 2, 3, 4, 5, 6, 7]
    acts = [d for k, d in run.events if k == "drill.act"]
    assert [a["act"] for a in acts] == [1, 2, 3, 4, 5, 6, 7] and all(set(a) == {"act", "title", "layer", "summary"} for a in acts)
    # Every step opens, then closes, with the same id; nothing of another step sits in between.
    open_step, order = None, []
    for kind, d in run.events:
        if kind == "drill.step":
            assert open_step is None and set(d) == {"id", "act", "title", "actor", "expected"}
            open_step = d["id"]
        elif kind == "drill.result":
            assert d["id"] == open_step and set(d) == {"id", "act", "title", "actor", "expected", "observed", "ok", "facts"}
            order.append(d["id"])
            open_step = None
        elif kind == "firewall.tx":
            assert set(d) == TX_KEYS and d["step"] == open_step and d["status"] in ("mined", "reverted")
            assert (d["error"] is None) == (d["status"] == "mined")
    assert order == STEP_IDS and open_step is None
    finished = run.events[-1][1]
    assert finished["ok"] is True and finished["steps_total"] == finished["steps_passed"] == len(STEP_IDS)
    assert set(finished["summary"]) == {"wording", "pieces", "mocks", "ccip", "audit_record", "history", "phylax", "limits"}
    assert [d["advanced_s"] for k, d in run.events if k == "firewall.clock"] == [86_400, 86_400]


def test_the_terminal_rendering_reads_like_the_run(run):
    text = " ".join(run.text.split())
    assert f"{len(STEP_IDS)} of {len(STEP_IDS)} steps passed: every step behaved as described." in text
    assert text.count("PASS") == len(STEP_IDS) and "FAIL" not in text
    for needle in ("Act 3 · layer 4 · Verdicts delivered as reports, not signed with a key", "report (MOCK forwarder)",
                   "What in this run was a mock or a test helper", "What this run does not show:",
                   "History replay: 2 of 14 transactions", "Phylax export: 2 exported, 4 not exported, 1 not validated.",
                   "reverted GuardReentrancy()", "rejected VerdictExpired"):
        assert needle in text, needle


def test_a_step_that_fails_is_reported_and_a_stopped_run_says_so_and_cleans_up(tmp_path, monkeypatch):
    _require_sandbox()

    def broken(*args, **kwargs):
        raise RuntimeError("web3 is not having it")

    monkeypatch.setattr(C, "resolve_with_web3", broken)
    stop, seen = threading.Event(), []

    def sink(kind: str, data: dict) -> None:
        seen.append((kind, data))
        if kind == "drill.result" and data["id"] == "1.4":
            stop.set()                                   # act 2 never starts

    with events.capture(sink):
        result = X.run_extras(tmp_path / "out", pace_s=0, stop=stop)
    assert [s.id for s in result.steps] == ["1.1", "1.2", "1.3", "1.4"]
    assert result.ok is False and result.stopped is True
    broken_step = result.step("1.3")
    assert broken_step.ok is False and broken_step.facts["exception"] == "RuntimeError"
    assert "could not be completed" in broken_step.observed and "web3 is not having it" in broken_step.observed
    assert result.step("1.1").ok and result.step("1.2").ok          # the run went on around it
    assert result.step("1.4").ok is False                           # and the step that counts decisions noticed
    assert result.step("1.4").facts["screener_decisions"] == {"approve": 1, "decline": 1}
    ccip = next(p for p in result.summary["pieces"] if p["id"] == "ccip")
    assert ccip["shown"] is False and "1.3" in ccip["detail"]
    assert all(not p["shown"] and "did not all run" in p["detail"] for p in result.summary["pieces"] if p["id"] != "ccip")
    assert seen[-1][0] == "firewall.finished" and seen[-1][1]["stopped"] is True and seen[-1][1]["ok"] is False
    assert not port_open(result.step("1.2").facts["url"].split("/api/")[0])     # the gateway did not outlive the run
