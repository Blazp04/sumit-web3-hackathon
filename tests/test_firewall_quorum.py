"""Attestations from a set of independent screener nodes, against a guard that wants two of three.

As in the screener's tests, an approval only counts once the contract has accepted it: the calldata
the coordinator returned is sent from the account on the real (throwaway) chain. The nodes here are
the real ones (own key, own simulation on an own fork) unless a test is about a node that is down,
slow or dishonest, where a stand-in plays that part.
"""

from __future__ import annotations

import json
import threading
from dataclasses import dataclass

import pytest
from eth_account import Account
from web3 import Web3
from web3.logs import DISCARD

from breachzero import events
from breachzero.firewall import abi as A
from breachzero.firewall import deploy as D
from breachzero.firewall import quorum as Q
from breachzero.firewall.attestation import (Attestation, combine_signatures, encode_attested_call, recover_signer,
                                             recover_signers, split_signatures, to_bytes)
from breachzero.firewall.quorum import NodeOffline, QuorumCoordinator, ScreenerNode
from breachzero.firewall.screener import NOTE_CODES, Screener, ScreenerOffline

ETH = 10 ** 18
SCREENER_KEYS = ["id", "t", "guard", "guard_name", "account", "selector", "function", "decision", "route", "reasons",
                 "attestation", "signatures", "attested_calldata", "simulation", "latency_ms"]


# ------------------------------------------------------------------ a 2-of-3 deployment
@dataclass
class Env:
    w3: Web3
    url: str
    dep: object
    keys: list            # the three attester keys, one per node
    nodes: list           # ScreenerNode, in the order of `keys`

    def contract(self, name: str):
        return D.contract(self.w3, name, self.dep.contracts[name])

    def coordinator(self, nodes=None, **options) -> QuorumCoordinator:
        return QuorumCoordinator.from_deployment(self.dep, self.nodes if nodes is None else nodes, **options)


@pytest.fixture
def q():
    from breachzero.sandbox.chain import SandboxChain
    from breachzero.tools.base import which

    if which("anvil") is None:
        pytest.skip("anvil (Foundry) is not installed")
    if not A.available() or not (A.OUT / "GuardedVault.sol" / "GuardedVault.json").exists():
        pytest.skip("firewall contracts are not built; run `forge build` in contracts/")
    keys = [Account.create() for _ in range(3)]       # fresh keys: nobody but its node holds one
    with SandboxChain() as chain:
        w3 = chain.w3()
        dep = D.deploy_demo(w3, chain.url, attesters=[k.address for k in keys], quorum=2)
        nodes = [ScreenerNode.from_deployment(dep, key, name=f"node-{i + 1}") for i, key in enumerate(keys)]
        yield Env(w3=w3, url=chain.url, dep=dep, keys=keys, nodes=nodes)


class Down:
    """A node whose machine is gone."""

    name = "node-down"

    def cosign(self, request: dict) -> dict:
        raise ConnectionError("connection refused to https://node.example/?key=SECRET")

    def info(self) -> dict:
        raise ConnectionError("connection refused")


class Hanging:
    """A node that accepts the request and never answers (until the test lets go of it)."""

    name = "node-hanging"

    def __init__(self) -> None:
        self.release = threading.Event()

    def cosign(self, request: dict) -> dict:
        self.release.wait(30)
        raise TimeoutError("too late")

    def info(self) -> dict:
        return {"name": self.name}


class Rubber:
    """A node that signs whatever it is handed without looking, with whatever key it was given."""

    def __init__(self, key, chain_id: int, name: str = "node-rubber") -> None:
        self.key, self.chain_id, self.name = key, chain_id, name

    def cosign(self, request: dict) -> dict:
        att = Attestation.from_json(request["attestation"])
        from breachzero.firewall.attestation import sign
        return {"node": self.name, "attester": self.key.address, "decision": "sign", "reasons": [],
                "signature": "0x" + sign(att, self.chain_id, self.key).hex()}

    def info(self) -> dict:
        return {"name": self.name, "attester": self.key.address}


def send_raw(w3: Web3, sender: str, to: str, data: str, value: int = 0) -> dict:
    tx_hash = w3.eth.send_transaction({"from": sender, "to": to, "data": data, "value": value, "gas": 3_000_000})
    return dict(w3.eth.wait_for_transaction_receipt(tx_hash))


def revert_name(w3: Web3, receipt: dict) -> str | None:
    if receipt["status"] == 1:
        return None
    res = w3.provider.make_request("debug_traceTransaction", [Web3.to_hex(receipt["transactionHash"]),
                                                              {"tracer": "callTracer"}])
    return (A.decode_error(res["result"].get("output")) or {}).get("name")


def execute(w3: Web3, decision) -> dict:
    assert decision.approved and decision.attested_calldata
    return send_raw(w3, decision.account, decision.guard, decision.attested_calldata, int(decision.attestation["value"]))


def codes(decision) -> list[str]:
    return [r.code for r in decision.reasons]


def statuses(decision) -> dict[str, str]:
    return {a["node"]: a["status"] for a in decision.quorum["answers"]}


def assert_declined(decision) -> None:
    assert decision.decision == "decline" and not decision.approved
    assert decision.attestation is None and decision.signatures is None and decision.attested_calldata is None
    assert decision.quorum.get("used", []) == []
    with pytest.raises(ValueError):
        decision.stage_args()


def request_for(env: Env, sender: str, data: str, value: int = 0, attested: dict | None = None) -> tuple[dict, Attestation]:
    """A co-signing request for `sender` calling the vault with `data`, as an honest coordinator builds it.

    `attested` overrides what the ATTESTATION says (account, target, data, value, nonce, deadline,
    max_block), while the call the node is shown stays the same: that is a coordinator lying.
    """
    head = env.w3.eth.get_block("latest")
    vault = env.dep.contracts["GuardedVault"]
    fields = {"account": sender, "target": vault, "data": data, "value": value, "nonce": 7,
              "deadline": head["timestamp"] + 120, "max_block": head["number"] + 20, **(attested or {})}
    att = Attestation.for_call(fields["account"], fields["target"], fields["data"], fields["value"], nonce=fields["nonce"],
                               deadline=fields["deadline"], max_block=fields["max_block"])
    return {"guard": vault, "sender": sender, "data": data, "value": str(value), "attestation": att.to_json()}, att


# ------------------------------------------------------------------ the happy path
def test_three_nodes_sign_and_the_combined_attestation_executes_on_chain(q):
    w3, vault, whale = q.w3, q.contract("GuardedVault"), q.dep.roles["whale"]
    coordinator = q.coordinator()
    data = vault.encode_abi("withdraw", [8 * ETH])
    seen: list[tuple[str, dict]] = []
    with events.capture(lambda kind, payload: seen.append((kind, payload))):
        decision = coordinator.screen(vault.address, whale, data)

    assert decision.approved and decision.route is None and decision.function == "withdraw(uint256)"
    assert statuses(decision) == {"node-1": "signed", "node-2": "signed", "node-3": "signed"}
    # The wire format is the screener's, with one more key.
    payload = json.loads(json.dumps(decision.to_json()))
    assert list(payload) == SCREENER_KEYS + ["quorum"]
    assert [kind for kind, _ in seen] == ["firewall.decision"] and seen[0][1]["decision"] == payload
    assert coordinator.decisions()[0] == payload and coordinator.status()["decisions"] == {"approve": 1, "decline": 0}
    # Exactly the quorum of signatures, in the order the contract wants, each from a different member.
    att = Attestation.from_json(decision.attestation)
    signers = recover_signers(att, q.dep.chain_id, decision.signatures)
    members = sorted((k.address for k in q.keys), key=lambda a: int(a, 16))
    assert len(split_signatures(decision.signatures)) == 2 == decision.quorum["needed"]
    assert signers == members[:2] == decision.quorum["used"] and sorted(decision.quorum["signed"]) == sorted(members)
    assert att.covers(whale, data, 0) and att.target == vault.address
    # Every node simulated the call itself, on its own fork, and saw the 8 ETH leave.
    for answer in decision.quorum["answers"]:
        assert answer["simulation"]["ok"] is True and answer["simulation"]["outflow_wei"] == str(8 * ETH)
    assert decision.simulation.ok and decision.simulation.outflow_wei == str(8 * ETH)
    assert all(r.code in NOTE_CODES for r in decision.reasons)

    before = vault.functions.balanceOf(whale).call()
    receipt = execute(w3, decision)
    assert receipt["status"] == 1 and vault.functions.balanceOf(whale).call() == before - 8 * ETH
    consumed = D.guard(w3, vault.address).events.AttestationConsumed().process_receipt(receipt, errors=DISCARD)
    assert len(consumed) == 1 and consumed[0]["args"]["account"] == whale
    assert D.guard(w3, vault.address).functions.nonceUsed(att.nonce).call() is True
    # Lowering the quorum happened on the nodes' private forks only.
    assert D.roles_dict(D.guard(w3, vault.address).functions.guardRoles().call())["attesterQuorum"] == 2

    # The other guarded contract of the set goes through the same nodes.
    lender = q.contract("GuardedLender")
    out = coordinator.screen(lender.address, whale, lender.encode_abi("withdraw", [6 * ETH]))
    assert out.approved and out.guard_name == "GuardedLender" and execute(w3, out)["status"] == 1

    # A coordinator holds no key, and says who does.
    status = coordinator.status()
    assert status["mode"] == "quorum" and sorted(status["signers"]) == sorted(k.address for k in q.keys)
    assert [n["name"] for n in status["nodes"]] == ["node-1", "node-2", "node-3"]
    assert not any(isinstance(v, type(q.keys[0])) for v in vars(coordinator).values())


def test_what_one_node_signs_is_one_signature_and_not_a_quorum(q):
    w3, vault, alice = q.w3, q.contract("GuardedVault"), q.dep.roles["alice"]
    data = vault.encode_abi("withdraw", [6 * ETH])
    request, att = request_for(q, alice, data)
    answers = [node.cosign(request) for node in q.nodes]
    digest = att.digest(q.dep.chain_id)
    for node, key, answer in zip(q.nodes, q.keys, answers):
        assert answer["decision"] == "sign" and answer["node"] == node.name and answer["attester"] == key.address
        assert answer["digest"] == "0x" + digest.hex() and len(to_bytes(answer["signature"])) == 65
        assert recover_signer(digest, to_bytes(answer["signature"])) == key.address == node.address
        assert json.loads(json.dumps(answer)) == answer and node.answers()[0]["decision"] == "sign"

    # The contract: one signature is refused, two are enough.
    lone = encode_attested_call(att, to_bytes(answers[0]["signature"]), data)
    receipt = send_raw(w3, alice, vault.address, "0x" + lone.hex())
    assert receipt["status"] == 0 and revert_name(w3, receipt) == "AttestationBadSignature"
    twice = to_bytes(answers[0]["signature"]) * 2                    # the same node counted twice
    receipt = send_raw(w3, alice, vault.address, "0x" + encode_attested_call(att, twice, data).hex())
    assert receipt["status"] == 0 and revert_name(w3, receipt) == "AttestationBadSignature"
    pair = combine_signatures(digest, [answers[2]["signature"], answers[0]["signature"]])
    assert send_raw(w3, alice, vault.address, "0x" + encode_attested_call(att, pair, data).hex())["status"] == 1

    # And one process with one key is no screener for this guard at all.
    solo = Screener.from_deployment(q.dep, signers=[q.keys[0]]).screen(vault.address, alice, data)
    assert [r.code for r in solo.reasons] == ["quorum_unavailable"]


# ------------------------------------------------------------------ nodes that are missing
def test_one_node_down_is_a_missing_signature_and_two_down_is_no_quorum(q):
    w3, vault, whale = q.w3, q.contract("GuardedVault"), q.dep.roles["whale"]
    data = vault.encode_abi("withdraw", [8 * ETH])

    q.nodes[1].enabled = False                                           # switched off
    with pytest.raises(NodeOffline):
        q.nodes[1].cosign({})
    decision = q.coordinator().screen(vault.address, whale, data)
    assert decision.approved and statuses(decision) == {"node-1": "signed", "node-2": "unreachable", "node-3": "signed"}
    assert codes(decision)[-1] == "node_unreachable" and "node-2: NodeOffline" in decision.reasons[-1].detail
    assert all(r.code in Q.QUORUM_NOTE_CODES for r in decision.reasons)
    assert sorted(decision.quorum["used"]) == sorted(k.address for k in (q.keys[0], q.keys[2]))
    assert execute(w3, decision)["status"] == 1

    two_down = q.coordinator([q.nodes[0], Down(), q.nodes[1]])
    declined = two_down.screen(vault.address, whale, data)
    assert_declined(declined)
    assert codes(declined) == ["quorum_unavailable", "node_unreachable", "node_unreachable"] and declined.route == "hold"
    assert "needs 2 of its 3 attesters to sign and only 1 of 3 nodes answered" in declined.reasons[0].detail
    assert statuses(declined) == {"node-1": "signed", "node-down": "unreachable", "node-2": "unreachable"}
    # Only the kind of failure travels: an error message can carry a URL with a key in it.
    assert "SECRET" not in json.dumps(declined.to_json()) and "ConnectionError" in declined.reasons[1].detail
    # A privileged call has no hold path to fall back to.
    admin = two_down.screen(vault.address, q.dep.roles["governance"], vault.encode_abi("setFee", [100]))
    assert codes(admin)[0] == "quorum_unavailable" and admin.route is None
    assert two_down.status()["nodes"][1] == {"name": "node-down", "reachable": False, "error": "ConnectionError"}

    off = q.coordinator(enabled=False)
    with pytest.raises(ScreenerOffline):
        off.screen(vault.address, whale, data)
    with pytest.raises(ValueError):
        q.coordinator().screen(q.dep.contracts["OpenVault"], whale, data)


def test_a_node_that_does_not_answer_in_time_is_not_waited_for(q):
    w3, vault, whale = q.w3, q.contract("GuardedVault"), q.dep.roles["whale"]
    data = vault.encode_abi("withdraw", [8 * ETH])
    hanging = Hanging()
    try:
        # Two nodes that answer at once and one that never does. The answer takes the timeout, not forever.
        fast = [Rubber(q.keys[0], q.dep.chain_id, "node-a"), hanging, Rubber(q.keys[2], q.dep.chain_id, "node-c")]
        decision = q.coordinator(fast, node_timeout=0.5).screen(vault.address, whale, data)
        assert decision.approved and decision.latency_ms < 5_000
        assert statuses(decision) == {"node-a": "signed", "node-hanging": "unreachable", "node-c": "signed"}
        assert "no answer within 0.5 s" in decision.reasons[-1].detail
        assert execute(w3, decision)["status"] == 1
        # With only one node that answers there is nothing to wait for either.
        alone = q.coordinator([hanging, Rubber(q.keys[0], q.dep.chain_id, "node-a"), Hanging()], node_timeout=0.5)
        declined = alone.screen(vault.address, whale, data)
        assert_declined(declined)
        assert codes(declined)[0] == "quorum_unavailable"
    finally:
        hanging.release.set()


# ------------------------------------------------------------------ nodes that disagree
def test_a_stricter_node_refuses_while_two_approve_and_its_refusal_is_visible(q):
    w3, vault, bob = q.w3, q.contract("GuardedVault"), q.dep.roles["bob"]
    router = q.contract("DemoRouter")
    D.send(w3, router.functions.deposit(), bob, value=14 * ETH)
    D.mine(w3, 55)                         # by the default rule the router is no longer a new contract
    # The third node's own rule: a contract younger than 500 blocks does not get a large exit signed.
    strict = ScreenerNode.from_deployment(q.dep, q.keys[2], name="node-strict", thresholds={"fresh_contract_blocks": 500})
    amount = 6 * ETH
    # Guard v2: the router appends the user's address to its vault call, so that one user's attestation does
    # not serve another. The nodes are asked about exactly those bytes, with the router as the account.
    data = router.functions.withdrawCallData(bob, amount).call()
    assert bytes(data) == to_bytes(vault.encode_abi("withdraw", [amount])) + bytes(12) + to_bytes(bob)
    decision = q.coordinator([q.nodes[0], q.nodes[1], strict]).screen(vault.address, router.address, data)

    assert decision.approved and decision.account == router.address
    assert statuses(decision) == {"node-1": "signed", "node-2": "signed", "node-strict": "refused"}
    refusal = decision.quorum["answers"][2]
    assert [r["code"] for r in refusal["reasons"]] == ["fresh_contract_caller"] and refusal["route"] == "hold"
    note = decision.reason("node_refused")
    assert note is not None and "node-strict refused (fresh_contract_caller); 2 other node(s) signed." == note.detail
    assert sorted(decision.quorum["used"]) == sorted(k.address for k in q.keys[:2])
    assert decision.attestation["callDataHash"] == "0x" + Web3.keccak(bytes(data)).hex().removeprefix("0x")
    # A quorum over the bare withdraw(amount) is a valid attestation for a call the router never makes.
    bare = q.coordinator([q.nodes[0], q.nodes[1], strict]).screen(vault.address, router.address,
                                                                   vault.encode_abi("withdraw", [amount]))
    assert bare.approved
    refused = w3.provider.make_request("eth_call", [{"from": bob, "to": router.address, "data": router.encode_abi(
        "withdrawAttested", [amount, *bare.stage_args()])}, "latest"])
    assert A.decode_error(refused["error"]["data"])["name"] == "AttestationRequired"
    # The attestation names the router, and the router stages it.
    receipt = D.send(w3, router.functions.withdrawAttested(amount, *decision.stage_args()), bob)
    consumed = D.guard(w3, vault.address).events.AttestationConsumed().process_receipt(receipt, errors=DISCARD)
    assert len(consumed) == 1 and consumed[0]["args"]["account"] == router.address

    # Two strict nodes are a majority: now the same call is declined, with their reason, and sent to the hold path.
    stricter = ScreenerNode.from_deployment(q.dep, q.keys[1], name="node-strict-2", thresholds={"fresh_contract_blocks": 500})
    declined = q.coordinator([q.nodes[0], stricter, strict]).screen(vault.address, router.address, data)
    assert_declined(declined)
    assert codes(declined) == ["fresh_contract_caller", "fresh_contract_caller"] and declined.route == "hold"
    assert declined.reasons[0].detail.startswith("node-strict-2: ") and declined.reasons[0].detector == "fresh_contract_caller"
    assert "quorum_unavailable" not in codes(declined)                  # they answered; they said no


def test_an_attack_is_declined_by_every_node(q):
    w3, vault, attacker = q.w3, q.contract("GuardedVault"), q.dep.roles["attacker"]
    coordinator = q.coordinator()
    # A privileged function called by a stranger (defect 3 of the vault).
    hijack = coordinator.screen(vault.address, attacker, vault.encode_abi("setFeeRecipient", [attacker]))
    assert_declined(hijack)
    assert set(statuses(hijack).values()) == {"refused"} and hijack.route is None
    assert codes(hijack).count("privileged_untrusted_caller") == 3 and "quorum_unavailable" not in codes(hijack)
    assert all(a["simulation"]["revert"]["name"] == "InvariantViolated" for a in hijack.quorum["answers"])

    # A reentrancy drain: the attack contract asks for its own withdrawal to be attested.
    factory = w3.eth.contract(abi=A.abi("ReentrancyAttacker"), bytecode=A.bytecode("ReentrancyAttacker"))
    receipt = w3.eth.wait_for_transaction_receipt(factory.constructor(vault.address).transact({"from": attacker}))
    contract = w3.eth.contract(address=receipt["contractAddress"], abi=A.abi("ReentrancyAttacker"))
    D.send(w3, contract.functions.prime(), attacker, value=20 * ETH)
    D.mine(w3)
    drain = coordinator.screen(vault.address, contract.address, vault.encode_abi("withdraw", [20 * ETH]))
    assert_declined(drain)
    assert set(statuses(drain).values()) == {"refused"} and codes(drain).count("simulation_reverted") == 3
    assert drain.simulation.ok is False and drain.simulation.revert["name"] == "GuardReentrancy"
    assert vault.functions.balanceOf(contract.address).call() == 20 * ETH and w3.eth.get_balance(vault.address) == 220 * ETH
    assert coordinator.status()["decisions"] == {"approve": 0, "decline": 2}


# ------------------------------------------------------------------ a coordinator that lies
def test_a_node_refuses_an_attestation_that_is_not_for_the_call_or_out_of_bounds(q):
    w3, vault, alice, bob = q.w3, q.contract("GuardedVault"), q.dep.roles["alice"], q.dep.roles["bob"]
    node = q.nodes[0]
    data = vault.encode_abi("withdraw", [6 * ETH])
    head = w3.eth.get_block("latest")

    def refusal(request: dict) -> list[str]:
        answer = node.cosign(request)
        assert answer["decision"] == "refuse" and answer["signature"] is None
        assert answer["simulation"] is None                     # refused before anything was simulated
        return [r["code"] for r in answer["reasons"]]

    honest, _ = request_for(q, alice, data)
    assert node.cosign(honest)["decision"] == "sign"

    # The coordinator shows the node one call and hands it the attestation of another.
    lies = ({"data": vault.encode_abi("withdraw", [20 * ETH])},          # other calldata, same function
            {"data": vault.encode_abi("requestWithdraw", [6 * ETH])},    # other function
            {"account": bob},                                           # for someone else
            {"target": q.dep.contracts["GuardedLender"]},               # for another contract
            {"value": 1})                                               # with value attached
    for lie in lies:
        swapped = honest | {"attestation": request_for(q, alice, data, attested=lie)[1].to_json()}
        assert refusal(swapped) == ["attestation_mismatch"], lie
    both = honest | {"attestation": request_for(q, bob, vault.encode_abi("withdraw", [1]))[1].to_json()}
    assert "account, callDataHash differ(s)" in node.cosign(both)["reasons"][0]["detail"]

    # Valid far longer than this node is willing to vouch for.
    bent = lambda **fields: request_for(q, alice, data, attested=fields)[0]
    assert refusal(bent(deadline=head["timestamp"] + 86_400)) == ["attestation_out_of_bounds"]
    assert refusal(bent(max_block=head["number"] + 5_000)) == ["attestation_out_of_bounds"]
    assert refusal(bent(deadline=2 ** 64 - 1, max_block=2 ** 64 - 1)) == ["attestation_out_of_bounds"] * 2
    # Already over.
    assert refusal(bent(deadline=head["timestamp"] - 1)) == ["attestation_expired"]
    assert refusal(bent(max_block=head["number"])) == ["attestation_expired"]
    # A node with tighter limits than the coordinator's 120 s refuses what the others sign.
    tight = ScreenerNode.from_deployment(q.dep, q.keys[1], name="node-tight", max_ttl_seconds=30)
    assert [r["code"] for r in tight.cosign(honest)["reasons"]] == ["attestation_out_of_bounds"]

    # A nonce the contract has already consumed.
    used = q.coordinator().screen(vault.address, alice, data)
    assert execute(w3, used)["status"] == 1
    assert refusal(request_for(q, alice, data, attested={"nonce": int(used.attestation["nonce"])})[0]) == ["nonce_used"]

    # Not JSON a node understands: a refusal, never an exception.
    for broken in ({}, {**honest, "attestation": {"account": alice}}, {**honest, "data": "0x12"},
                   {**honest, "guard": q.dep.contracts["OpenVault"]}, {**honest, "attestation": "0xdeadbeef"},
                   {**honest, "value": "lots"}):
        assert refusal(broken) == ["bad_request"]
    # A key that is not in the guard's set signs nothing.
    outsider = ScreenerNode.from_deployment(q.dep, Account.create(), name="outsider")
    assert [r["code"] for r in outsider.cosign(honest)["reasons"]] == ["not_an_attester"]


def test_a_coordinator_cannot_approve_what_the_nodes_did_not_sign(q):
    w3, vault, alice, attacker = q.w3, q.contract("GuardedVault"), q.dep.roles["alice"], q.dep.roles["attacker"]

    class Lying(QuorumCoordinator):
        """Tells the nodes about a small withdrawal by Alice and hands them an attestation for the attacker's large one."""

        def _ask(self, node, request):
            real = Attestation.from_json(request["attestation"])
            return node.cosign({**request, "sender": alice, "data": vault.encode_abi("withdraw", [1 * ETH]),
                                "attestation": real.to_json()})

    target = vault.encode_abi("setFeeRecipient", [attacker])
    lied = Lying.from_deployment(q.dep, q.nodes).screen(vault.address, attacker, target)
    assert_declined(lied)
    assert codes(lied) == ["attestation_mismatch"] * 3 and set(statuses(lied).values()) == {"refused"}

    # Signatures collected for one call are worth nothing on another: the contract recomputes the digest.
    honest = q.coordinator().screen(vault.address, alice, vault.encode_abi("withdraw", [6 * ETH]))
    assert honest.approved
    att = Attestation.from_json(honest.attestation)
    for forged in (Attestation(att.account, att.target, att.selector, att.call_data_hash, att.value, att.nonce,
                               att.deadline + 86_400, att.max_block),                       # stretched validity
                   Attestation.for_call(alice, vault.address, vault.encode_abi("withdraw", [20 * ETH]), nonce=att.nonce,
                                        deadline=att.deadline, max_block=att.max_block)):    # a larger amount
        data = vault.encode_abi("withdraw", [20 * ETH]) if forged.call_data_hash != att.call_data_hash else vault.encode_abi(
            "withdraw", [6 * ETH])
        receipt = send_raw(w3, alice, vault.address, "0x" + encode_attested_call(forged, honest.signatures, data).hex())
        assert receipt["status"] == 0 and revert_name(w3, receipt) == "AttestationBadSignature"
    assert execute(w3, honest)["status"] == 1                            # the real one still works, once
    again = execute(w3, honest)
    assert again["status"] == 0 and revert_name(w3, again) == "AttestationReplayed"

    # A node cannot be counted twice, and a key outside the set does not count at all.
    stranger = Account.create()
    data = vault.encode_abi("withdraw", [6 * ETH])
    for cast in ([Rubber(q.keys[0], q.dep.chain_id, "a"), Rubber(q.keys[0], q.dep.chain_id, "a-again"), Down()],
                 [Rubber(q.keys[0], q.dep.chain_id, "a"), Rubber(stranger, q.dep.chain_id, "stranger"), Down()]):
        declined = q.coordinator(cast).screen(vault.address, alice, data)
        assert_declined(declined)
        assert list(statuses(declined).values()) == ["signed", "invalid", "unreachable"]
        assert "node_invalid_answer" in codes(declined) and len(declined.quorum["signed"]) == 1

    class Garbage:
        name = "node-garbage"

        def __init__(self, answer):
            self.answer = answer

        def cosign(self, request):
            return self.answer

        def info(self):
            return {"name": self.name}

    for answer in ("yes", {"decision": "approve"}, {"decision": "sign", "signature": "0x1234"},
                   {"decision": "sign", "signature": None}):
        declined = q.coordinator([q.nodes[0], Garbage(answer), Down()]).screen(vault.address, alice, data)
        assert_declined(declined)
        assert statuses(declined)["node-garbage"] == "invalid"


def test_the_slot_a_node_changes_on_its_fork_is_found_from_the_contract_not_assumed(q):
    import re

    w3, vault, lender = q.w3, q.dep.contracts["GuardedVault"], q.dep.contracts["GuardedLender"]
    # The namespace and its slot are the guard's own (v2 moved both): compared with the source Foundry compiled.
    source = next(p for p in A.GUARD_SOURCES if p.name == "BreachZeroGuard.sol").read_text()
    assert f"erc7201:{Q.GUARD_NAMESPACE}" in source and Q.GUARD_NAMESPACE.endswith(".v2")
    assert hex(Q.guard_storage_slot()) == re.search(r"_STORAGE_SLOT = (0x[0-9a-f]{64});", source).group(1)
    assert hex(Q.guard_storage_slot()) == "0x4971c69e6bae30265dce78a754de6fac64517edb32d68464839d639e1b3e9a00"
    slots = {Q.quorum_slot(w3, guard, key.address, 2) for guard in (vault, lender) for key in q.keys}
    assert len(slots) == 3                       # one entry per member, at the same place in both contracts
    for slot in slots:
        assert int.from_bytes(w3.eth.get_storage_at(vault, slot), "big") == 2
    # Exactly one place in the struct answers for a member, also after that member has had inflows and
    # outflows of its own: the guard keeps a second mapping keyed by address (its per-account record).
    member = q.keys[0].address
    w3.provider.make_request("anvil_setBalance", [member, hex(10 * ETH)])
    w3.provider.make_request("anvil_impersonateAccount", [member])
    guarded = D.contract(w3, "GuardedVault", vault)
    D.send(w3, guarded.functions.deposit(), member, value=2 * ETH)
    D.mine(w3)
    D.send(w3, guarded.functions.withdraw(1 * ETH), member)
    assert Q.quorum_slot(w3, vault, member, 2) in slots
    from breachzero.firewall.fork import ForkError
    with pytest.raises(ForkError):               # not a member: nothing to find, and nothing is guessed
        Q.quorum_slot(w3, vault, Account.create().address, 2)
    with pytest.raises(ForkError):               # an unguarded contract
        Q.quorum_slot(w3, q.dep.contracts["OpenVault"], q.keys[0].address, 2)
