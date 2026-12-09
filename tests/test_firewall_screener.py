"""Layer 3 of the contract firewall: attestations and the screener that issues them.

Every approval is proven on the real (throwaway) chain: the calldata the screener returned is sent
from the account and the result is read back from the contract. A decision that only looks right
in JSON proves nothing about what the contract will accept.
"""

from __future__ import annotations

import json
import statistics
from concurrent.futures import ThreadPoolExecutor

import pytest
from eth_account import Account
from web3 import Web3
from web3.logs import DISCARD

from breachzero import events
from breachzero.firewall import abi as A
from breachzero.firewall import deploy as D
from breachzero.firewall import keys as K
from breachzero.firewall import screener as S
from breachzero.firewall.attestation import (ATTESTATION_TYPE, STAGE_SIGNATURE, Attestation, NonceAllocator,
                                             combine_signatures, domain_separator, encode_attested_call,
                                             recover_signers, routed_call_data, sign, split_signatures, stage_args)
from breachzero.firewall.fork import ForkError, SimResult
from breachzero.firewall.screener import GuardedContract, Screener, ScreenerOffline, judge
from breachzero.models import Alert, Severity
from breachzero.monitor import detectors as M
from breachzero.policy import PolicyViolation

ETH = 10 ** 18
FEE_BPS = 50
CHAIN_ID = 31337
V, USER, ADMIN = "0x" + "11" * 20, "0x" + "22" * 20, "0x" + "44" * 20
WITHDRAW = "0x2e1a7d4d"   # withdraw(uint256)
DECISION_KEYS = ["id", "t", "guard", "guard_name", "account", "selector", "function", "decision", "route", "reasons",
                 "attestation", "signatures", "attested_calldata", "simulation", "latency_ms"]
SIMULATION_KEYS = ["ok", "revert", "gas_used", "outflow_wei", "block", "alerts"]
ATTESTATION_KEYS = ["account", "target", "selector", "callDataHash", "value", "nonce", "deadline", "maxBlock"]


# ------------------------------------------------------------------ helpers
def send_raw(w3: Web3, sender: str, to: str, data: str, value: int = 0) -> dict:
    """A transaction from an unlocked sandbox account, mined whether or not it reverts."""
    tx_hash = w3.eth.send_transaction({"from": sender, "to": to, "data": data, "value": value, "gas": 3_000_000})
    return dict(w3.eth.wait_for_transaction_receipt(tx_hash))


def revert_name(w3: Web3, receipt: dict) -> str | None:
    """The custom error a mined transaction reverted with, read from its trace."""
    if receipt["status"] == 1:
        return None
    res = w3.provider.make_request("debug_traceTransaction", [Web3.to_hex(receipt["transactionHash"]),
                                                              {"tracer": "callTracer"}])
    return (A.decode_error(res["result"].get("output")) or {}).get("name")


def execute(w3: Web3, decision) -> dict:
    """Do what a caller does with an approval: send the returned calldata from the account."""
    assert decision.approved and decision.attested_calldata
    return send_raw(w3, decision.account, decision.guard, decision.attested_calldata,
                    int(decision.attestation["value"]))


def gas_cost(receipt: dict) -> int:
    return receipt["gasUsed"] * receipt["effectiveGasPrice"]


def deploy(w3: Web3, name: str, sender: str, *args):
    factory = w3.eth.contract(abi=A.abi(name), bytecode=A.bytecode(name))
    receipt = w3.eth.wait_for_transaction_receipt(factory.constructor(*args).transact({"from": sender}))
    return w3.eth.contract(address=receipt["contractAddress"], abi=A.abi(name))


def codes(decision) -> list[str]:
    return [r.code for r in decision.reasons]


def assert_declined(decision) -> None:
    """A declined request carries nothing a caller could use."""
    assert decision.decision == "decline" and not decision.approved
    assert decision.attestation is None and decision.signatures is None and decision.attested_calldata is None
    with pytest.raises(ValueError):
        decision.stage_args()


class Clock:
    def __init__(self) -> None:
        self.now = 1_000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def screener(fw) -> Screener:
    return Screener.from_deployment(fw.dep)


@pytest.fixture
def vault(fw):
    return fw.contract("GuardedVault")


def withdraw(vault, amount: int) -> str:
    return vault.encode_abi("withdraw", [amount])


def sample_attestation(target: str = V) -> Attestation:
    return Attestation.for_call(USER, target, WITHDRAW + "00" * 31 + "07", 3, nonce=2 ** 200 + 5,
                                deadline=1_900_000_000, max_block=12_345)


# ------------------------------------------------------------------ the signed object (no chain)
def test_signatures_are_canonical_and_ordered_by_signer():
    att = sample_attestation()
    accounts = [K.dev_account(role) for role in ("spare", "attester", "routerOperator")]
    blob = sign(att, CHAIN_ID, accounts)
    parts = split_signatures(blob)
    assert len(blob) == 3 * 65 and len(parts) == 3
    signers = recover_signers(att, CHAIN_ID, blob)
    assert [int(a, 16) for a in signers] == sorted(int(a.address, 16) for a in accounts)
    half_n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141 // 2
    for sig in parts:
        assert sig[64] in (27, 28) and int.from_bytes(sig[32:64], "big") <= half_n
    # Independently produced signatures combine into the same blob, whatever order they arrive in.
    singles = [sign(att, CHAIN_ID, a) for a in accounts]
    assert combine_signatures(att.digest(CHAIN_ID), reversed(singles)) == blob
    with pytest.raises(ValueError):
        combine_signatures(att.digest(CHAIN_ID), [singles[0], singles[0]])
    # eth_account's own EIP-712 implementation signs the same digest.
    typed = {"types": {"EIP712Domain": [{"name": "name", "type": "string"}, {"name": "version", "type": "string"},
                                        {"name": "chainId", "type": "uint256"},
                                        {"name": "verifyingContract", "type": "address"}],
                       "Attestation": [{"name": n, "type": t} for t, n in
                                       (f.split(" ") for f in ATTESTATION_TYPE[len("Attestation("):-1].split(","))]},
             "primaryType": "Attestation",
             "domain": {"name": "BreachZeroGuard", "version": "1", "chainId": CHAIN_ID,
                        "verifyingContract": att.target},
             "message": att.to_json() | {"value": att.value, "nonce": att.nonce}}
    reference = Account.sign_typed_data(accounts[0].key, full_message=typed)
    assert bytes(reference.signature) == singles[0]
    assert att.digest(1) != att.digest(CHAIN_ID)
    assert Attestation.from_json(json.loads(json.dumps(att.to_json()))) == att
    assert list(att.to_json()) == ATTESTATION_KEYS


def test_calldata_matches_the_compiled_interface():
    if not A.available():
        pytest.skip("firewall contracts are not built; run `forge build` in contracts/")
    att = sample_attestation()
    data = WITHDRAW + "00" * 31 + "07"
    blob = sign(att, CHAIN_ID, K.dev_account("attester"))
    iface = Web3().eth.contract(abi=A.guard_abi())
    expected = iface.encode_abi("attestedCall", [att.as_tuple(), blob, bytes.fromhex(data[2:])])
    assert "0x" + encode_attested_call(att, blob, data).hex() == expected
    assert iface.encode_abi("stageAttestation", list(stage_args(att, blob))).startswith(M.selector(STAGE_SIGNATURE))
    with pytest.raises(ValueError):   # the attestation names other calldata
        encode_attested_call(att, blob, WITHDRAW + "00" * 31 + "08")


def test_nonces_share_a_bitmap_word_and_never_collide():
    one, other = NonceAllocator(), NonceAllocator()
    with ThreadPoolExecutor(8) as pool:
        nonces = list(pool.map(lambda _: one.next(V), range(200)))
    assert len(set(nonces)) == 200 and sorted(nonces) == list(range(min(nonces), min(nonces) + 200))
    assert len({n >> 8 for n in nonces}) == 1          # one storage word of the contract's bitmap
    assert one.prefix != other.prefix and other.next(V) not in nonces
    assert one.next("0x" + "99" * 20) == min(nonces)   # each guarded contract has its own bitmap
    assert NonceAllocator(prefix=7).next() == 7 << 64


# ------------------------------------------------------------------ the policy table (no chain)
def _alert(detector: str, severity: Severity, **evidence) -> Alert:
    return Alert(id="AL-test", chain_id=CHAIN_ID, contract=V, detector=detector, severity=severity, risk_score=50,
                 title=detector, suspected_behavior=f"{detector} seen", evidence=evidence)


def _verdict(alerts=(), account=USER, selector=WITHDRAW, outflow=0, fresh=False, ok=True, revert=None):
    guard = GuardedContract(address=V, name="Vault", trusted_admins={ADMIN}, privileged=["setFee(uint256)"])
    sim = SimResult(ok=ok, tx_hash="0x", block=1, gas_used=0, receipt={}, trace=None, revert=revert,
                    alerts=list(alerts))
    reasons, route = judge(guard, account, selector, sim, outflow=outflow, attest_threshold=5 * ETH, fresh=fresh)
    assert all(r.blocking != (r.code in S.NOTE_CODES) for r in reasons)   # the JSON has no flag, only the code
    return [r.code for r in reasons if r.blocking], [r.code for r in reasons if not r.blocking], route


def test_policy_judges_the_outcome_not_size_or_financing():
    # Recorded, never a reason to decline on their own.
    assert _verdict([_alert("flash_loan", Severity.HIGH)]) == ([], ["flash_loan_observed"], None)
    sizes = [_alert(d, Severity.CRITICAL) for d in ("value_outflow", "token_outflow", "outflow_burst")]
    assert _verdict(sizes) == ([], ["outflow_observed"] * 3, None)
    assert _verdict([_alert("fresh_contract_caller", Severity.MEDIUM), _alert("failed_tx_burst", Severity.MEDIUM)]) == (
        [], [], None)
    # Blocking outcomes.
    assert _verdict([_alert("reentrancy_pattern", Severity.HIGH)])[0] == ["reentrancy_pattern"]
    assert _verdict([_alert("correlated_sequence", Severity.CRITICAL)])[0] == ["correlated_sequence"]
    assert _verdict([_alert("attack_contract_deployed", Severity.HIGH)])[0] == ["attack_contract_deployed"]
    assert _verdict([_alert("attack_contract_deployed", Severity.MEDIUM)])[0] == []
    assert _verdict([_alert("privileged_call", Severity.CRITICAL, succeeded=True)])[0] == ["privileged_call"]
    assert _verdict([_alert("privileged_call", Severity.MEDIUM, succeeded=False)])[0] == []
    takeover = _alert("state_change", Severity.CRITICAL, probe="owner()")
    assert _verdict([takeover])[0] == ["state_change"]
    assert _verdict([takeover], account=ADMIN)[0] == []            # the admin's own change
    assert _verdict([_alert("state_change", Severity.MEDIUM, probe="feeRecipient()")])[0] == []
    # A flash loan next to a blocking outcome stays a note; the outcome is what declines.
    assert _verdict([_alert("flash_loan", Severity.HIGH), _alert("reentrancy_pattern", Severity.CRITICAL)]) == (
        ["reentrancy_pattern"], ["flash_loan_observed"], None)
    # A new contract is sent to the hold path only for an amount that needs an attestation.
    assert _verdict(fresh=True, outflow=5 * ETH) == (["fresh_contract_caller"], [], "hold")
    assert _verdict(fresh=True, outflow=5 * ETH - 1) == ([], [], None)
    # Privileged functions: the contract's admins only.
    set_fee = M.selector("setFee(uint256)")
    assert _verdict(selector=set_fee)[0] == ["privileged_untrusted_caller"]
    assert _verdict(selector=set_fee, account=ADMIN)[0] == []
    # Reverts: always a decline, a hold route only for the "too much at once" errors.
    cap = {"name": "BlockOutflowCapExceeded", "signature": "BlockOutflowCapExceeded(uint256,uint256)",
           "args": {"attempted": 1, "cap": 0}}
    assert _verdict(ok=False, revert=cap) == (["simulation_reverted", "hold_required"], [], "hold")
    assert _verdict(ok=False, revert={"name": "GuardReentrancy", "signature": "GuardReentrancy()", "args": {}}) == (
        ["simulation_reverted"], [], None)


# ------------------------------------------------------------------ against a deployed guard
def test_digest_equals_the_contracts_digest(fw):
    for name in ("GuardedVault", "GuardedLender"):
        guard = D.guard(fw.w3, fw.dep.contracts[name])
        att = sample_attestation(guard.address)
        assert att.digest(fw.dep.chain_id) == bytes(guard.functions.attestationDigest(att.as_tuple()).call())
        assert domain_separator(fw.dep.chain_id, guard.address) == bytes(guard.functions.domainSeparator().call())
    assert sample_attestation(fw.dep.contracts["GuardedVault"]).digest(fw.dep.chain_id) != att.digest(fw.dep.chain_id)


def test_large_withdrawal_needs_an_attestation_and_the_screener_issues_one(fw, screener, vault):
    w3, alice = fw.w3, fw.dep.roles["alice"]
    guard = D.guard(w3, vault.address)
    recipient = vault.functions.feeRecipient().call()
    amount, data = 6 * ETH, withdraw(vault, 6 * ETH)

    direct = send_raw(w3, alice, vault.address, data)
    assert direct["status"] == 0 and revert_name(w3, direct) == "AttestationRequired"
    assert vault.functions.balanceOf(alice).call() == 30 * ETH

    decision = screener.screen(vault.address, alice, data)
    wire = decision.to_json()
    json.dumps(wire)
    assert list(wire) == DECISION_KEYS and list(wire["simulation"]) == SIMULATION_KEYS
    assert list(wire["attestation"]) == ATTESTATION_KEYS
    assert wire["decision"] == "approve" and wire["route"] is None and wire["reasons"] == []
    assert wire["guard"] == vault.address and wire["guard_name"] == "GuardedVault" and wire["account"] == alice
    assert wire["selector"] == WITHDRAW and wire["function"] == "withdraw(uint256)"
    assert wire["simulation"]["ok"] is True and wire["simulation"]["revert"] is None
    assert wire["simulation"]["outflow_wei"] == str(amount) and wire["simulation"]["gas_used"] > 21_000
    assert isinstance(wire["attestation"]["value"], str) and isinstance(wire["attestation"]["nonce"], str)
    assert isinstance(wire["latency_ms"], int) and isinstance(wire["t"], float)
    att = Attestation.from_json(wire["attestation"])
    assert att.covers(alice, data, 0) and att.target == vault.address
    assert recover_signers(att, fw.dep.chain_id, wire["signatures"]) == [K.dev_account("attester").address]
    head, upcoming = w3.eth.get_block("latest"), w3.eth.get_block("pending")
    assert head["timestamp"] + screener.ttl_seconds <= att.deadline <= upcoming["timestamp"] + screener.ttl_seconds
    assert att.max_block == head["number"] + screener.block_window
    assert guard.functions.nonceUsed(att.nonce).call() is False     # screening sent nothing to the chain

    alice_before, recipient_before = w3.eth.get_balance(alice), w3.eth.get_balance(recipient)
    receipt = execute(w3, decision)
    assert receipt["status"] == 1
    consumed = guard.events.AttestationConsumed().process_receipt(receipt, errors=DISCARD)
    assert len(consumed) == 1
    assert consumed[0]["args"]["account"] == alice and consumed[0]["args"]["outflow"] == amount
    fee = amount * FEE_BPS // 10_000
    assert w3.eth.get_balance(alice) - alice_before + gas_cost(receipt) == amount - fee
    assert w3.eth.get_balance(recipient) - recipient_before == fee
    assert vault.functions.balanceOf(alice).call() == 24 * ETH
    assert guard.functions.nonceUsed(att.nonce).call() is True


def test_value_is_part_of_the_attested_call(fw, screener, vault):
    w3, alice = fw.w3, fw.dep.roles["alice"]
    deposit = vault.encode_abi("deposit", [])
    decision = screener.screen(vault.address, alice, deposit, 3 * ETH)
    assert decision.approved and decision.attestation["value"] == str(3 * ETH)
    assert codes(decision) == ["attestation_not_required"]       # a deposit takes nothing out
    assert decision.simulation.outflow_wei == "0"
    assert execute(w3, decision)["status"] == 1                   # msg.value reaches the vault through attestedCall
    assert vault.functions.balanceOf(alice).call() == 33 * ETH

    # More than the account owns: the node refuses the transaction, which is the caller's problem.
    unaffordable = screener.screen(vault.address, alice, deposit, 20_000 * ETH)
    assert_declined(unaffordable)
    assert codes(unaffordable) == ["call_rejected"] and unaffordable.route is None
    assert "Insufficient funds" in unaffordable.reason("call_rejected").detail


def test_attestation_is_single_use_and_expires_by_time_and_by_block(fw, screener, vault):
    w3, alice = fw.w3, fw.dep.roles["alice"]
    data = withdraw(vault, 6 * ETH)

    used = screener.screen(vault.address, alice, data)
    assert execute(w3, used)["status"] == 1
    replay = execute(w3, used)
    assert replay["status"] == 0 and revert_name(w3, replay) == "AttestationReplayed"

    late = screener.screen(vault.address, alice, data)
    assert late.approved
    D.warp(w3, screener.ttl_seconds + 60)
    receipt = execute(w3, late)
    assert receipt["status"] == 0 and revert_name(w3, receipt) == "AttestationExpired"
    assert receipt["blockNumber"] <= late.attestation["maxBlock"]            # it was the clock, not the block bound

    stale = screener.screen(vault.address, alice, data)
    assert stale.approved
    D.mine(w3, screener.block_window + 1)
    receipt = execute(w3, stale)
    assert receipt["status"] == 0 and revert_name(w3, receipt) == "AttestationExpired"
    assert w3.eth.get_block(receipt["blockNumber"])["timestamp"] <= stale.attestation["deadline"]   # the block bound
    assert vault.functions.balanceOf(alice).call() == 24 * ETH              # only the first one paid out


def test_attestation_is_bound_to_the_account_and_the_exact_call(fw, screener, vault):
    w3, alice, bob = fw.w3, fw.dep.roles["alice"], fw.dep.roles["bob"]
    guard = D.guard(w3, vault.address)
    decision = screener.screen(vault.address, alice, withdraw(vault, 6 * ETH))
    att, signatures = decision.stage_args()

    stolen = send_raw(w3, bob, vault.address, decision.attested_calldata)     # bob has 20 ETH of his own in the vault
    assert stolen["status"] == 0 and revert_name(w3, stolen) == "AttestationRequired"

    more = bytes.fromhex(withdraw(vault, 7 * ETH)[2:])
    stretched = send_raw(w3, alice, vault.address, guard.encode_abi("attestedCall", [att, signatures, more]))
    assert stretched["status"] == 0 and revert_name(w3, stretched) == "AttestationRequired"

    original = Attestation.from_json(decision.attestation)
    rewritten = Attestation.for_call(alice, vault.address, more, 0, nonce=original.nonce, deadline=original.deadline,
                                     max_block=original.max_block)
    forged = send_raw(w3, alice, vault.address,
                      guard.encode_abi("attestedCall", [rewritten.as_tuple(), signatures, more]))
    assert forged["status"] == 0 and revert_name(w3, forged) == "AttestationBadSignature"

    assert vault.functions.balanceOf(bob).call() == 20 * ETH and vault.functions.balanceOf(alice).call() == 30 * ETH
    assert execute(w3, decision)["status"] == 1                               # none of the misuse burned it
    assert vault.functions.balanceOf(alice).call() == 24 * ETH


def test_amount_over_the_direct_limit_is_routed_to_the_hold_path(fw, screener, vault):
    w3, alice, whale = fw.w3, fw.dep.roles["alice"], fw.dep.roles["whale"]
    at_threshold = screener.screen(vault.address, alice, withdraw(vault, 25 * ETH))
    assert_declined(at_threshold)
    assert at_threshold.route == "hold" and codes(at_threshold) == ["simulation_reverted", "hold_required"]
    assert at_threshold.simulation.revert == {"name": "HoldRequired", "signature": "HoldRequired(uint256,uint256)",
                                              "args": {"attempted": str(25 * ETH), "threshold": str(25 * ETH)}}
    assert at_threshold.reason("simulation_reverted").detail.startswith("HoldRequired(attempted=")
    assert "directly" in at_threshold.reason("hold_required").detail
    assert at_threshold.simulation.outflow_wei == "0"
    assert [list(r) for r in at_threshold.to_json()["reasons"]] == [["code", "detail", "detector", "severity"]] * 2

    # The whale's deposit dates from an earlier outflow window, so all of it is counted: 45 ETH against
    # a transaction cap of 20% of the 200 ETH the window opens on.
    over_cap = screener.screen(vault.address, whale, withdraw(vault, 45 * ETH))
    assert_declined(over_cap)
    assert over_cap.route == "hold" and over_cap.simulation.revert == {
        "name": "TxOutflowCapExceeded", "signature": "TxOutflowCapExceeded(uint256,uint256)",
        "args": {"attempted": str(45 * ETH), "cap": str(40 * ETH)}}

    # The route is real: the same amount leaves through a hold, with no screener involved.
    D.send(w3, vault.functions.requestWithdraw(25 * ETH), alice)
    hold = D.guard(w3, vault.address).functions.getHold(1).call()
    assert hold[0] == alice and hold[1] == 25 * ETH


def test_own_deposit_of_the_window_is_not_counted_against_the_caps_but_the_thresholds_are_gross(fw, screener, vault):
    w3, whale = fw.w3, fw.dep.roles["whale"]
    guard = D.guard(w3, vault.address)
    # 45 ETH put in during this window. Taking 45 ETH out again is then no business of the caps ...
    D.send(w3, vault.functions.deposit(), whale, value=45 * ETH)
    D.mine(w3)   # a deposit of 5 ETH or more bars an exit in its own block; the screener looks at the next one
    own = screener.screen(vault.address, whale, withdraw(vault, 45 * ETH))
    assert_declined(own)
    # ... but the thresholds look at the size of the exit, whoever's money it is: at 25 ETH it is a hold.
    assert own.simulation.revert == {"name": "HoldRequired", "signature": "HoldRequired(uint256,uint256)",
                                     "args": {"attempted": str(45 * ETH), "threshold": str(25 * ETH)}}
    assert own.route == "hold" and codes(own) == ["simulation_reverted", "hold_required"]

    # Under the hold threshold the same account gets an attestation for 20 ETH, and the withdrawal uses
    # none of the cap budget everybody shares: the window's counter stays where it was.
    decision = screener.screen(vault.address, whale, withdraw(vault, 20 * ETH))
    assert decision.approved and decision.simulation.outflow_wei == str(20 * ETH)
    assert execute(w3, decision)["status"] == 1
    assert guard.functions.capUsage().call()[2][0] == 0
    # Money from an earlier window is counted. Two more withdrawals of 20 ETH: the 45 ETH of this window
    # cover the first two and 5 ETH of the third, and the remaining 15 ETH come out of what the whale
    # deposited before the window opened.
    for _ in range(2):
        assert execute(w3, screener.screen(vault.address, whale, withdraw(vault, 20 * ETH)))["status"] == 1
    assert guard.functions.capUsage().call()[2][0] == 15 * ETH


def test_reentrancy_attacker_is_declined_and_the_open_twin_shows_why(fw, screener, vault):
    w3, attacker = fw.w3, fw.dep.roles["attacker"]
    open_vault = fw.contract("OpenVault")
    stake = 20 * ETH
    on_guarded = deploy(w3, "ReentrancyAttacker", attacker, vault.address)
    on_open = deploy(w3, "ReentrancyAttacker", attacker, open_vault.address)
    for contract in (on_guarded, on_open):
        D.send(w3, contract.functions.prime(), attacker, value=stake)
    D.mine(w3)   # the deposit is now in an earlier block than the withdrawal

    decision = screener.screen(vault.address, on_guarded.address, withdraw(vault, stake))
    assert_declined(decision)
    assert decision.reason("simulation_reverted").detail == "GuardReentrancy()"
    evidence = decision.reason("reentrancy_pattern")
    assert evidence is not None and evidence.detector == "reentrancy_pattern"
    assert evidence.severity in ("high", "critical") and "called again" in evidence.detail
    assert [a.detector for a in decision.simulation.alerts] == ["reentrancy_pattern"]
    assert list(decision.to_json()["simulation"]["alerts"][0]) == ["detector", "severity", "risk_score", "title",
                                                                   "suspected_behavior"]
    assert decision.route is None                      # not a question of size: no hold route
    assert w3.eth.get_balance(vault.address) == 220 * ETH

    # The same withdrawal, same code, without the guard: the stake comes back eleven times.
    D.send(w3, on_open.functions.attack(), attacker, gas=3_000_000)
    assert w3.eth.get_balance(open_vault.address) == 0
    assert w3.eth.get_balance(on_open.address) > 10 * stake


def test_privileged_function_only_with_an_attestation_and_only_for_an_admin(fw, screener, vault):
    w3, attacker, bob = fw.w3, fw.dep.roles["attacker"], fw.dep.roles["bob"]
    owner = vault.functions.owner().call()
    recipient = vault.functions.feeRecipient().call()

    hijack = screener.screen(vault.address, attacker, vault.encode_abi("setFeeRecipient", [attacker]))
    assert_declined(hijack)
    assert hijack.function == "setFeeRecipient(address)" and hijack.route is None
    assert codes(hijack) == ["privileged_untrusted_caller", "simulation_reverted"]
    # The vault code has no access control here; the guard's own invariant refuses it as well.
    assert hijack.reason("simulation_reverted").detail == "InvariantViolated(id=admin-auth)"
    probe = screener.screen(vault.address, attacker, vault.encode_abi("setFee", [1_000]))
    assert_declined(probe)
    assert codes(probe) == ["privileged_untrusted_caller", "simulation_reverted"]
    assert probe.simulation.revert["name"] == "NotOwner"

    data = vault.encode_abi("setFeeRecipient", [bob])
    direct = send_raw(w3, owner, vault.address, data)
    assert direct["status"] == 0 and revert_name(w3, direct) == "AttestationRequired"
    assert vault.functions.feeRecipient().call() == recipient

    approved = screener.screen(vault.address, owner, data)
    assert approved.approved and approved.reasons == []
    assert execute(w3, approved)["status"] == 1
    assert vault.functions.feeRecipient().call() == bob
    assert D.guard(w3, vault.address).functions.nonceUsed(int(approved.attestation["nonce"])).call() is True


def test_routed_call_is_attested_for_the_router_and_only_serves_the_user_it_names(fw, screener, vault):
    w3, alice, bob = fw.w3, fw.dep.roles["alice"], fw.dep.roles["bob"]
    router = fw.contract("DemoRouter")
    guard = D.guard(w3, vault.address)
    for user in (alice, bob):
        D.send(w3, router.functions.deposit(), user, value=10 * ETH)
    D.mine(w3)
    amount = 8 * ETH
    bare = withdraw(vault, amount)
    # What the router sends to the vault for bob: the 36-byte withdraw call, then bob as one 32-byte word.
    data = bytes(router.functions.withdrawCallData(bob, amount).call())
    assert len(data) == 68 and data[:36] == bytes.fromhex(bare[2:]) and int.from_bytes(data[36:], "big") == int(bob, 16)
    assert routed_call_data(bare, bob) == data != routed_call_data(bare, alice)
    with pytest.raises(ValueError):
        routed_call_data(bare, "not an address")

    # The router was deployed a few blocks ago. A new contract moving this much goes to the hold path...
    fresh = screener.screen(vault.address, router.address, data)
    assert_declined(fresh)
    assert codes(fresh) == ["fresh_contract_caller"] and fresh.route == "hold"
    assert fresh.simulation.ok is True and fresh.simulation.outflow_wei == str(amount)
    # ...while a small call from the same new contract is nobody's business.
    small = screener.screen(vault.address, router.address, router.functions.withdrawCallData(bob, 1 * ETH).call())
    assert small.approved and codes(small) == ["attestation_not_required"]

    D.mine(w3, screener.fresh_blocks + 5)
    decision = screener.screen(vault.address, router.address, data)
    assert decision.approved and decision.account == router.address and decision.function == "withdraw(uint256)"
    assert decision.attestation["account"] == router.address and decision.attestation["value"] == "0"
    assert decision.attestation["selector"] == WITHDRAW
    att = Attestation.from_json(decision.attestation)
    assert att.call_data_hash == bytes(Web3.keccak(data))
    assert att.covers(router.address, data) and not att.covers(router.address, bare)

    # To the vault alice and bob are the same account, the router. The attestation still only serves
    # bob: the router builds its call from its own caller's address, and alice's call has another hash.
    attested = router.encode_abi("withdrawAttested", [amount, *decision.stage_args()])
    stolen = send_raw(w3, alice, router.address, attested)
    assert stolen["status"] == 0 and revert_name(w3, stolen) == "AttestationRequired"
    assert router.functions.depositOf(alice).call() == 10 * ETH
    assert guard.functions.nonceUsed(att.nonce).call() is False        # and trying did not burn it

    # An attestation over the bare 36-byte call, which is what guard v1 took, matches no call of the router.
    head = w3.eth.get_block("latest")
    v1_style = Attestation.for_call(router.address, vault.address, bare, nonce=7, deadline=head["timestamp"] + 600,
                                    max_block=head["number"] + 20)
    unusable = send_raw(w3, bob, router.address, router.encode_abi("withdrawAttested", [
        amount, *stage_args(v1_style, sign(v1_style, fw.dep.chain_id, K.dev_account("attester")))]))
    assert unusable["status"] == 0 and revert_name(w3, unusable) == "AttestationRequired"
    assert router.functions.depositOf(bob).call() == 10 * ETH

    before = w3.eth.get_balance(bob)
    receipt = send_raw(w3, bob, router.address, attested)
    assert receipt["status"] == 1
    fee = amount * FEE_BPS // 10_000
    assert w3.eth.get_balance(bob) - before + gas_cost(receipt) == amount - fee
    assert router.functions.depositOf(bob).call() == 2 * ETH and router.functions.depositOf(alice).call() == 10 * ETH
    consumed = guard.events.AttestationConsumed().process_receipt(receipt, errors=DISCARD)
    assert len(consumed) == 1 and consumed[0]["args"]["account"] == router.address
    assert guard.functions.nonceUsed(att.nonce).call() is True


def _borrower_with_collateral(fw, tokens: int = 40_000 * ETH) -> str:
    w3, bob = fw.w3, fw.dep.roles["bob"]
    token, lender = fw.contract("DemoToken"), fw.contract("GuardedLender")
    D.send(w3, token.functions.mint(bob, tokens), fw.dep.roles["governance"])
    D.send(w3, token.functions.approve(lender.address, tokens), bob)
    D.send(w3, lender.functions.postCollateral(tokens), bob)
    D.mine(w3)
    return bob


def test_lender_borrow_is_attested_until_the_pool_price_leaves_the_feed(fw, screener):
    w3, lender, pool = fw.w3, fw.contract("GuardedLender"), fw.contract("SpotPool")
    bob = _borrower_with_collateral(fw)       # worth 40 ETH at the feed price: a 20 ETH borrow limit
    data = lender.encode_abi("borrow", [6 * ETH])

    direct = send_raw(w3, bob, lender.address, data)
    assert direct["status"] == 0 and revert_name(w3, direct) == "AttestationRequired"

    decision = screener.screen(lender.address, bob, data)
    assert decision.approved and decision.guard_name == "GuardedLender" and decision.function == "borrow(uint256)"
    assert decision.simulation.outflow_wei == str(6 * ETH)
    before = w3.eth.get_balance(bob)
    receipt = execute(w3, decision)
    assert receipt["status"] == 1
    assert w3.eth.get_balance(bob) - before + gas_cost(receipt) == 6 * ETH
    assert lender.functions.debtOf(bob).call() == 6 * ETH

    # Someone buys the collateral token up in the pool: spot is now about 21% above the feed.
    D.send(w3, pool.functions.swapEthForToken(0), fw.dep.roles["whale"], value=10 * ETH)
    D.mine(w3)
    declined = screener.screen(lender.address, bob, data)
    assert_declined(declined)
    assert codes(declined) == ["simulation_reverted"] and declined.route is None
    assert declined.simulation.revert["name"] == "OracleDeviation"
    assert declined.simulation.revert["args"]["feed"] == D.FAIR_PRICE
    assert declined.simulation.revert["args"]["spot"] == pool.functions.spotPrice().call() > D.FAIR_PRICE
    assert declined.reason("simulation_reverted").detail.startswith("OracleDeviation(spot=")
    assert lender.functions.debtOf(bob).call() == 6 * ETH


def test_quorum_of_attesters(fw):
    w3, alice = fw.w3, fw.dep.roles["alice"]
    held = [K.dev_account(role) for role in ("attester", "routerOperator", "spare")]
    dep = D.deploy_demo(w3, fw.url, attesters=[a.address for a in held], quorum=2)
    vault = D.contract(w3, "GuardedVault", dep.contracts["GuardedVault"])
    guard = D.guard(w3, vault.address)
    data = withdraw(vault, 6 * ETH)

    two = Screener.from_deployment(dep, signers=held[:2])
    decision = two.screen(vault.address, alice, data)
    assert decision.approved
    att = Attestation.from_json(decision.attestation)
    signers = recover_signers(att, dep.chain_id, decision.signatures)
    assert signers == sorted((a.address for a in held[:2]), key=lambda a: int(a, 16))
    assert execute(w3, decision)["status"] == 1
    assert guard.functions.nonceUsed(att.nonce).call() is True

    for keys in ([held[2]], [held[0], K.dev_account("guardian")]):      # one member; one member and an outsider
        short = Screener.from_deployment(dep, signers=keys).screen(vault.address, alice, data)
        assert_declined(short)
        assert codes(short) == ["quorum_unavailable"] and short.route == "hold"
        assert short.simulation.ok is False and short.simulation.gas_used == 0

    # And the contract agrees that one signature is not enough.
    head = w3.eth.get_block("latest")
    lone = Attestation.for_call(alice, vault.address, data, nonce=1, deadline=head["timestamp"] + 120,
                                max_block=head["number"] + 20)
    receipt = send_raw(w3, alice, vault.address,
                       "0x" + encode_attested_call(lone, sign(lone, dep.chain_id, held[0]), data).hex())
    assert receipt["status"] == 0 and revert_name(w3, receipt) == "AttestationBadSignature"


def test_rate_limit_per_account_and_per_client(fw, vault, monkeypatch):
    alice, bob, whale = (fw.dep.roles[r] for r in ("alice", "bob", "whale"))
    clock = Clock()
    screener = Screener.from_deployment(fw.dep, requests_per_minute=2, clock=clock)
    small = withdraw(vault, 1 * ETH)
    assert screener.screen(vault.address, alice, small).approved
    assert screener.screen(vault.address, alice, small).approved

    with monkeypatch.context() as patched:   # a refused request must cost nothing: no fork, no chain read
        patched.setattr(S, "Fork", lambda *a, **k: pytest.fail("a rate-limited request was simulated"))
        patched.setattr(screener, "_chain_state", lambda *a, **k: pytest.fail("a rate-limited request read the chain"))
        limited = screener.screen(vault.address, alice, small)
    assert_declined(limited)
    assert codes(limited) == ["rate_limited"] and "last minute" in limited.reason("rate_limited").detail
    assert limited.simulation.model_dump() == S.Simulation().model_dump() and limited.simulation.block == 0
    assert list(limited.to_json()) == DECISION_KEYS

    assert screener.screen(vault.address, bob, small).approved          # the limit is per account
    clock.now += 61
    assert screener.screen(vault.address, alice, small).approved        # and the window slides

    # An optional second key (the remote address) limits one client across accounts.
    assert screener.screen(vault.address, whale, small, client="203.0.113.7").approved
    assert screener.screen(vault.address, bob, small, client="203.0.113.7").approved
    shared = screener.screen(vault.address, fw.dep.roles["attacker"], small, client="203.0.113.7")
    assert codes(shared) == ["rate_limited"] and "this client" in shared.reason("rate_limited").detail


def test_cooldown_after_declines_in_a_row(fw, vault):
    alice, bob = fw.dep.roles["alice"], fw.dep.roles["bob"]
    clock = Clock()
    screener = Screener.from_deployment(fw.dep, decline_streak=2, cooldown_seconds=30, clock=clock)
    too_much, fine = withdraw(vault, 25 * ETH), withdraw(vault, 6 * ETH)
    assert codes(screener.screen(vault.address, alice, too_much))[0] == "simulation_reverted"
    assert codes(screener.screen(vault.address, alice, too_much))[0] == "simulation_reverted"

    cooling = screener.screen(vault.address, alice, fine)                # even a request that would pass
    assert_declined(cooling)
    assert codes(cooling) == ["rate_limited"] and "cooling down" in cooling.reason("rate_limited").detail
    assert screener.screen(vault.address, bob, fine).approved            # someone else is not affected

    clock.now += 31
    assert screener.screen(vault.address, alice, fine).approved          # an approval ends the streak
    assert codes(screener.screen(vault.address, alice, too_much))[0] == "simulation_reverted"
    assert screener.screen(vault.address, alice, fine).approved          # one decline is not a streak


def test_offline_switch_leaves_small_traffic_and_the_hold_path_working(fw, screener, vault):
    w3, alice = fw.w3, fw.dep.roles["alice"]
    large = withdraw(vault, 6 * ETH)
    screener.enabled = False
    with pytest.raises(ScreenerOffline):
        screener.screen(vault.address, alice, large)
    assert screener.decisions() == [] and screener.status()["enabled"] is False

    D.send(w3, vault.functions.withdraw(1 * ETH), alice)                 # below the threshold: no attestation
    D.send(w3, vault.functions.requestWithdraw(10 * ETH), alice)         # the hold path: no attestation
    assert D.guard(w3, vault.address).functions.holdCount().call() == 1
    blocked = send_raw(w3, alice, vault.address, large)                  # the large direct exit fails closed
    assert blocked["status"] == 0 and revert_name(w3, blocked) == "AttestationRequired"
    assert vault.functions.balanceOf(alice).call() == 19 * ETH

    screener.enabled = True
    back = screener.screen(vault.address, alice, large)
    assert back.approved and execute(w3, back)["status"] == 1


def test_decisions_are_logged_newest_first_and_emitted(fw, vault, tmp_path):
    alice, bob = fw.dep.roles["alice"], fw.dep.roles["bob"]
    path = tmp_path / "audit" / "decisions.jsonl"
    screener = Screener.from_deployment(fw.dep, log_path=path, log_size=2)
    seen: list[tuple[str, dict]] = []
    with events.capture(lambda kind, data: seen.append((kind, data))):
        first = screener.screen(vault.address, alice, withdraw(vault, 6 * ETH))
        second = screener.screen(vault.address, alice, withdraw(vault, 25 * ETH))
        third = screener.screen(vault.address, bob, withdraw(vault, 6 * ETH))
    assert [kind for kind, _ in seen] == ["firewall.decision"] * 3     # and nothing from the simulated monitor run
    assert [data["decision"] for _, data in seen] == [first.to_json(), second.to_json(), third.to_json()]

    assert screener.decisions() == [third.to_json(), second.to_json()]  # bounded, newest first
    assert screener.decisions(limit=1) == [third.to_json()]
    assert [json.loads(line) for line in path.read_text().splitlines()] == [d.to_json() for d in (first, second, third)]
    assert screener.status()["decisions"] == {"approve": 2, "decline": 1}
    assert len({first.id, second.id, third.id}) == 3


def test_malformed_requests_are_value_errors(fw, screener, vault):
    alice = fw.dep.roles["alice"]
    good = withdraw(vault, 6 * ETH)
    bad_requests = [
        (fw.dep.contracts["OpenVault"], alice, good, 0),      # not a guard this screener serves
        ("0x1234", alice, good, 0),
        (vault.address, "not an address", good, 0),
        (vault.address, "0x" + "00" * 20, good, 0),
        (vault.address, alice, "0x2e1a", 0),                  # no selector
        (vault.address, alice, "0xzz", 0),
        (vault.address, alice, None, 0),
        (vault.address, alice, good, -1),
        (vault.address, alice, good, 2 ** 256),
        (vault.address, alice, good, "a lot"),
        (vault.address, alice, good, True),
    ]
    for guard, sender, data, value in bad_requests:
        with pytest.raises(ValueError):
            screener.screen(guard, sender, data, value)
    assert screener.decisions() == []
    with pytest.raises(ValueError):
        Screener(fw.url, [])
    # Lower-case addresses and string amounts are fine.
    assert screener.screen(vault.address.lower(), alice.lower(), bytes.fromhex(good[2:]), "0").approved


def test_fails_closed_when_it_cannot_simulate(fw, vault, monkeypatch):
    alice = fw.dep.roles["alice"]
    screener = Screener.from_deployment(fw.dep, decline_streak=1)

    class NoFork:
        def __init__(self, *args, **kwargs):
            raise ForkError("anvil (Foundry) is not installed")

    monkeypatch.setattr(S, "Fork", NoFork)
    decision = screener.screen(vault.address, alice, withdraw(vault, 6 * ETH))
    assert_declined(decision)
    assert codes(decision) == ["simulation_unavailable"] and decision.route == "hold"
    detail = decision.reason("simulation_unavailable").detail
    assert "ForkError" in detail and "anvil" not in detail     # the kind of failure, not its message
    admin_call = screener.screen(vault.address, alice, vault.encode_abi("setFee", [10]))
    assert codes(admin_call) == ["simulation_unavailable"] and admin_call.route is None   # no hold path for those
    monkeypatch.undo()
    # The screener's own outage is not held against the caller: no cool-down follows.
    assert screener.screen(vault.address, alice, withdraw(vault, 6 * ETH)).approved


def test_deadline_and_simulation_follow_the_chain_clock_on_a_quiet_chain(fw, screener, vault):
    w3, alice = fw.w3, fw.dep.roles["alice"]
    lender = fw.contract("GuardedLender")
    bob = _borrower_with_collateral(fw)

    # Ten minutes pass on the node with no block. The latest block is now far behind chain time.
    w3.provider.make_request("evm_increaseTime", [600])
    stale_head = w3.eth.get_block("latest")["timestamp"]
    decision = screener.screen(vault.address, alice, withdraw(vault, 6 * ETH))
    assert decision.approved and decision.attestation["deadline"] >= stale_head + 600
    receipt = execute(w3, decision)
    assert receipt["status"] == 1                                         # dated from the old block it would be expired
    landed = w3.eth.get_block(receipt["blockNumber"])["timestamp"]
    assert stale_head + 600 <= landed <= decision.attestation["deadline"]

    # Over an hour passes: the price feed is now older than the lender accepts. The simulation has to
    # run at the time the call would run, or it would approve a borrow the contract then refuses.
    w3.provider.make_request("evm_increaseTime", [4_000])
    borrow = screener.screen(lender.address, bob, lender.encode_abi("borrow", [6 * ETH]))
    assert_declined(borrow)
    assert borrow.simulation.revert["name"] == "OracleStale"


def test_concurrent_requests_get_distinct_nonces_and_all_execute(fw, screener, vault):
    w3 = fw.w3
    accounts = [fw.dep.roles[r] for r in ("alice", "bob", "whale")]
    data = withdraw(vault, 6 * ETH)
    with ThreadPoolExecutor(3) as pool:
        decisions = list(pool.map(lambda account: screener.screen(vault.address, account, data), accounts))
    assert all(d.approved for d in decisions) and [d.account for d in decisions] == accounts
    nonces = [int(d.attestation["nonce"]) for d in decisions]
    assert len(set(nonces)) == 3 and len({n >> 8 for n in nonces}) == 1
    for decision in decisions:
        assert execute(w3, decision)["status"] == 1
    assert len(screener.decisions()) == 3


def test_development_keys_are_refused_off_the_sandbox(fw, monkeypatch):
    monkeypatch.setattr(K, "is_sandbox", lambda rpc_url, chain_id: False)
    monkeypatch.delenv("BREACHZERO_FIREWALL_ATTESTER_KEY", raising=False)
    with pytest.raises(PolicyViolation):
        Screener.from_deployment(fw.dep)                                  # no key configured
    with pytest.raises(PolicyViolation):
        Screener.from_deployment(fw.dep, signers=[K.dev_account("attester")])
    own = Account.create()
    monkeypatch.setenv("BREACHZERO_FIREWALL_ATTESTER_KEY", own.key.hex())
    assert Screener.from_deployment(fw.dep).status()["signers"] == [own.address]


def test_latency_of_an_approval_and_a_decline(fw, vault):
    alice = fw.dep.roles["alice"]
    screener = Screener.from_deployment(fw.dep, decline_streak=None)
    approvals = [screener.screen(vault.address, alice, withdraw(vault, 6 * ETH)) for _ in range(5)]
    declines = [screener.screen(vault.address, alice, withdraw(vault, 25 * ETH)) for _ in range(5)]
    assert all(d.approved for d in approvals) and not any(d.approved for d in declines)
    approve_ms = statistics.median(d.latency_ms for d in approvals)
    decline_ms = statistics.median(d.latency_ms for d in declines)
    print(f"\nscreener latency (median of 5, local fork): approve {approve_ms:.0f} ms, decline {decline_ms:.0f} ms")
    # A loose bound: this is here to catch a screener that hangs, not to benchmark the machine.
    assert approve_ms < 5_000 and decline_ms < 5_000
