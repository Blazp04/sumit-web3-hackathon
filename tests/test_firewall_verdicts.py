"""Layer 4, the verdict service, against the real guarded vault on a throwaway chain.

Every test asserts what the chain says afterwards, not only what the service returned: a verdict
that claims a hold was released is checked against the hold's status and the account's balance.
"""

from __future__ import annotations

import json
import time
import uuid

import pytest
from web3 import Web3
from web3.exceptions import ContractCustomError
from web3.logs import DISCARD

from breachzero import events
from breachzero.firewall import abi as A
from breachzero.firewall import deploy as D
from breachzero.firewall import keys
from breachzero.firewall.verdicts import VerdictPolicy, VerdictService, chain_now, decide, hold_digest
from breachzero.models import Alert, Severity

ETH = D.ETH
PENDING, RELEASED, CANCELLED = 1, 2, 3
FEE_BPS = 50   # VaultCore.feeBps: a released hold pays the vault's ordinary withdrawal fee
VERDICT_KEYS = {"id", "t", "guard", "guard_name", "hold_id", "account", "amount_wei", "scope", "forced", "release_at",
                "verdict", "reasons", "executed", "proposed", "tx", "finalize_tx", "simulation"}


# ------------------------------------------------------------------ helpers
def net(amount: int) -> int:
    return amount - amount * FEE_BPS // 10_000


def hold_of(vault, hold_id: int) -> dict:
    fields = ("account", "amount", "requested_at", "release_at", "scope", "status", "forced", "approved")
    return dict(zip(fields, vault.functions.getHold(hold_id).call()))


def revert_name(fn, sender: str) -> str:
    """The named error a call reverts with."""
    with pytest.raises(ContractCustomError) as caught:
        fn.call({"from": sender})
    return A.decode_error(caught.value.data)["name"]


def request(fw, who: str, amount: int) -> dict:
    """`who` asks the guarded vault to hold `amount` for withdrawal; returns the receipt."""
    return D.send(fw.w3, fw.contract("GuardedVault").functions.requestWithdraw(amount), fw.dep.roles[who])


def codes(verdict: dict) -> list[str]:
    return [r["code"] for r in verdict["reasons"]]


def digest_of(vault, hold_id: int) -> bytes:
    """The guard's own `holdDigest(id)`: what a verdict has to carry next to the id."""
    return bytes(vault.functions.holdDigest(hold_id).call())


def call_data(fw, tx_hash: str) -> str:
    return Web3.to_hex(fw.w3.eth.get_transaction(tx_hash)["input"])


def cancel_reason(fw, tx_hash: str) -> str:
    """The short code the HoldCancelled event of a transaction carries on-chain."""
    receipt = fw.w3.eth.get_transaction_receipt(tx_hash)
    [cancelled] = fw.contract("GuardedVault").events.HoldCancelled().process_receipt(receipt, errors=DISCARD)
    return A.scope_name(cancelled["args"]["reason"])


def forwarder_init(target: str) -> str:
    """Creation code of a 52-byte contract that forwards every call, with its value, to `target`,
    passes the result or the revert back, and accepts plain ETH.

    It stands in for "a contract somebody deployed a moment ago": to the vault it is the caller,
    and so the account of the hold. Hand-assembled so the test needs no compiler and no artifact
    of another suite.
    """
    runtime = (
        "36600557" "00"                    # no calldata (a plain payment): STOP
        "5b" "365f5f37"                    # copy the calldata to memory
        "5f5f365f34"                       # CALL arguments: no return buffer, calldata, callvalue
        "73" + target[2:].lower() +        # PUSH20 target
        "5af1"                             # CALL with all gas
        "3d5f5f3e"                         # copy whatever came back
        "603057" "3d5ffd"                  # failed: REVERT with it
        "5b" "3d5ff3"                      # succeeded: RETURN it
    )
    assert len(runtime) == 2 * 0x34
    return "0x" + "6034" "80" "6009" "5f" "39" "5f" "f3" + runtime   # copy the runtime out and return it


def deploy_forwarder(fw, deployer: str) -> str:
    receipt = fw.w3.eth.wait_for_transaction_receipt(
        fw.w3.eth.send_transaction({"from": deployer, "data": forwarder_init(fw.dep.contracts["GuardedVault"])}))
    assert receipt["status"] == 1
    return receipt["contractAddress"]


def through(fw, forwarder: str, sender: str, data: str, value: int = 0) -> dict:
    receipt = fw.w3.eth.wait_for_transaction_receipt(fw.w3.eth.send_transaction(
        {"from": sender, "to": forwarder, "data": data, "value": value, "gas": 500_000}))
    assert receipt["status"] == 1
    return dict(receipt)


def alert(detector: str, severity: Severity, **evidence) -> Alert:
    return Alert(id=f"AL-{uuid.uuid4().hex[:8]}", chain_id=31337, contract="0x" + "11" * 20, detector=detector,
                 severity=severity, risk_score=50, title=f"{detector} raised", suspected_behavior="constructed",
                 transactions=["0x" + "ab" * 32], block_number=1, evidence=evidence)


# ------------------------------------------------------------------ approve
def test_ordinary_large_hold_is_approved_and_paid(fw):
    w3, vault, alice = fw.w3, fw.contract("GuardedVault"), fw.dep.roles["alice"]
    svc = VerdictService.from_deployment(fw.dep)
    request(fw, "alice", 30 * ETH)
    assert hold_of(vault, 1)["status"] == PENDING and vault.functions.pendingHoldTotal().call() == 30 * ETH
    alice_before, treasury_before = w3.eth.get_balance(alice), w3.eth.get_balance(fw.dep.roles["spare"])

    [verdict] = svc.poll()

    assert verdict["verdict"] == "approve" and verdict["executed"] and verdict["proposed"] is None
    assert codes(verdict) == ["clean"]
    assert verdict["simulation"]["ok"] and verdict["simulation"]["revert"] is None
    assert verdict["simulation"]["at"] >= verdict["release_at"]   # the release was tried at the release time
    assert (verdict["hold_id"], verdict["account"], verdict["amount_wei"]) == (1, alice, str(30 * ETH))
    assert verdict["guard"] == vault.address and verdict["scope"] == "withdrawals" and not verdict["forced"]
    # On-chain: approved, released, and paid to the hold's own account less the vault fee.
    hold = hold_of(vault, 1)
    assert hold["status"] == RELEASED and hold["approved"]
    assert w3.eth.get_balance(alice) - alice_before == net(30 * ETH)
    assert w3.eth.get_balance(fw.dep.roles["spare"]) - treasury_before == 30 * ETH - net(30 * ETH)
    assert vault.functions.pendingHoldTotal().call() == 0 and w3.eth.get_balance(vault.address) == 170 * ETH
    # Both transactions were signed by the verdict signer's key and mined.
    for tx_hash in (verdict["tx"], verdict["finalize_tx"]):
        receipt = w3.eth.get_transaction_receipt(tx_hash)
        assert receipt["status"] == 1 and receipt["from"] == fw.dep.roles["verdictSigner"]
    # The approval named the hold by id and by the digest of the hold that was judged.
    assert call_data(fw, verdict["tx"]) == vault.encode_abi("approveHold", [1, digest_of(vault, 1)])
    assert svc.pending() == []


def test_hold_digest_is_the_guards_and_every_pending_hold_carries_it(fw):
    vault = fw.contract("GuardedVault")
    svc = VerdictService.from_deployment(fw.dep, enabled=False)
    request(fw, "alice", 12 * ETH)
    request(fw, "alice", 12 * ETH)     # the same account and amount again: only the request time differs
    request(fw, "bob", 7 * ETH)
    listed = svc.pending()
    assert [h["hold_id"] for h in listed] == [1, 2, 3]
    for entry in listed:
        hold = hold_of(vault, entry["hold_id"])
        computed = hold_digest(hold["account"], hold["amount"], hold["requested_at"], hold["scope"])
        assert computed == digest_of(vault, entry["hold_id"]) and entry["digest"] == "0x" + computed.hex()
    assert len({h["digest"] for h in listed}) == 3
    # The digest covers what never changes. A verdict that brings the release forward leaves it as it was.
    before = digest_of(vault, 1)
    D.send(fw.w3, vault.functions.approveHold(1, before), fw.dep.roles["verdictSigner"])
    assert hold_of(vault, 1)["approved"] and digest_of(vault, 1) == before


def test_without_auto_finalize_the_hold_is_approved_and_anyone_pays_it(fw):
    w3, vault, alice = fw.w3, fw.contract("GuardedVault"), fw.dep.roles["alice"]
    svc = VerdictService.from_deployment(fw.dep, auto_finalize=False)
    request(fw, "alice", 30 * ETH)
    [verdict] = svc.poll()
    assert verdict["verdict"] == "approve" and verdict["executed"] and verdict["finalize_tx"] is None
    hold = hold_of(vault, 1)
    assert hold["status"] == PENDING and hold["approved"] and hold["release_at"] <= chain_now(w3)
    [listed] = svc.pending()
    assert listed["releasable"] and listed["approved"] and listed["verdict"] == "approve"

    before = w3.eth.get_balance(alice)
    [release] = svc.finalize_due()
    assert release["executed"] and release["hold_id"] == 1
    assert hold_of(vault, 1)["status"] == RELEASED and w3.eth.get_balance(alice) - before == net(30 * ETH)


def test_run_loop_judges_holds_in_the_background(fw):
    vault = fw.contract("GuardedVault")
    svc = VerdictService.from_deployment(fw.dep)
    seen: list[str] = []
    with events.capture(lambda kind, data: seen.append(kind)):
        svc.start(interval=0.05)   # the thread reports to the sink of the context that started it
        try:
            request(fw, "alice", 30 * ETH)
            deadline = time.monotonic() + 20
            while not svc.verdicts() and time.monotonic() < deadline:
                time.sleep(0.05)
        finally:
            svc.stop()
    assert [v["verdict"] for v in svc.verdicts()] == ["approve"]
    assert hold_of(vault, 1)["status"] == RELEASED
    assert "firewall.verdict" in seen and svc.last_error is None


# ------------------------------------------------------------------ the service is off
def test_service_off_holds_still_release_after_the_delay(fw):
    w3, vault = fw.w3, fw.contract("GuardedVault")
    alice, bob, stranger = fw.dep.roles["alice"], fw.dep.roles["bob"], fw.dep.roles["routerOperator"]
    svc = VerdictService.from_deployment(fw.dep, enabled=False)
    signer_nonce = w3.eth.get_transaction_count(fw.dep.roles["verdictSigner"])
    request(fw, "alice", 30 * ETH)
    request(fw, "bob", 20 * ETH)

    assert svc.poll() == [] and svc.verdicts() == []          # switched off: it does nothing
    assert [h["hold_id"] for h in svc.pending()] == [1, 2]   # the holds are there all the same
    assert all(not h["releasable"] and h["verdict"] is None for h in svc.pending())
    assert hold_of(vault, 1)["status"] == PENDING and not hold_of(vault, 1)["approved"]
    # Before the delay nobody can release, not the account and not a stranger.
    assert revert_name(vault.functions.finalizeHold(1), alice) == "HoldNotReleasable"
    assert revert_name(vault.functions.finalizeHold(2), stranger) == "HoldNotReleasable"
    assert svc.finalize_due() == []
    assert w3.eth.get_transaction_count(fw.dep.roles["verdictSigner"]) == signer_nonce   # nothing was sent

    D.warp(w3, fw.dep.config["holdDelay"] + 1)
    # After it, anyone can. A third party's direct call pays bob ...
    bob_before = w3.eth.get_balance(bob)
    D.send(w3, vault.functions.finalizeHold(2), stranger)
    assert hold_of(vault, 2)["status"] == RELEASED and w3.eth.get_balance(bob) - bob_before == net(20 * ETH)
    # ... and the service's convenience call pays alice, although it is still switched off.
    alice_before = w3.eth.get_balance(alice)
    [release] = svc.finalize_due()
    assert release["executed"] and release["hold_id"] == 1 and release["proposed"] is None
    hold = hold_of(vault, 1)
    assert hold["status"] == RELEASED and not hold["approved"]   # released by the timeout, not by a verdict
    assert w3.eth.get_balance(alice) - alice_before == net(30 * ETH)
    assert w3.eth.get_transaction_receipt(release["tx"])["status"] == 1
    assert svc.pending() == [] and svc.finalize_due() == []

    # Switched on again, it has nothing left to rule on: both holds are settled.
    svc.enabled = True
    assert svc.poll() == []


# ------------------------------------------------------------------ cancel, and the forced hold after it
def test_large_hold_from_a_fresh_contract_is_cancelled_and_the_next_one_is_forced(fw):
    w3, vault, attacker = fw.w3, fw.contract("GuardedVault"), fw.dep.roles["attacker"]
    svc = VerdictService.from_deployment(fw.dep)
    fresh = deploy_forwarder(fw, attacker)
    through(fw, fresh, attacker, vault.encode_abi("deposit"), value=30 * ETH)
    assert vault.functions.balanceOf(fresh).call() == 30 * ETH
    through(fw, fresh, attacker, vault.encode_abi("requestWithdraw", [30 * ETH]))
    assert hold_of(vault, 1)["account"] == fresh and vault.functions.balanceOf(fresh).call() == 0

    [verdict] = svc.poll()

    assert verdict["verdict"] == "cancel" and verdict["executed"] and verdict["account"] == fresh
    [why] = verdict["reasons"]
    assert (why["code"], why["detector"], why["severity"]) == ("fresh_contract", "fresh_contract_caller", "medium")
    assert verdict["simulation"]["ok"]   # the release itself would have worked: the request is what was wrong
    # On-chain: cancelled with the short code, and the amount is back in the account's vault balance.
    assert hold_of(vault, 1)["status"] == CANCELLED
    assert cancel_reason(fw, verdict["tx"]) == "fresh_contract"
    assert vault.functions.balanceOf(fresh).call() == 30 * ETH
    assert vault.functions.pendingHoldTotal().call() == 0
    assert w3.eth.get_balance(vault.address) == vault.functions.totalDeposits().call() == 230 * ETH
    assert w3.eth.get_balance(fresh) == 0   # nothing was paid out, nothing was taken

    assert call_data(fw, verdict["tx"]) == vault.encode_abi(
        "cancelHold", [1, A.scope_bytes("fresh_contract"), digest_of(vault, 1)])

    # The contract now forces this account's next hold: longer delay, and no second cancellation.
    # The mark does not lapse: two days later (guard v1 forgot after one) the next hold is still forced.
    assert vault.functions.nextHoldTerms(fresh).call() == [True, fw.dep.config["forcedHoldDelay"]]
    D.warp(w3, 2 * 86_400)
    assert vault.functions.nextHoldTerms(fresh).call() == [True, fw.dep.config["forcedHoldDelay"]]
    through(fw, fresh, attacker, vault.encode_abi("requestWithdraw", [30 * ETH]))
    forced = hold_of(vault, 2)
    assert forced["forced"] and forced["release_at"] - forced["requested_at"] == fw.dep.config["forcedHoldDelay"]
    # The forced hold used the mark up: the hold after it would be an ordinary one again.
    assert vault.functions.nextHoldTerms(fresh).call() == [False, fw.dep.config["holdDelay"]]
    signer_nonce = w3.eth.get_transaction_count(fw.dep.roles["verdictSigner"])

    [second] = svc.poll()

    assert second["verdict"] == "leave" and second["forced"] and not second["executed"]
    assert second["tx"] is None and second["proposed"] is None
    assert codes(second) == ["fresh_contract", "forced"]   # it would have cancelled, and says why it cannot
    assert "governance" in second["reasons"][-1]["detail"]
    assert w3.eth.get_transaction_count(fw.dep.roles["verdictSigner"]) == signer_nonce   # nothing was sent
    assert hold_of(vault, 2)["status"] == PENDING and not hold_of(vault, 2)["approved"]
    # The contract enforces it too: the verdict signer could not cancel if it tried, with the hold's
    # own digest. (With another hold's digest the answer is that the verdict names the wrong hold.)
    again = A.scope_bytes("again")
    assert revert_name(vault.functions.cancelHold(2, again, digest_of(vault, 2)),
                       fw.dep.roles["verdictSigner"]) == "HoldNotCancellable"
    assert revert_name(vault.functions.cancelHold(2, again, digest_of(vault, 1)),
                       fw.dep.roles["verdictSigner"]) == "HoldMismatch"
    assert revert_name(vault.functions.finalizeHold(2), attacker) == "HoldNotReleasable"
    assert svc.finalize_due() == []

    # It still releases after the forced delay: a delay, never a freeze.
    D.warp(w3, fw.dep.config["forcedHoldDelay"] + 1)
    [release] = svc.finalize_due()
    assert release["executed"] and release["hold_id"] == 2 and release["forced"]
    assert hold_of(vault, 2)["status"] == RELEASED and w3.eth.get_balance(fresh) == net(30 * ETH)
    assert [v["verdict"] for v in svc.verdicts()] == ["leave", "cancel"]   # newest first


def test_small_hold_from_a_fresh_contract_is_not_blocked(fw):
    w3, vault, attacker = fw.w3, fw.contract("GuardedVault"), fw.dep.roles["attacker"]
    svc = VerdictService.from_deployment(fw.dep)
    fresh = deploy_forwarder(fw, attacker)
    through(fw, fresh, attacker, vault.encode_abi("deposit"), value=6 * ETH)
    through(fw, fresh, attacker, vault.encode_abi("requestWithdraw", [6 * ETH]))
    [verdict] = svc.poll()
    # A new contract is not a reason by itself: below the guard's hold threshold it is only noted.
    assert verdict["verdict"] == "approve" and codes(verdict) == ["clean", "noted"]
    assert verdict["reasons"][1]["detector"] == "fresh_contract_caller"
    assert hold_of(vault, 1)["status"] == RELEASED and w3.eth.get_balance(fresh) == net(6 * ETH)

    # The line is policy data: with a lower one the same request is cancelled.
    strict = VerdictService.from_deployment(fw.dep, policy=VerdictPolicy(large_amount_wei=5 * ETH))
    through(fw, fresh, attacker, vault.encode_abi("deposit"), value=6 * ETH)
    D.mine(w3)   # the guard refuses an exit in the block of a deposit; a hold request is no exit, but be plain
    through(fw, fresh, attacker, vault.encode_abi("requestWithdraw", [6 * ETH]))
    [verdict] = strict.poll()
    assert verdict["verdict"] == "cancel" and codes(verdict) == ["fresh_contract"]
    assert hold_of(vault, 2)["status"] == CANCELLED and vault.functions.balanceOf(fresh).call() == 6 * ETH


def test_release_that_would_break_an_invariant_is_cancelled(fw):
    """The guard ends every guarded call with the solvency check, so no sequence of calls through
    it leaves the vault short. The shortfall therefore has to come from outside the guard: here
    the node overrides the vault's balance after the hold was opened, standing in for a loss the
    guard never saw. Paying this hold would then leave less ETH than the vault owes."""
    w3, vault, alice = fw.w3, fw.contract("GuardedVault"), fw.dep.roles["alice"]
    svc = VerdictService.from_deployment(fw.dep)
    request(fw, "alice", 30 * ETH)
    w3.provider.make_request("anvil_setBalance", [vault.address, hex(150 * ETH)])   # owed: 170 + the 30 held
    alice_before = w3.eth.get_balance(alice)

    [verdict] = svc.poll()

    assert verdict["verdict"] == "cancel" and verdict["executed"] and verdict["finalize_tx"] is None
    assert codes(verdict) == ["invariant"]
    assert not verdict["simulation"]["ok"]
    assert verdict["simulation"]["revert"] == "InvariantViolated(id=solvency)"
    assert verdict["simulation"]["error"]["name"] == "InvariantViolated"
    # On-chain: cancelled with the reason, credited back inside the vault, nothing paid out.
    assert hold_of(vault, 1)["status"] == CANCELLED
    assert cancel_reason(fw, verdict["tx"]) == "invariant"
    assert vault.functions.balanceOf(alice).call() == 30 * ETH and vault.functions.pendingHoldTotal().call() == 0
    assert w3.eth.get_balance(alice) == alice_before and w3.eth.get_balance(vault.address) == 150 * ETH
    assert vault.functions.nextHoldTerms(alice).call() == [True, fw.dep.config["forcedHoldDelay"]]


# ------------------------------------------------------------------ a paused scope
@pytest.mark.parametrize("pause_seconds", [3600, 600], ids=["paused at release time", "paused only now"])
def test_hold_of_a_paused_scope_is_left_alone(fw, pause_seconds):
    w3, vault, alice = fw.w3, fw.contract("GuardedVault"), fw.dep.roles["alice"]
    svc = VerdictService.from_deployment(fw.dep)
    request(fw, "alice", 30 * ETH)
    D.warp(w3, 120)   # the pause starts two minutes into the hold's hour
    D.send(w3, vault.functions.guardianPause(A.scope_bytes("withdrawals"), pause_seconds), fw.dep.roles["guardian"])
    signer_nonce = w3.eth.get_transaction_count(fw.dep.roles["verdictSigner"])

    [verdict] = svc.poll()

    # A pause is no reason to approve and no reason to cancel.
    assert verdict["verdict"] == "leave" and not verdict["executed"] and verdict["tx"] is None
    assert codes(verdict) == ["paused"]
    if pause_seconds == 3600:   # the pause outlasts the hold's delay, so the simulated release hits it
        assert verdict["simulation"]["error"]["name"] == "ScopeIsPaused"
    else:                       # the release would work later, but nothing is brought forward under a pause
        assert verdict["simulation"]["ok"]
    hold = hold_of(vault, 1)
    assert hold["status"] == PENDING and not hold["approved"]
    assert w3.eth.get_transaction_count(fw.dep.roles["verdictSigner"]) == signer_nonce
    assert svc.poll() == []

    # The pause ends, the delay passes, and the hold releases like any other.
    D.warp(w3, 3600 + pause_seconds)
    before = w3.eth.get_balance(alice)
    [release] = svc.finalize_due()
    assert release["executed"] and hold_of(vault, 1)["status"] == RELEASED
    assert w3.eth.get_balance(alice) - before == net(30 * ETH)


def test_finalize_due_reports_a_paused_scope_instead_of_failing(fw):
    w3, vault = fw.w3, fw.contract("GuardedVault")
    svc = VerdictService.from_deployment(fw.dep, enabled=False)
    request(fw, "alice", 30 * ETH)
    D.warp(w3, 3601)
    D.send(w3, vault.functions.guardianPause(A.scope_bytes("withdrawals"), 600), fw.dep.roles["guardian"])
    [release] = svc.finalize_due()
    assert not release["executed"] and release["tx"] is None
    assert release["outcome"].startswith("not released: ScopeIsPaused(scope=withdrawals")
    assert hold_of(vault, 1)["status"] == PENDING
    D.warp(w3, 601)
    [release] = svc.finalize_due()
    assert release["executed"] and hold_of(vault, 1)["status"] == RELEASED


# ------------------------------------------------------------------ once, and across a restart
def test_a_hold_is_judged_once_and_a_restart_picks_up_what_was_missed(fw):
    w3, vault, signer = fw.w3, fw.contract("GuardedVault"), fw.dep.roles["verdictSigner"]
    first = VerdictService.from_deployment(fw.dep)
    opened_at = request(fw, "alice", 30 * ETH)["blockNumber"]

    assert len(first.poll()) == 1
    nonce = w3.eth.get_transaction_count(signer)
    assert first.poll() == [] and first.poll() == []        # asked again: nothing new, nothing sent
    D.mine(w3, 3)
    assert first.poll() == []
    assert len(first.verdicts()) == 1 and w3.eth.get_transaction_count(signer) == nonce
    approvals = vault.events.HoldApproved().get_logs(from_block=0)
    assert [log["args"]["id"] for log in approvals] == [1]

    # The service goes down. Two holds are opened meanwhile.
    request(fw, "bob", 20 * ETH)
    missed_from = request(fw, "whale", 30 * ETH)["blockNumber"]
    D.mine(w3, 2)

    # A new instance with the default start (the current block) does not look back ...
    late = VerdictService.from_deployment(fw.dep)
    assert late.poll() == []
    assert [h["hold_id"] for h in late.pending()] == [2, 3]   # ... although it can list them
    # ... one started from the right block does, and skips the hold that is already settled.
    restarted = VerdictService.from_deployment(fw.dep, start_block=opened_at)
    verdicts = restarted.poll()
    assert [(v["hold_id"], v["verdict"]) for v in verdicts] == [(2, "approve"), (3, "approve")]
    assert verdicts[1]["request_block"] == missed_from
    assert [hold_of(vault, i)["status"] for i in (1, 2, 3)] == [RELEASED] * 3
    assert restarted.poll() == [] and late.poll() == []
    assert [log["args"]["id"] for log in vault.events.HoldApproved().get_logs(from_block=0)] == [1, 2, 3]


def test_a_failed_judgement_is_retried_and_then_recorded_as_left(fw, monkeypatch):
    vault = fw.contract("GuardedVault")
    svc = VerdictService.from_deployment(fw.dep, max_attempts=2)
    request(fw, "alice", 30 * ETH)
    real = svc._request_alerts
    monkeypatch.setattr(svc, "_request_alerts", lambda *a: (_ for _ in ()).throw(RuntimeError("node went away")))
    seen: list[str] = []
    with events.capture(lambda kind, data: seen.append(kind)):
        assert svc.poll() == []                      # first failure: nothing recorded, tried again later
        assert "node went away" in svc.last_error
        monkeypatch.setattr(svc, "_request_alerts", real)
        [verdict] = svc.poll()                       # the node is back
    assert verdict["verdict"] == "approve" and hold_of(vault, 1)["status"] == RELEASED
    assert seen.count("firewall.hold") == 1          # seen once, however often it was tried

    request(fw, "bob", 20 * ETH)
    monkeypatch.setattr(svc, "_request_alerts", lambda *a: (_ for _ in ()).throw(RuntimeError("still away")))
    assert svc.poll() == []
    [verdict] = svc.poll()                           # second failure of two: given up, honestly
    assert verdict["verdict"] == "leave" and codes(verdict) == ["error"] and not verdict["executed"]
    assert hold_of(vault, 2)["status"] == PENDING
    assert svc.poll() == []


def test_two_holds_in_one_block_are_each_judged_once_when_one_has_to_be_retried(fw, monkeypatch):
    w3, vault = fw.w3, fw.contract("GuardedVault")
    # Proposing only leaves both holds pending, so nothing but the service's own memory keeps it
    # from ruling on the first one again when it goes back for the second.
    svc = VerdictService.from_deployment(fw.dep, propose_only=True)
    w3.provider.make_request("evm_setAutomine", [False])
    try:
        sent = [vault.functions.requestWithdraw(amount).transact({"from": fw.dep.roles[who]})
                for who, amount in (("alice", 30 * ETH), ("bob", 20 * ETH))]
        w3.provider.make_request("evm_mine", [])
    finally:
        w3.provider.make_request("evm_setAutomine", [True])
    receipts = [w3.eth.wait_for_transaction_receipt(h) for h in sent]
    assert receipts[0]["blockNumber"] == receipts[1]["blockNumber"] and vault.functions.holdCount().call() == 2
    opened = {log["args"]["id"]: Web3.to_hex(log["transactionHash"])
              for log in vault.events.HoldRequested().get_logs(from_block=receipts[0]["blockNumber"])}

    real, failures = svc._request_alerts, []

    def flaky(guard, tx_hash, block):
        if tx_hash == opened[2] and not failures:
            failures.append(tx_hash)
            raise RuntimeError("node went away")
        return real(guard, tx_hash, block)

    monkeypatch.setattr(svc, "_request_alerts", flaky)
    assert [v["hold_id"] for v in svc.poll()] == [1]     # the second hold of the block failed this time
    assert [v["hold_id"] for v in svc.poll()] == [2]     # back for it, and only for it
    assert svc.poll() == [] and failures == [opened[2]]
    assert sorted(v["hold_id"] for v in svc.verdicts()) == [1, 2]
    assert [h["verdict"] for h in svc.pending()] == ["approve", "approve"]


# ------------------------------------------------------------------ shape and events
def test_verdict_shape_and_events(fw):
    vault = fw.contract("GuardedVault")
    svc = VerdictService.from_deployment(fw.dep)
    receipt = request(fw, "alice", 30 * ETH)
    seen: list[tuple[str, dict]] = []
    with events.capture(lambda kind, data: seen.append((kind, data))):
        [verdict] = svc.poll()
        assert svc.poll() == []

    assert VERDICT_KEYS <= set(verdict)
    assert json.loads(json.dumps(verdict)) == verdict                     # plain JSON, nothing lost
    assert verdict["id"].startswith("VD-") and isinstance(verdict["t"], float)
    assert isinstance(verdict["amount_wei"], str) and isinstance(verdict["release_at"], int)
    assert verdict["verdict"] in {"approve", "cancel", "leave"} and verdict["executed"] is True
    assert all(set(r) == {"code", "detail", "detector", "severity"} for r in verdict["reasons"])
    assert {"ok", "revert"} <= set(verdict["simulation"])
    assert verdict["request_tx"] == Web3.to_hex(receipt["transactionHash"])
    assert verdict["request_block"] == receipt["blockNumber"]
    # The verdict names the hold it judged by digest as well, whether or not it carries a proposed call.
    assert verdict["hold_digest"] == Web3.to_hex(vault.functions.holdDigest(verdict["hold_id"]).call())

    # One "firewall.hold" when the hold is first seen, then its verdict, and nothing from the
    # detector pass or the simulation, which are inputs to the decision and not incidents.
    assert [kind for kind, _ in seen] == ["firewall.hold", "firewall.verdict"]
    announced = seen[0][1]
    assert announced["hold"]["hold_id"] == 1 and announced["hold"]["status"] == "pending"
    assert announced["hold"]["amount_wei"] == str(30 * ETH) and announced["tx"] == verdict["request_tx"]
    assert announced["hold"]["digest"] == "0x" + digest_of(vault, 1).hex()
    assert seen[1][1] == {"verdict": verdict}
    json.dumps(seen)

    assert svc.verdicts() == [verdict] and svc.verdicts(limit=0) == []
    status = svc.status()
    assert status["mode"] == "execute" and status["sandbox"] and status["verdicts"]["approve"] == 1
    assert status["signer"] == fw.dep.roles["verdictSigner"] and status["guards"][0]["address"] == vault.address
    json.dumps(status)


# ------------------------------------------------------------------ propose only
def test_propose_only_sends_nothing_and_carries_the_exact_call(fw):
    w3, vault, signer = fw.w3, fw.contract("GuardedVault"), fw.dep.roles["verdictSigner"]
    svc = VerdictService.from_deployment(fw.dep, propose_only=True)
    nonce = w3.eth.get_transaction_count(signer)
    request(fw, "alice", 30 * ETH)

    [approve] = svc.poll()
    assert approve["verdict"] == "approve" and not approve["executed"]
    assert approve["tx"] is None and approve["finalize_tx"] is None
    assert approve["proposed"]["to"] == vault.address
    first = digest_of(vault, 1)
    assert approve["proposed"]["data"] == vault.encode_abi("approveHold", [1, first])
    assert approve["proposed"]["function"] == "approveHold(uint256,bytes32)"
    assert approve["proposed"]["args"] == [1, "0x" + first.hex()]
    assert codes(approve) == ["clean", "propose_only"]

    request(fw, "bob", 20 * ETH)
    w3.provider.make_request("anvil_setBalance", [vault.address, hex(100 * ETH)])
    [cancel] = svc.poll()
    assert cancel["verdict"] == "cancel" and not cancel["executed"] and cancel["tx"] is None
    second = digest_of(vault, 2)
    assert cancel["proposed"]["data"] == vault.encode_abi("cancelHold", [2, A.scope_bytes("invariant"), second])
    assert cancel["proposed"]["function"] == "cancelHold(uint256,bytes32,bytes32)"
    assert cancel["proposed"]["args"] == [2, "invariant", "0x" + second.hex()]
    assert cancel["proposed"]["signer"] == "verdictSigner" and first != second

    # Nothing reached the chain: both holds are as their accounts left them.
    assert w3.eth.get_transaction_count(signer) == nonce
    for hold_id in (1, 2):
        hold = hold_of(vault, hold_id)
        assert hold["status"] == PENDING and not hold["approved"]
    # The proposed call is the real thing: signed by the right role, it does what the verdict said.
    w3.eth.wait_for_transaction_receipt(w3.eth.send_transaction(
        {"from": signer, "to": cancel["proposed"]["to"], "data": cancel["proposed"]["data"]}))
    assert hold_of(vault, 2)["status"] == CANCELLED


def test_off_the_sandbox_the_service_only_proposes(fw, monkeypatch):
    w3, vault, signer = fw.w3, fw.contract("GuardedVault"), fw.dep.roles["verdictSigner"]
    svc = VerdictService.from_deployment(fw.dep)
    request(fw, "alice", 30 * ETH)
    nonce = w3.eth.get_transaction_count(signer)
    # The same chain, seen as any chain that is not the local sandbox.
    monkeypatch.setattr(keys, "is_sandbox", lambda rpc_url, chain_id: False)
    assert not svc.sandbox and not svc.can_send and svc.status()["mode"] == "propose"
    assert svc.status()["signer"] is None

    [verdict] = svc.poll()
    assert verdict["verdict"] == "approve" and not verdict["executed"] and verdict["tx"] is None
    digest = digest_of(vault, 1)
    assert verdict["proposed"] == {"to": vault.address, "data": vault.encode_abi("approveHold", [1, digest]),
                                   "function": "approveHold(uint256,bytes32)", "args": [1, "0x" + digest.hex()],
                                   "value": "0", "chain_id": 31337, "signer": "verdictSigner"}
    assert "action_failed" not in codes(verdict) and "propose_only" in codes(verdict)

    D.warp(w3, 3601)
    [release] = svc.finalize_due()
    assert not release["executed"] and release["tx"] is None
    assert release["proposed"]["data"] == vault.encode_abi("finalizeHold", [1])
    assert w3.eth.get_transaction_count(signer) == nonce
    hold = hold_of(vault, 1)
    assert hold["status"] == PENDING and not hold["approved"]


def test_a_transaction_the_guard_refuses_is_reported_not_raised(fw, monkeypatch):
    w3, vault = fw.w3, fw.contract("GuardedVault")
    svc = VerdictService.from_deployment(fw.dep)
    request(fw, "alice", 30 * ETH)
    # The service holds a key the guard does not know as its verdict signer.
    monkeypatch.setattr(keys, "service_account", lambda role, rpc_url, chain_id: keys.dev_account("spare"))
    spare_nonce = w3.eth.get_transaction_count(fw.dep.roles["spare"])

    [verdict] = svc.poll()

    assert verdict["verdict"] == "approve" and not verdict["executed"]
    assert verdict["tx"] is None and verdict["finalize_tx"] is None and verdict["proposed"] is None
    assert codes(verdict) == ["clean", "action_failed"]
    assert verdict["reasons"][-1]["detail"] == "approveHold was not executed: NotVerdictSigner()"
    hold = hold_of(vault, 1)
    assert hold["status"] == PENDING and not hold["approved"]
    assert w3.eth.get_transaction_count(fw.dep.roles["spare"]) == spare_nonce   # refused before anything was sent
    assert svc.poll() == []


def test_a_verdict_for_a_hold_that_is_no_longer_under_its_id_is_refused_and_reported(fw, monkeypatch):
    """A verdict is given for a hold, not for a number. Here the chain is reorganised between the
    moment the service reads hold 1 and the moment it rules on it: the node is taken back to before
    alice's request, and bob's request is mined instead, so hold 1 is now another hold. The guard
    refuses the stale verdict with HoldMismatch. The service reports that and judges bob's hold for
    itself on the next round."""
    w3, vault = fw.w3, fw.contract("GuardedVault")
    alice, bob, signer = fw.dep.roles["alice"], fw.dep.roles["bob"], fw.dep.roles["verdictSigner"]
    svc = VerdictService.from_deployment(fw.dep)
    snapshot = w3.provider.make_request("evm_snapshot", [])["result"]
    request(fw, "alice", 30 * ETH)
    judged = "0x" + digest_of(vault, 1).hex()
    simulate, reorganised = svc._simulate_release, []

    def reorganise_after_simulating(guard, hold_id, release_at):
        result = simulate(guard, hold_id, release_at)
        if not reorganised:
            assert w3.provider.make_request("evm_revert", [snapshot])["result"] is True
            assert vault.functions.holdCount().call() == 0
            reorganised.append(request(fw, "bob", 20 * ETH))
        return result

    monkeypatch.setattr(svc, "_simulate_release", reorganise_after_simulating)
    seen: list[tuple[str, dict]] = []
    with events.capture(lambda kind, data: seen.append((kind, data))):
        [stale] = svc.poll()

    # The verdict was for alice's hold. It is reported as refused, not raised and not sent.
    assert (stale["hold_id"], stale["account"], stale["amount_wei"]) == (1, alice, str(30 * ETH))
    assert stale["verdict"] == "approve" and not stale["executed"]
    assert stale["tx"] is None and stale["finalize_tx"] is None and stale["proposed"] is None
    assert codes(stale) == ["clean", "hold_mismatch"]
    assert "HoldMismatch(id=1)" in stale["reasons"][-1]["detail"] and "approveHold" in stale["reasons"][-1]["detail"]
    assert w3.eth.get_transaction_count(signer) == 0          # refused before anything was sent
    # Bob's hold, which is what id 1 means now, is exactly as he left it.
    replaced = hold_of(vault, 1)
    assert (replaced["account"], replaced["amount"], replaced["status"]) == (bob, 20 * ETH, PENDING)
    assert not replaced["approved"] and replaced["release_at"] - replaced["requested_at"] == fw.dep.config["holdDelay"]
    assert "0x" + digest_of(vault, 1).hex() != judged
    assert vault.functions.nextHoldTerms(bob).call() == [False, fw.dep.config["holdDelay"]]

    # The next round reads the hold that is there now and rules on that one.
    bob_before = w3.eth.get_balance(bob)
    with events.capture(lambda kind, data: seen.append((kind, data))):
        [fresh] = svc.poll()
        assert svc.poll() == []
    assert (fresh["hold_id"], fresh["account"], fresh["verdict"], fresh["executed"]) == (1, bob, "approve", True)
    assert codes(fresh) == ["clean"]
    assert fresh["request_tx"] == Web3.to_hex(reorganised[0]["transactionHash"]) != stale["request_tx"]
    assert call_data(fw, fresh["tx"]) == vault.encode_abi("approveHold", [1, digest_of(vault, 1)])
    assert hold_of(vault, 1)["status"] == RELEASED and w3.eth.get_balance(bob) - bob_before == net(20 * ETH)
    assert vault.functions.balanceOf(alice).call() == 30 * ETH   # alice's request is gone with its block
    # Both holds were announced, each with its own digest, and both verdicts are on record.
    announced = [data["hold"] for kind, data in seen if kind == "firewall.hold"]
    assert [(h["account"], h["digest"]) for h in announced] == [(alice, judged), (bob, "0x" + digest_of(vault, 1).hex())]
    assert [v["id"] for v in svc.verdicts()] == [fresh["id"], stale["id"]]
    assert [h for h in svc.pending()] == []


def test_a_mismatch_that_does_not_go_away_is_not_retried_for_ever(fw, monkeypatch):
    """A node that keeps answering with a hold other than the one under the id cannot make the
    service loop: after `max_attempts` refused verdicts the hold is left to its delay."""
    w3, vault = fw.w3, fw.contract("GuardedVault")
    svc = VerdictService.from_deployment(fw.dep, max_attempts=2)
    request(fw, "alice", 30 * ETH)
    read = svc._hold
    # What the service reads is always a moment old; here it is wrong every time.
    monkeypatch.setattr(svc, "_hold", lambda guard, hold_id, now: {**read(guard, hold_id, now), "digest": "0x" + "ab" * 32})
    first, second = svc.poll(), svc.poll()
    assert [codes(v) for v in first + second] == [["clean", "hold_mismatch"]] * 2
    assert svc.poll() == [] and len(svc.verdicts()) == 2
    assert w3.eth.get_transaction_count(fw.dep.roles["verdictSigner"]) == 0
    hold = hold_of(vault, 1)
    assert hold["status"] == PENDING and not hold["approved"]
    # Nothing the service did or failed to do keeps the hold from its account.
    D.warp(w3, fw.dep.config["holdDelay"] + 1)
    D.send(w3, vault.functions.finalizeHold(1), fw.dep.roles["bob"])
    assert hold_of(vault, 1)["status"] == RELEASED


def test_a_hold_its_own_account_took_back_is_nothing_to_rule_on_and_leaves_no_mark(fw):
    w3, vault, alice = fw.w3, fw.contract("GuardedVault"), fw.dep.roles["alice"]
    svc = VerdictService.from_deployment(fw.dep)
    request(fw, "alice", 30 * ETH)
    assert [h["hold_id"] for h in svc.pending()] == [1]
    # Only the hold's own account can take it back, and that pays nothing out.
    assert revert_name(vault.functions.cancelOwnHold(1), fw.dep.roles["bob"]) == "NotHoldAccount"
    assert revert_name(vault.functions.cancelOwnHold(1), fw.dep.roles["verdictSigner"]) == "NotHoldAccount"
    before = w3.eth.get_balance(alice)
    receipt = D.send(w3, vault.functions.cancelOwnHold(1), alice)
    [cancelled] = vault.events.HoldCancelled().process_receipt(receipt, errors=DISCARD)
    assert A.scope_name(cancelled["args"]["reason"]) == "account"
    assert hold_of(vault, 1)["status"] == CANCELLED and vault.functions.balanceOf(alice).call() == 30 * ETH
    assert w3.eth.get_balance(alice) - before == -receipt["gasUsed"] * receipt["effectiveGasPrice"]
    assert vault.functions.pendingHoldTotal().call() == 0 and w3.eth.get_balance(vault.address) == 200 * ETH

    # The service finds the request, sees a settled hold and rules on nothing.
    signer_nonce = w3.eth.get_transaction_count(fw.dep.roles["verdictSigner"])
    assert svc.poll() == [] and svc.verdicts() == [] and svc.pending() == []
    assert w3.eth.get_transaction_count(fw.dep.roles["verdictSigner"]) == signer_nonce
    # It was not a verdict, so the account's next hold is an ordinary one, and is approved like any other.
    assert vault.functions.nextHoldTerms(alice).call() == [False, fw.dep.config["holdDelay"]]
    request(fw, "alice", 30 * ETH)
    assert not hold_of(vault, 2)["forced"]
    [verdict] = svc.poll()
    assert (verdict["hold_id"], verdict["verdict"], verdict["executed"]) == (2, "approve", True)
    assert hold_of(vault, 2)["status"] == RELEASED


# ------------------------------------------------------------------ the decision itself, no chain needed
HOLD = {"amount_wei": str(30 * ETH), "release_at": 2_000, "forced": False}
SIM_OK = {"ok": True, "revert": None, "error": None}
SIM_INVARIANT = {"ok": False, "revert": "InvariantViolated(id=solvency)",
                 "error": {"name": "InvariantViolated", "args": {"id": "solvency"}}}


def ruling(alerts=(), simulation=SIM_OK, hold=HOLD, now=1_000, **kw):
    verdict, reasons = decide(dict(hold), list(alerts), simulation, now=now, large_amount_wei=25 * ETH, **kw)
    return verdict, [r["code"] for r in reasons]


def test_decide_blocking_alerts():
    assert ruling() == ("approve", ["clean"])
    # A flash loan alone is ordinary business.
    assert ruling([alert("flash_loan", Severity.HIGH)]) == ("approve", ["clean", "noted"])
    assert ruling([alert("value_outflow", Severity.CRITICAL)]) == ("approve", ["clean", "noted"])
    assert ruling([alert("reentrancy_pattern", Severity.HIGH)]) == ("cancel", ["reentrancy"])
    assert ruling([alert("reentrancy_pattern", Severity.CRITICAL), alert("flash_loan", Severity.HIGH)]) \
        == ("cancel", ["reentrancy", "noted"])
    assert ruling([alert("correlated_sequence", Severity.CRITICAL)]) == ("cancel", ["correlated"])
    # A new contract that names the guard blocks only when it can also take a flash loan.
    assert ruling([alert("attack_contract_deployed", Severity.MEDIUM)]) == ("approve", ["clean", "noted"])
    assert ruling([alert("attack_contract_deployed", Severity.HIGH)]) == ("cancel", ["attack_contract"])
    # A privileged call blocks when it succeeded (critical); a rejected attempt is medium.
    assert ruling([alert("privileged_call", Severity.MEDIUM)]) == ("approve", ["clean", "noted"])
    assert ruling([alert("privileged_call", Severity.CRITICAL)]) == ("cancel", ["privileged_call"])
    # A fresh caller blocks together with a large amount only.
    fresh = [alert("fresh_contract_caller", Severity.MEDIUM)]
    assert ruling(fresh) == ("cancel", ["fresh_contract"])
    assert ruling(fresh, hold={**HOLD, "amount_wei": str(24 * ETH)}) == ("approve", ["clean", "noted"])


def test_decide_never_looks_at_who_the_account_is():
    fresh = [alert("fresh_contract_caller", Severity.MEDIUM)]
    for account in ("0x" + "aa" * 20, "0x" + "bb" * 20):
        assert ruling(hold={**HOLD, "account": account}) == ("approve", ["clean"])
        assert ruling(fresh, hold={**HOLD, "account": account}) == ("cancel", ["fresh_contract"])


def test_decide_simulation_outcomes():
    assert ruling(simulation=SIM_INVARIANT) == ("cancel", ["invariant"])
    # The invariant comes first: it is what cancelHold records.
    assert ruling([alert("reentrancy_pattern", Severity.HIGH)], SIM_INVARIANT) \
        == ("cancel", ["invariant", "reentrancy"])
    paused = {"ok": False, "revert": "ScopeIsPaused(scope=withdrawals, until=5000)",
              "error": {"name": "ScopeIsPaused", "args": {"scope": "withdrawals", "until": 5000}}}
    assert ruling(simulation=paused) == ("leave", ["paused"])
    assert ruling(paused_until=1_500) == ("leave", ["paused"])
    assert ruling(paused_until=900) == ("approve", ["clean"])            # a pause that is over
    # A pause does not shield a request that was wrong in itself.
    assert ruling([alert("reentrancy_pattern", Severity.HIGH)], paused) == ("cancel", ["reentrancy"])
    other = {"ok": False, "revert": "TransferFailed()", "error": {"name": "TransferFailed", "args": {}}}
    assert ruling(simulation=other) == ("leave", ["release_reverts"])
    assert ruling(simulation={"ok": False, "revert": None, "error": None, "note": "fork died"}) \
        == ("leave", ["not_simulated"])
    assert ruling(inspected=False, inspection_note="no traces") == ("leave", ["not_inspected"])
    # Not being able to look is no excuse to miss an invariant.
    assert ruling(simulation=SIM_INVARIANT, inspected=False) == ("cancel", ["invariant"])


def test_decide_says_when_it_cannot_cancel():
    bad = [alert("reentrancy_pattern", Severity.CRITICAL)]
    forced = {**HOLD, "forced": True}
    verdict, reasons = decide(forced, bad, SIM_OK, now=1_000, large_amount_wei=25 * ETH)
    assert verdict == "leave" and [r["code"] for r in reasons] == ["reentrancy", "forced"]
    assert "governance" in reasons[-1]["detail"] and "forced hold" in reasons[-1]["detail"]
    assert ruling(simulation=SIM_INVARIANT, hold=forced) == ("leave", ["invariant", "forced"])
    # Once the delay has passed the contract takes no cancellation.
    assert ruling(bad, now=2_000) == ("leave", ["reentrancy", "delay_elapsed"])
    assert ruling(bad, now=1_999) == ("cancel", ["reentrancy"])
    # Nothing wrong and the delay passed: approving changes nothing but lets the service pay it out.
    assert ruling(now=5_000) == ("approve", ["clean"])
    # A forced hold with nothing against it keeps its longer delay unless the policy says otherwise.
    assert ruling(hold=forced) == ("leave", ["forced"])
    assert ruling(hold=forced, policy=VerdictPolicy(approve_forced=True)) == ("approve", ["clean"])
