"""Layer 5, the guardian, against the real guarded contracts on a throwaway chain.

The scenario tests run the monitor over real transactions and let its alerts reach the guardian.
The policy tests feed `handle()` constructed alerts, one per branch. Both kinds assert what the
contract says afterwards: paused or not, until when, and that nothing was sent when nothing should
have been.
"""

from __future__ import annotations

import json
import time
import uuid

import pytest
from web3.exceptions import ContractCustomError

from breachzero import events
from breachzero.firewall import abi as A
from breachzero.firewall import deploy as D
from breachzero.firewall import keys
from breachzero.firewall.fork import watched_guard
from breachzero.firewall.guardian import DEFAULT_RULES, Guardian, GuardianPolicy, PauseTarget, Rule, _Feed, _Quiet
from breachzero.firewall.verdicts import chain_now
from breachzero.models import Alert, Severity
from breachzero.monitor.watcher import DEFAULT_THRESHOLDS, Monitor, MonitorConfig

ETH = D.ETH
PAUSE = 900   # the guardian's default: fifteen minutes, well under the guard's one-hour maximum
DECISION_KEYS = {"id", "t", "guard", "guard_name", "scope", "action", "duration", "until", "reasons", "trigger",
                 "executed", "proposed", "tx", "outcome"}
S1, S2, S3 = ("0x" + c * 40 for c in "abc")   # senders that exist only in constructed alerts


# ------------------------------------------------------------------ helpers
def paused_until(contract, scope: str) -> int:
    return contract.functions.pausedUntil(A.scope_bytes(scope)).call()


def is_paused(fw, contract, scope: str) -> bool:
    return paused_until(contract, scope) > chain_now(fw.w3)


def revert_of(fn, sender: str) -> dict:
    """The decoded named error a call reverts with."""
    with pytest.raises(ContractCustomError) as caught:
        fn.call({"from": sender})
    return A.decode_error(caught.value.data)


def sent_by_guardian(fw) -> int:
    return fw.w3.eth.get_transaction_count(fw.dep.roles["guardian"])


def codes(decision: dict) -> list[str]:
    return [r["code"] for r in decision["reasons"]]


def make_alert(contract: str, detector: str, severity: Severity, block: int | None = None, **evidence) -> Alert:
    """An alert as the monitor would raise it, for a transaction that does not exist."""
    return Alert(id=f"AL-{uuid.uuid4().hex[:8]}", chain_id=31337, contract=contract, detector=detector,
                 severity=severity, risk_score=50, title=f"{detector} raised", suspected_behavior="constructed",
                 transactions=["0x" + uuid.uuid4().hex * 2], block_number=block, evidence=evidence)


def burst(contract: str, senders: list[str], largest: float, total: float = 60.0, **kw) -> Alert:
    return make_alert(contract, "outflow_burst", Severity.CRITICAL, senders=senders, tx_from=senders[-1],
                      tx_count=3, largest_tx_wei=str(int(largest * ETH)), wei_out_total=str(int(total * ETH)), **kw)


def drain(fw) -> None:
    """Three members each take just under the 5 ETH attestation threshold, in consecutive blocks.
    Every one of these withdrawals is ordinary; only the total says something."""
    vault = fw.contract("GuardedVault")
    for who in ("whale", "alice", "bob"):
        D.send(fw.w3, vault.functions.withdraw(49 * ETH // 10), fw.dep.roles[who])


def deploy_attacker(fw):
    """The demo's ReentrancyAttacker, deployed by the attacker account against the guarded vault."""
    factory = fw.w3.eth.contract(abi=A.abi("ReentrancyAttacker"), bytecode=A.bytecode("ReentrancyAttacker"))
    tx_hash = factory.constructor(fw.dep.contracts["GuardedVault"]).transact({"from": fw.dep.roles["attacker"]})
    receipt = fw.w3.eth.wait_for_transaction_receipt(tx_hash)
    return fw.w3.eth.contract(address=receipt["contractAddress"], abi=A.abi("ReentrancyAttacker"))


def attack(fw, attacker_contract) -> dict:
    """Send the re-entrant withdrawal with a fixed gas limit, so that it is mined although it reverts."""
    tx_hash = attacker_contract.functions.attack().transact({"from": fw.dep.roles["attacker"], "gas": 3_000_000})
    receipt = fw.w3.eth.wait_for_transaction_receipt(tx_hash)
    trace = fw.w3.provider.make_request("debug_traceTransaction", [receipt["transactionHash"].to_0x_hex(),
                                                                   {"tracer": "callTracer"}])["result"]
    return {"status": receipt["status"], "error": A.decode_error(trace.get("output"))["name"]}


# ------------------------------------------------------------------ scenarios through the monitor
def test_split_drain_pauses_withdrawals_for_a_bounded_time(fw):
    w3, vault, lender = fw.w3, fw.contract("GuardedVault"), fw.contract("GuardedLender")
    alice, bob = fw.dep.roles["alice"], fw.dep.roles["bob"]
    guardian = Guardian.from_deployment(fw.dep, thresholds={"drain_pct": 5.0})   # 14.7 of 200 ETH is 7.35%
    seen: list[tuple[str, dict]] = []
    with events.capture(lambda kind, data: seen.append((kind, data))):
        drain(fw)
        [pause] = guardian.poll()

        assert pause["action"] == "pause" and pause["executed"] and pause["proposed"] is None
        assert (pause["guard"], pause["scope"], pause["duration"]) == (vault.address, "withdrawals", PAUSE)
        assert pause["trigger"]["detector"] == "outflow_burst" and codes(pause) == ["burst_accumulation"]
        # On-chain: the guardian's own key sent it, and the contract holds the same end time.
        receipt = w3.eth.get_transaction_receipt(pause["tx"])
        assert receipt["status"] == 1 and receipt["from"] == fw.dep.roles["guardian"]
        until = paused_until(vault, "withdrawals")
        assert until == pause["until"] == w3.eth.get_block(receipt["blockNumber"])["timestamp"] + PAUSE
        assert PAUSE < fw.dep.config["maxPauseDuration"]

        # The next withdrawal is refused by name, and so is a new hold request (same scope) ...
        refused = revert_of(vault.functions.withdraw(ETH), alice)
        assert refused["name"] == "ScopeIsPaused" and refused["args"] == {"scope": "withdrawals", "until": until}
        assert revert_of(vault.functions.requestWithdraw(ETH), alice)["name"] == "ScopeIsPaused"
        # ... while every other scope, and the other guard, carry on.
        D.send(w3, vault.functions.deposit(), bob, value=ETH)
        assert paused_until(vault, "deposits") == paused_until(vault, "admin") == 0
        assert paused_until(lender, "borrowing") == paused_until(lender, "supply") == 0

        # A further alert during the pause changes nothing and sends nothing.
        sent = sent_by_guardian(fw)
        again = guardian.handle(make_alert(vault.address, "correlated_sequence", Severity.CRITICAL))
        assert again["action"] == "pause" and not again["executed"] and again["tx"] is None
        assert again["outcome"] == f"already paused until chain time {until}; nothing sent" and again["until"] == until
        assert sent_by_guardian(fw) == sent and paused_until(vault, "withdrawals") == until

        # The pause ends by itself: nobody lifts it.
        D.warp(w3, PAUSE + 1)
        assert not is_paused(fw, vault, "withdrawals")
        D.send(w3, vault.functions.withdraw(ETH), alice)
        assert sent_by_guardian(fw) == sent

        # During the cooldown the guardian cannot pause again. It says so and sends nothing.
        available = vault.functions.pauseAvailableAt(A.scope_bytes("withdrawals")).call()
        assert available == until + fw.dep.config["pauseCooldown"]
        cooling = guardian.handle(make_alert(vault.address, "correlated_sequence", Severity.CRITICAL))
        assert cooling["action"] == "pause" and not cooling["executed"]
        assert cooling["tx"] is None and cooling["proposed"] is None and cooling["until"] is None
        assert cooling["outcome"].startswith(f"cannot pause: cooling down until chain time {available}")
        assert sent_by_guardian(fw) == sent and not is_paused(fw, vault, "withdrawals")
        D.send(w3, vault.functions.withdraw(ETH), alice)   # the market stays open
        # The contract would have refused anyway.
        direct = revert_of(vault.functions.guardianPause(A.scope_bytes("withdrawals"), PAUSE), fw.dep.roles["guardian"])
        assert direct["name"] == "PauseCoolingDown"

        # Once the cooldown is over a new pause is possible.
        D.warp(w3, fw.dep.config["pauseCooldown"])
        third = guardian.handle(make_alert(vault.address, "correlated_sequence", Severity.CRITICAL))
        assert third["executed"] and is_paused(fw, vault, "withdrawals")

    # Every decision that paused or tried to was announced, whatever came of it.
    announced = [data["action"] for kind, data in seen if kind == "firewall.pause"]
    assert announced == [pause, again, cooling, third]
    assert [d["id"] for d in guardian.actions()] == [third["id"], cooling["id"], again["id"], pause["id"]]
    assert guardian.status()["pauses"] == 2


def test_one_large_exit_next_to_small_ones_does_not_pause(fw):
    w3, vault = fw.w3, fw.contract("GuardedVault")
    guardian = Guardian.from_deployment(fw.dep)   # the monitor's own thresholds: 30% in 25 blocks
    sent = sent_by_guardian(fw)
    # The whale leaves through the hold path: 60 ETH go out in one transaction, by the book.
    D.send(w3, vault.functions.requestWithdraw(60 * ETH), fw.dep.roles["whale"])
    D.send(w3, vault.functions.approveHold(1, vault.functions.holdDigest(1).call()), fw.dep.roles["verdictSigner"])
    D.send(w3, vault.functions.finalizeHold(1), fw.dep.roles["routerOperator"])
    D.send(w3, vault.functions.withdraw(ETH), fw.dep.roles["alice"])
    D.send(w3, vault.functions.withdraw(ETH), fw.dep.roles["bob"])

    decisions = guardian.poll()

    # The monitor does raise a burst (62 of 200 ETH in three transactions) ...
    assert [(d["trigger"]["detector"], d["action"]) for d in decisions] \
        == [("value_outflow", "none"), ("outflow_burst", "none")]
    declined = decisions[-1]
    # ... and the guardian declines it: one transaction is 97% of it, and the big exit's own
    # value_outflow alert is the same outflow seen twice, not a second signal.
    assert codes(declined) == ["burst_single_exit"] and "97%" in declined["reasons"][0]["detail"]
    assert not declined["executed"] and declined["tx"] is None and declined["outcome"] == "no pause"
    assert codes(decisions[0]) == ["not_a_pause_signal"]
    assert paused_until(vault, "withdrawals") == 0 and sent_by_guardian(fw) == sent
    D.send(w3, vault.functions.withdraw(ETH), fw.dep.roles["alice"])   # the market is open


def test_untrusted_contract_naming_the_vault_is_watched_and_a_later_high_alert_pauses(fw):
    w3, vault, attacker = fw.w3, fw.contract("GuardedVault"), fw.dep.roles["attacker"]
    guardian = Guardian.from_deployment(fw.dep)
    sent = sent_by_guardian(fw)
    seen: list[str] = []
    with events.capture(lambda kind, data: seen.append(kind)):
        contract = deploy_attacker(fw)   # no flash-loan callback in it: the monitor says MEDIUM
        [watch] = guardian.poll()

    assert watch["action"] == "watch" and not watch["executed"] and watch["tx"] is None
    assert (watch["trigger"]["detector"], watch["trigger"]["severity"]) == ("attack_contract_deployed", "medium")
    assert codes(watch) == ["below_pause_line", "watching"]
    parties = {contract.address.lower(), attacker.lower()}
    assert set(watch["watched"]) == {w["address"] for w in guardian.watched()} == parties
    # Deploying a contract that mentions the vault does not buy anyone a pause.
    assert paused_until(vault, "withdrawals") == 0 and sent_by_guardian(fw) == sent
    assert "firewall.pause" not in seen and "firewall.watch" in seen

    # Neither does a serious alert about somebody else, nor a minor one about the watched contract.
    other = guardian.handle(make_alert(vault.address, "value_outflow", Severity.HIGH,
                                       tx_from=fw.dep.roles["alice"].lower()))
    minor = guardian.handle(make_alert(vault.address, "fresh_contract_caller", Severity.MEDIUM,
                                       tx_from=attacker.lower(), caller=contract.address.lower()))
    assert other["action"] == minor["action"] == "none"
    assert paused_until(vault, "withdrawals") == 0 and sent_by_guardian(fw) == sent

    # An alert of any kind at HIGH that involves the watched contract does.
    high = guardian.handle(make_alert(vault.address, "value_outflow", Severity.HIGH,
                                      tx_from=fw.dep.roles["bob"].lower(), tx_to=contract.address))
    assert high["action"] == "pause" and high["executed"] and codes(high) == ["watched_party"]
    assert contract.address.lower() in high["reasons"][0]["detail"]
    assert is_paused(fw, vault, "withdrawals") and paused_until(vault, "withdrawals") == high["until"]
    assert revert_of(vault.functions.withdraw(ETH), fw.dep.roles["alice"])["name"] == "ScopeIsPaused"


def test_blocked_reentrant_attack_by_a_watched_contract_pauses_withdrawals(fw):
    """What the guardian does about a re-entrant attack the guard already stopped, and why.

    The attack reverts on-chain with GuardReentrancy: layer 2 did its job and nothing left the
    vault. The monitor still sees the call pattern in the trace of the reverted transaction.

    The guardian pauses "withdrawals" for its bounded time. Not because of the reverted
    transaction alone (see the next test), but because two separate signals now point at the same
    party: untrusted code that embeds the vault's address was deployed (watched since then), and
    that same code made a re-entrant call into the vault. The guard stopped this attempt; the
    pause is for the next one, from an identified attacker, through a path the reentrancy lock
    does not cover (the vault's caps still let a large share out per hour).
    """
    w3, vault, attacker = fw.w3, fw.contract("GuardedVault"), fw.dep.roles["attacker"]
    guardian = Guardian.from_deployment(fw.dep)
    contract = deploy_attacker(fw)
    D.send(w3, contract.functions.prime(), attacker, value=20 * ETH)
    # The guard refuses an exit in the block of a deposit of 5 ETH or more; the attack must fail for its own reason.
    D.mine(w3)
    assert [d["action"] for d in guardian.poll()] == ["watch", "none"]   # deployed (watch), deposited (fresh caller)
    assert paused_until(vault, "withdrawals") == 0
    vault_before = w3.eth.get_balance(vault.address)

    outcome = attack(fw, contract)
    assert outcome == {"status": 0, "error": "GuardReentrancy"}        # blocked on-chain, in the same transaction
    assert w3.eth.get_balance(vault.address) == vault_before == 220 * ETH and contract.functions.reentries().call() == 0

    decisions = guardian.poll()

    by_detector = {d["trigger"]["detector"]: d for d in decisions}
    pause = by_detector["reentrancy_pattern"]
    assert pause["action"] == "pause" and pause["executed"] and pause["scope"] == "withdrawals"
    # The cause is the watched party. The alert itself is only HIGH: the monitor does not count
    # transfers of a transaction that reverted, so on its own it is below the pause line.
    assert codes(pause) == ["watched_party", "below_pause_line", "watching"]
    assert pause["trigger"]["severity"] == "high"
    assert is_paused(fw, vault, "withdrawals") and paused_until(vault, "withdrawals") == pause["until"]
    assert revert_of(vault.functions.withdraw(ETH), fw.dep.roles["alice"])["name"] == "ScopeIsPaused"
    D.send(w3, vault.functions.deposit(), fw.dep.roles["bob"], value=ETH)   # deposits are a different scope
    # The monitor also correlates the three detectors this sender tripped. That is a pause signal
    # too; the scope is paused already, so the guardian says so and sends nothing more.
    correlated = by_detector["correlated_sequence"]
    assert correlated["action"] == "pause" and not correlated["executed"] and correlated["tx"] is None
    assert correlated["outcome"].startswith("already paused until")
    assert sent_by_guardian(fw) == 1


def test_blocked_reentrant_attack_seen_alone_only_puts_the_attacker_on_watch(fw):
    """The same reverted attack, seen by a guardian that started after the contract was deployed.

    One reverted transaction is a single signal that cost its sender only gas. Pausing on it
    would let any stranger close withdrawals and use up the guardian's cooldown, so the guardian
    does not pause; it remembers the sender and the contract that called back in. A second
    serious alert about them does pause."""
    w3, vault, attacker = fw.w3, fw.contract("GuardedVault"), fw.dep.roles["attacker"]
    contract = deploy_attacker(fw)
    D.send(w3, contract.functions.prime(), attacker, value=20 * ETH)
    D.mine(w3)
    guardian = Guardian.from_deployment(fw.dep)   # starts watching here
    assert guardian.watched() == []

    assert attack(fw, contract) == {"status": 0, "error": "GuardReentrancy"}
    decisions = guardian.poll()

    by_detector = {d["trigger"]["detector"]: d for d in decisions}
    assert set(by_detector) == {"reentrancy_pattern", "fresh_contract_caller"}
    watch = by_detector["reentrancy_pattern"]
    assert watch["trigger"]["severity"] == "high"   # the call pattern is there, but nothing left the vault
    assert watch["action"] == "watch" and codes(watch) == ["below_pause_line", "watching"]
    assert not watch["executed"] and watch["tx"] is None
    assert {w["address"] for w in guardian.watched()} == {attacker.lower(), contract.address.lower()}
    assert paused_until(vault, "withdrawals") == 0 and sent_by_guardian(fw) == 0
    D.send(w3, vault.functions.withdraw(ETH), fw.dep.roles["alice"])   # nobody was locked out

    # The attacker tries again. Now it is a watched party behind a serious alert.
    assert attack(fw, contract) == {"status": 0, "error": "GuardReentrancy"}
    [pause] = [d for d in guardian.poll() if d["action"] == "pause"]
    assert pause["executed"] and codes(pause)[0] == "watched_party"
    assert is_paused(fw, vault, "withdrawals") and sent_by_guardian(fw) == 1


# ------------------------------------------------------------------ handle(), one policy branch at a time
def test_handle_reentrancy_pauses_only_when_value_left(fw):
    vault = fw.contract("GuardedVault")
    guardian = Guardian.from_deployment(fw.dep)
    path = f"{S1} -> {S2} -> {vault.address.lower()} -> {S2} -> {vault.address.lower()} (CALL)"
    # HIGH: the monitor saw the pattern and no net outflow. No pause; the parties are remembered.
    high = guardian.handle(make_alert(vault.address, "reentrancy_pattern", Severity.HIGH, tx_from=S1, tx_to=S2,
                                      call_paths=[path], wei_out="0", wei_in="0"))
    assert high["action"] == "watch" and codes(high) == ["below_pause_line", "watching"]
    assert high["watched"] == [S1, S2] and paused_until(vault, "withdrawals") == 0 and sent_by_guardian(fw) == 0
    # CRITICAL: value left during the re-entry. Pause.
    critical = guardian.handle(make_alert(vault.address, "reentrancy_pattern", Severity.CRITICAL, tx_from=S3,
                                          wei_out=str(5 * ETH), wei_in="0"))
    assert critical["action"] == "pause" and critical["executed"] and codes(critical)[0] == "reentrancy"
    assert "5.0000 ETH net" in critical["reasons"][0]["detail"]
    assert is_paused(fw, vault, "withdrawals") and critical["until"] == paused_until(vault, "withdrawals")


def test_handle_correlated_sequence_pauses_the_right_scope_of_the_right_guard(fw):
    vault, lender = fw.contract("GuardedVault"), fw.contract("GuardedLender")
    guardian = Guardian.from_deployment(fw.dep)
    on_lender = guardian.handle(make_alert(lender.address, "correlated_sequence", Severity.CRITICAL, tx_from=S1))
    assert on_lender["action"] == "pause" and on_lender["executed"] and codes(on_lender) == ["correlated_sequence"]
    assert (on_lender["guard"], on_lender["guard_name"], on_lender["scope"]) \
        == (lender.address, "GuardedLender", "borrowing")
    assert is_paused(fw, lender, "borrowing") and paused_until(lender, "supply") == 0
    assert paused_until(vault, "withdrawals") == 0   # one scope of one contract, never everything
    assert revert_of(lender.functions.borrow(ETH), fw.dep.roles["alice"])["name"] == "ScopeIsPaused"

    on_vault = guardian.handle(make_alert(vault.address, "correlated_sequence", Severity.CRITICAL, tx_from=S1))
    assert on_vault["executed"] and on_vault["scope"] == "withdrawals" and is_paused(fw, vault, "withdrawals")


def test_handle_attack_contract_with_a_flash_loan_callback_pauses(fw):
    vault = fw.contract("GuardedVault")
    guardian = Guardian.from_deployment(fw.dep)
    decision = guardian.handle(make_alert(
        vault.address, "attack_contract_deployed", Severity.HIGH, tx_from=S1, deployer=S1, created_address=S2,
        flash_loan_callbacks=["onFlashLoan(address,address,uint256,uint256,bytes)"]))
    assert decision["action"] == "pause" and decision["executed"] and codes(decision) == ["attack_contract", "watching"]
    assert is_paused(fw, vault, "withdrawals")
    assert {w["address"] for w in guardian.watched()} == {S1, S2}   # and it stays watched after the pause


def test_handle_outflow_burst_that_adds_up_pauses(fw):
    vault = fw.contract("GuardedVault")
    guardian = Guardian.from_deployment(fw.dep)
    # 41 of 60 ETH in one transaction is 68%, under the 70% line: an accumulation.
    decision = guardian.handle(burst(vault.address, [S1, S2, S3], largest=41))
    assert decision["action"] == "pause" and decision["executed"] and codes(decision) == ["burst_accumulation"]
    assert "68%" in decision["reasons"][0]["detail"] and is_paused(fw, vault, "withdrawals")


def test_handle_outflow_burst_with_one_dominant_exit_needs_a_second_signal(fw):
    vault = fw.contract("GuardedVault")
    guardian = Guardian.from_deployment(fw.dep)
    # The dominant exit raises its own value_outflow alert; that is the same outflow, not a second signal.
    assert guardian.handle(make_alert(vault.address, "value_outflow", Severity.HIGH, tx_from=S1))["action"] == "none"
    # Exactly at the line (42 of 60 ETH is 70%) counts as one large exit.
    declined = guardian.handle(burst(vault.address, [S1, S2], largest=42))
    assert declined["action"] == "none" and codes(declined) == ["burst_single_exit"]
    # An alert from somebody who is not one of its senders changes nothing.
    assert guardian.handle(make_alert(vault.address, "fresh_contract_caller", Severity.MEDIUM,
                                      tx_from=S3))["action"] == "none"
    assert paused_until(vault, "withdrawals") == 0 and sent_by_guardian(fw) == 0

    # Another alert from one of its senders does: the burst is corroborated after the fact.
    later = guardian.handle(make_alert(vault.address, "fresh_contract_caller", Severity.MEDIUM, tx_from=S2))
    assert later["action"] == "pause" and later["executed"] and codes(later) == ["burst_corroborated"]
    assert declined["trigger"]["alert_id"] in later["reasons"][0]["detail"]
    assert is_paused(fw, vault, "withdrawals")


def test_handle_outflow_burst_corroborated_by_an_earlier_alert_pauses(fw):
    vault, lender = fw.contract("GuardedVault"), fw.contract("GuardedLender")
    guardian = Guardian.from_deployment(fw.dep)
    earlier = make_alert(vault.address, "failed_tx_burst", Severity.MEDIUM, tx_from=S1)
    assert guardian.handle(earlier)["action"] == "none"
    # The same sender on another contract is not this contract's burst.
    assert guardian.handle(burst(lender.address, [S1, S2], largest=55))["action"] == "none"
    assert paused_until(lender, "borrowing") == 0

    decision = guardian.handle(burst(vault.address, [S1, S2], largest=55))
    assert decision["action"] == "pause" and decision["executed"] and codes(decision) == ["burst_corroborated"]
    assert earlier.id in decision["reasons"][0]["detail"] and is_paused(fw, vault, "withdrawals")


def test_handle_everything_else_does_not_pause(fw):
    vault = fw.contract("GuardedVault")
    guardian = Guardian.from_deployment(fw.dep)
    quiet = [("value_outflow", Severity.CRITICAL), ("token_outflow", Severity.CRITICAL), ("flash_loan", Severity.HIGH),
             ("fresh_contract_caller", Severity.MEDIUM), ("failed_tx_burst", Severity.MEDIUM),
             ("privileged_call", Severity.CRITICAL), ("privileged_event", Severity.CRITICAL),
             ("state_change", Severity.CRITICAL), ("some_future_detector", Severity.CRITICAL)]
    for detector, severity in quiet:
        decision = guardian.handle(make_alert(vault.address, detector, severity, tx_from=S1))
        assert decision["action"] == "none" and codes(decision) == ["not_a_pause_signal"], detector
        assert not decision["executed"] and decision["tx"] is None and decision["proposed"] is None
    assert paused_until(vault, "withdrawals") == 0 and sent_by_guardian(fw) == 0
    assert guardian.watched() == [] and len(guardian.actions()) == len(quiet)
    # A contract the guardian does not guard is none of its business.
    assert guardian.handle(make_alert(fw.dep.contracts["OpenVault"], "correlated_sequence", Severity.CRITICAL)) is None
    assert len(guardian.actions()) == len(quiet)


def test_watch_expires_and_policy_is_data(fw):
    vault = fw.contract("GuardedVault")
    policy = GuardianPolicy(watch_blocks=10, pause_seconds=120, rules={
        **DEFAULT_RULES, "privileged_call": Rule(signal="admin", code="privileged_call", pause_at=Severity.CRITICAL)})
    target = PauseTarget(vault.address, "GuardedVault", scopes={"outflow": "withdrawals", "admin": "admin"})
    guardian = Guardian(fw.url, [target], policy=policy)

    def deployed(contract: str, block: int) -> Alert:
        return make_alert(vault.address, "attack_contract_deployed", Severity.MEDIUM, block=block, tx_from=S1,
                          deployer=S1, created_address=contract)

    assert guardian.handle(deployed(S2, 100))["action"] == "watch"
    # Eleven blocks later the watch has lapsed.
    late = guardian.handle(make_alert(vault.address, "value_outflow", Severity.HIGH, block=111, tx_from=S2))
    assert late["action"] == "none" and paused_until(vault, "withdrawals") == 0
    assert S2 not in {w["address"] for w in guardian.watched()}
    # Inside the window it holds, and the pause lasts what the policy asks for.
    assert guardian.handle(deployed(S3, 200))["action"] == "watch"
    hit = guardian.handle(make_alert(vault.address, "value_outflow", Severity.HIGH, block=210, tx_from=S3))
    assert hit["action"] == "pause" and hit["executed"] and hit["duration"] == 120
    receipt = fw.w3.eth.get_transaction_receipt(hit["tx"])
    assert paused_until(vault, "withdrawals") == fw.w3.eth.get_block(receipt["blockNumber"])["timestamp"] + 120

    # A rule added as data: this policy pauses the admin scope on a successful untrusted privileged call.
    admin = guardian.handle(make_alert(vault.address, "privileged_call", Severity.CRITICAL, tx_from=S1))
    assert admin["executed"] and admin["scope"] == "admin" and codes(admin)[0] == "privileged_call"
    assert is_paused(fw, vault, "admin")


def test_pause_is_capped_by_the_guard_and_needs_a_configured_scope(fw):
    vault, lender = fw.contract("GuardedVault"), fw.contract("GuardedLender")
    targets = [PauseTarget(vault.address, "GuardedVault", scopes={"outflow": "withdrawals"}),
               PauseTarget(lender.address, "GuardedLender")]   # nothing configured for the lender
    guardian = Guardian(fw.url, targets, policy=GuardianPolicy(pause_seconds=10 ** 6))
    capped = guardian.handle(make_alert(vault.address, "correlated_sequence", Severity.CRITICAL))
    assert capped["executed"] and capped["duration"] == fw.dep.config["maxPauseDuration"] == 3600
    assert paused_until(vault, "withdrawals") == capped["until"]

    nowhere = guardian.handle(make_alert(lender.address, "correlated_sequence", Severity.CRITICAL))
    assert nowhere["action"] == "pause" and not nowhere["executed"] and nowhere["scope"] is None
    assert nowhere["outcome"] == "cannot pause: no scope is configured for outflow signals on GuardedLender"
    assert paused_until(lender, "borrowing") == paused_until(lender, "supply") == 0 and sent_by_guardian(fw) == 1


# ------------------------------------------------------------------ shape, switch, propose only
def test_decision_shape(fw):
    vault = fw.contract("GuardedVault")
    guardian = Guardian.from_deployment(fw.dep)
    trigger = make_alert(vault.address, "correlated_sequence", Severity.CRITICAL, block=7, tx_from=S1)
    decisions = [guardian.handle(make_alert(vault.address, "flash_loan", Severity.HIGH, tx_from=S1)),
                 guardian.handle(make_alert(vault.address, "attack_contract_deployed", Severity.MEDIUM,
                                            deployer=S1, created_address=S2)),
                 guardian.handle(trigger)]
    assert [d["action"] for d in decisions] == ["none", "watch", "pause"]
    for decision in decisions:
        assert DECISION_KEYS <= set(decision)
        assert json.loads(json.dumps(decision)) == decision
        assert decision["id"].startswith("GA-") and isinstance(decision["t"], float)
        assert isinstance(decision["duration"], int) and isinstance(decision["outcome"], str) and decision["outcome"]
        assert all(set(r) == {"code", "detail", "detector", "severity"} for r in decision["reasons"])
        assert {"alert_id", "detector", "severity", "title"} <= set(decision["trigger"])
    pause = decisions[-1]
    assert pause["trigger"] == {"alert_id": trigger.id, "detector": "correlated_sequence", "severity": "critical",
                                "title": trigger.title, "block": 7, "transactions": trigger.transactions}
    assert pause["duration"] == PAUSE and pause["until"] == paused_until(vault, "withdrawals")
    assert decisions[0]["duration"] == 0 and decisions[0]["until"] is None
    json.dumps(guardian.status()), json.dumps(guardian.watched())
    state = {(s["guard_name"], s["scope"]): s for s in guardian.pause_state()}
    assert state[("GuardedVault", "withdrawals")]["paused"] and not state[("GuardedVault", "deposits")]["paused"]
    assert state[("GuardedVault", "withdrawals")]["paused_until"] == pause["until"]
    assert not state[("GuardedLender", "borrowing")]["paused"]


def test_switched_off_guardian_decides_nothing(fw):
    vault = fw.contract("GuardedVault")
    guardian = Guardian.from_deployment(fw.dep, thresholds={"drain_pct": 5.0}, enabled=False)
    drain(fw)
    assert guardian.poll() == []
    assert guardian.handle(make_alert(vault.address, "correlated_sequence", Severity.CRITICAL)) is None
    assert guardian.actions() == [] and paused_until(vault, "withdrawals") == 0 and sent_by_guardian(fw) == 0
    # Switched on again it does not act on what was raised while it was off ...
    guardian.enabled = True
    assert guardian.poll() == [] and paused_until(vault, "withdrawals") == 0
    # ... and it does act on what comes next.
    assert guardian.handle(make_alert(vault.address, "correlated_sequence", Severity.CRITICAL))["executed"]
    assert is_paused(fw, vault, "withdrawals")


def test_off_the_sandbox_the_guardian_only_proposes(fw, monkeypatch):
    w3, vault = fw.w3, fw.contract("GuardedVault")
    call = vault.encode_abi("guardianPause", [A.scope_bytes("withdrawals"), PAUSE])

    # Told to propose only, on the sandbox.
    careful = Guardian.from_deployment(fw.dep, propose_only=True)
    proposed = careful.handle(make_alert(vault.address, "correlated_sequence", Severity.CRITICAL))
    assert proposed["action"] == "pause" and not proposed["executed"] and proposed["tx"] is None
    assert proposed["proposed"]["to"] == vault.address and proposed["proposed"]["data"] == call
    assert paused_until(vault, "withdrawals") == 0 and sent_by_guardian(fw) == 0

    # The same chain, seen as any chain that is not the local sandbox.
    guardian = Guardian.from_deployment(fw.dep)
    monkeypatch.setattr(keys, "is_sandbox", lambda rpc_url, chain_id: False)
    assert not guardian.sandbox and not guardian.can_send and guardian.status()["mode"] == "propose"
    decision = guardian.handle(make_alert(vault.address, "correlated_sequence", Severity.CRITICAL))
    assert decision["action"] == "pause" and not decision["executed"]
    assert decision["tx"] is None and decision["until"] is None and decision["duration"] == PAUSE
    assert decision["proposed"] == {"to": vault.address, "data": call, "function": "guardianPause(bytes32,uint32)",
                                    "args": ["withdrawals", PAUSE], "value": "0", "chain_id": 31337,
                                    "signer": "guardian"}
    assert decision["outcome"].startswith("proposed only (not on the local sandbox): nothing sent")
    assert paused_until(vault, "withdrawals") == 0 and sent_by_guardian(fw) == 0
    D.send(w3, vault.functions.withdraw(ETH), fw.dep.roles["alice"])   # nothing was paused

    # The proposed call is the real thing: sent by the guard's guardian, it pauses exactly that.
    w3.eth.wait_for_transaction_receipt(w3.eth.send_transaction(
        {"from": fw.dep.roles["guardian"], "to": decision["proposed"]["to"], "data": decision["proposed"]["data"]}))
    assert is_paused(fw, vault, "withdrawals")


def test_a_pause_the_guard_refuses_is_reported_not_raised(fw, monkeypatch):
    vault = fw.contract("GuardedVault")
    guardian = Guardian.from_deployment(fw.dep)
    # The service holds a key the guard does not know as its guardian.
    monkeypatch.setattr(keys, "service_account", lambda role, rpc_url, chain_id: keys.dev_account("spare"))
    seen: list[str] = []
    with events.capture(lambda kind, data: seen.append(kind)):
        decision = guardian.handle(make_alert(vault.address, "correlated_sequence", Severity.CRITICAL))
    assert decision["action"] == "pause" and not decision["executed"] and decision["tx"] is None
    assert decision["outcome"] == "cannot pause: NotGuardian(); nothing took effect" and decision["until"] is None
    assert paused_until(vault, "withdrawals") == 0 and fw.w3.eth.get_transaction_count(fw.dep.roles["spare"]) == 0
    assert seen == ["firewall.pause"]   # it tried, and that is announced


# ------------------------------------------------------------------ running a monitor
def test_attach_feeds_an_external_monitor_without_console_noise(fw, tmp_path, capsys):
    vault = fw.contract("GuardedVault")
    guardian = Guardian.from_deployment(fw.dep)
    watched = [watched_guard(vault.address, "GuardedVault", {fw.dep.roles["governance"]})]
    alerts_file = tmp_path / "alerts.jsonl"
    monitor = Monitor(MonitorConfig(rpc=fw.url, contracts=watched, alerts_file=alerts_file, trace_all_txs=True,
                                    thresholds={**DEFAULT_THRESHOLDS, "drain_pct": 5.0}))
    assert guardian.attach(monitor) is monitor and guardian.monitor is monitor
    guardian.attach(monitor)                                   # attaching again must not feed alerts twice
    assert isinstance(monitor.sink, _Feed) and isinstance(monitor.sink.inner, _Quiet)
    assert not isinstance(monitor.sink.inner.inner, (_Feed, _Quiet))

    first = fw.w3.eth.block_number + 1
    drain(fw)
    for number in range(first, fw.w3.eth.block_number + 1):   # the caller drives the monitor here
        monitor.process_block(number)

    assert is_paused(fw, vault, "withdrawals")
    [pause] = guardian.actions()
    assert pause["executed"] and pause["trigger"]["detector"] == "outflow_burst"
    # The monitor's alert file is kept; its console panels are not printed.
    [line] = alerts_file.read_text().splitlines()
    assert json.loads(line)["id"] == pause["trigger"]["alert_id"]
    assert capsys.readouterr().out == ""
    # Asked not to be quiet, the same monitor prints its panel for the next alert.
    guardian.attach(monitor, quiet=False)
    monitor.sink.emit(make_alert(fw.dep.contracts["OpenVault"], "flash_loan", Severity.HIGH))
    assert "flash_loan raised" in capsys.readouterr().out and len(alerts_file.read_text().splitlines()) == 2
    # A monitor the guardian builds for itself writes no file at all unless it is given one.
    assert Guardian.from_deployment(fw.dep).monitor.sink.path is None


def test_start_watches_the_deployment_in_the_background(fw, capsys):
    vault = fw.contract("GuardedVault")
    guardian = Guardian.from_deployment(fw.dep, thresholds={"drain_pct": 5.0})
    seen: list[str] = []
    with events.capture(lambda kind, data: seen.append(kind)):
        guardian.start(interval=0.05)   # the thread reports to the sink of the context that started it
        try:
            drain(fw)
            deadline = time.monotonic() + 20
            while paused_until(vault, "withdrawals") == 0 and time.monotonic() < deadline:
                time.sleep(0.05)
        finally:
            guardian.stop()
    assert is_paused(fw, vault, "withdrawals") and guardian.last_error is None
    assert [d["action"] for d in guardian.actions()] == ["pause"]
    assert "firewall.pause" in seen and "monitor.alert" in seen
    assert capsys.readouterr().out == ""
