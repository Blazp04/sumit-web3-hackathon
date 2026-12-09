"""The firewall drill, end to end: one real run on a throwaway chain, asserted step by step.

The drill starts its own Anvil node, deploys the demonstration set and sends every transaction of
the story for real. These tests run it once and read the result object and the event stream: what
each exploit took from the open twin, the named error each one hit on the guarded twin, that
legitimate calls passed, where the attestation, the hold and the pause ended, and that the events
are the documented ones in a usable order.
"""

from __future__ import annotations

import json
import re
import threading
from types import SimpleNamespace

import pytest

from breachzero import events
from breachzero.firewall import abi as A
from breachzero.firewall import deploy as D
from breachzero.firewall import drill as DR

ETH = D.ETH
STEP_IDS = [f"1.{n}" for n in range(1, 10)] + [f"2.{n}" for n in range(1, 5)] + [f"3.{n}" for n in range(1, 7)] \
    + [f"4.{n}" for n in range(1, 13)] + [f"5.{n}" for n in range(1, 7)] + [f"6.{n}" for n in range(1, 4)]
TX_KEYS = {"step", "label", "actor", "from", "to", "target", "twin", "protected", "call", "value_wei", "status",
           "error", "error_text", "gas_used", "fee_wei", "tx_hash", "block", "created", "legitimate", "balances"}
BALANCE_KEYS = {"name", "address", "before_wei", "after_wei", "delta_wei"}
OWN_EVENTS = {"drill.setup", "firewall.started", "drill.act", "drill.step", "firewall.tx", "firewall.services",
              "firewall.clock", "drill.result", "firewall.finished"}
SERVICE_EVENTS = {"firewall.decision", "firewall.hold", "firewall.verdict", "firewall.release", "firewall.watch",
                  "firewall.pause", "monitor.alert"}


def net(amount: int) -> int:
    """What a withdrawal pays its account: the vault keeps a 0.5% fee."""
    return amount - amount * 50 // 10_000


def _require_sandbox() -> None:
    from breachzero.tools.base import which

    if which("anvil") is None:
        pytest.skip("anvil (Foundry) is not installed")
    if not A.available() or not (A.OUT / "GuardedVault.sol" / "GuardedVault.json").exists():
        pytest.skip("firewall contracts are not built; run `forge build` in contracts/")


@pytest.fixture(scope="module")
def run(tmp_path_factory):
    """The whole drill, once, flat out. Everything below reads this one run."""
    _require_sandbox()
    out = tmp_path_factory.mktemp("firewall-drill")
    seen: list[tuple[str, dict]] = []
    with events.capture(lambda kind, data: seen.append((kind, data))):
        result = DR.run_drill(out, pace_s=0)
    return SimpleNamespace(result=result, events=seen, dir=out, facts=lambda sid: result.step(sid).facts)


def wei(value) -> int:
    assert isinstance(value, str) and re.fullmatch(r"-?[0-9]+", value), f"not a decimal wei string: {value!r}"
    return int(value)


# ------------------------------------------------------------------ the result as a whole
def test_every_step_behaved_as_the_story_says(run):
    result = run.result
    assert [s.id for s in result.steps] == STEP_IDS
    failed = [(s.id, s.observed) for s in result.steps if not s.ok]
    assert failed == [] and result.ok and not result.stopped
    for s in result.steps:
        assert s.act == int(s.id.split(".")[0]) and s.title and s.actor
        assert len(s.expected) > 20 and len(s.observed) > 10 and isinstance(s.facts, dict)
    json.dumps(result.to_json())   # the result is plain data
    assert json.loads((run.dir / "result.json").read_text())["ok"] is True


def test_wording_never_claims_the_contracts_are_secure(run):
    text = json.dumps(run.result.to_json())   # everything the drill itself says: steps, facts, summary
    assert not re.search(r"\b(secure|safe|safely|unhackable)\b", text, re.I)
    assert "—" not in text   # plain English, no em dashes
    assert "not a statement that the contracts have no other defects" in run.result.summary["wording"]


# ------------------------------------------------------------------ act 1: the on-chain guard
@pytest.mark.parametrize("open_id, guarded_id, error", [
    ("1.1", "1.2", "GuardReentrancy"), ("1.4", "1.5", "InvariantViolated"),
    ("1.6", "1.7", "OracleDeviation"), ("1.8", "1.9", "AttestationRequired")])
def test_each_exploit_takes_from_the_open_twin_and_reverts_by_name_on_the_guarded_twin(run, open_id, guarded_id, error):
    on_open, on_guarded = run.facts(open_id), run.facts(guarded_id)
    assert on_open["status"] == "mined" and on_open["error"] is None
    assert wei(on_open["taken_wei"]) > 0
    assert wei(on_open["target_before_wei"]) - wei(on_open["target_after_wei"]) == wei(on_open["taken_wei"])

    assert on_guarded["status"] == "reverted"
    assert on_guarded["error"] == on_guarded["expected_error"] == error
    assert on_guarded["error_text"].startswith(error + "(")
    assert wei(on_guarded["taken_wei"]) == 0 and wei(on_guarded["lost_wei"]) == 0
    assert on_guarded["target_before_wei"] == on_guarded["target_after_wei"]   # the balance is untouched

    # The attack transaction itself, as reported: the same call, aimed at the other twin.
    open_tx, guarded_tx = run.result.step(open_id).txs[-1], run.result.step(guarded_id).txs[-1]
    assert (open_tx["twin"], open_tx["protected"], open_tx["status"]) == ("open", False, "mined")
    assert (guarded_tx["twin"], guarded_tx["protected"], guarded_tx["status"]) == ("guarded", True, "reverted")
    assert guarded_tx["error"]["name"] == error and open_tx["call"] == guarded_tx["call"]
    assert open_tx["actor"] == guarded_tx["actor"] == "attacker"


def test_reentrancy_empties_the_open_vault_and_moves_nothing_on_the_guarded_one(run):
    on_open, on_guarded = run.facts("1.1"), run.facts("1.2")
    assert wei(on_open["target_before_wei"]) == 220 * ETH and wei(on_open["target_after_wei"]) == 0
    assert wei(on_open["lost_wei"]) == 200 * ETH     # everything but the attacker's own 20 ETH stake
    assert on_open["payouts"] == 11 and wei(on_open["attacker_gain_wei"]) == 11 * net(20 * ETH)
    assert wei(on_guarded["target_after_wei"]) == 220 * ETH   # the members' 200 and the attacker's own stake
    refill = run.facts("1.3")
    assert refill["status"] == "mined" and wei(refill["open_vault_wei"]) == 200 * ETH


def test_rebate_drain_is_stopped_by_the_solvency_invariant(run):
    on_open, on_guarded = run.facts("1.4"), run.facts("1.5")
    assert wei(on_open["lost_wei"]) == wei(on_open["taken_wei"]) == 20 * ETH   # 100 claims of 1% of 20 ETH
    assert wei(on_open["shortfall_wei"]) == 20 * ETH and wei(on_open["drainer_deposit_wei"]) == 20 * ETH
    assert on_guarded["invariant"] == "solvency" and on_guarded["error_text"] == "InvariantViolated(id=solvency)"
    assert wei(on_guarded["target_after_wei"]) == 240 * ETH


def test_price_manipulation_is_stopped_before_the_lender_uses_the_price(run):
    on_open, on_guarded = run.facts("1.6"), run.facts("1.7")
    assert wei(on_open["target_before_wei"]) == 100 * ETH
    assert wei(on_open["taken_wei"]) == wei(on_open["borrowed_wei"]) > 49 * ETH   # against 1 ETH of collateral
    assert wei(on_open["collateral_fair_value_wei"]) == ETH
    assert wei(on_open["lost_wei"]) == wei(on_open["taken_wei"]) - ETH
    assert 48 * ETH < wei(on_open["attacker_gain_wei"]) < wei(on_open["borrowed_wei"])
    assert wei(on_guarded["target_after_wei"]) == 100 * ETH and wei(on_guarded["debt_wei"]) == 0
    assert on_guarded["max_deviation_bps"] == 500
    assert wei(on_guarded["spot_wei"]) > 90 * wei(on_guarded["feed_wei"]) and wei(on_guarded["feed_wei"]) == D.FAIR_PRICE


def test_split_withdrawal_hits_the_attestation_threshold_on_the_call_that_crosses_it(run):
    on_open, on_guarded = run.facts("1.8"), run.facts("1.9")
    assert wei(on_open["taken_wei"]) == 12 * ETH
    assert wei(on_open["lost_wei"]) == 0             # its own deposit: an evaded limit, not a theft
    # 2 ETH per call against a 5 ETH threshold: the third call makes 6.
    assert (on_guarded["calls_made"], on_guarded["calls_planned"]) == (3, 6)
    assert wei(on_guarded["total_at_revert_wei"]) == 6 * ETH
    assert wei(on_guarded["target_after_wei"]) == 252 * ETH
    summary = {e["id"]: e for e in run.result.summary["exploits"]}
    assert summary["split"]["kind"] == "evasion" and all(summary[k]["kind"] == "theft"
                                                         for k in ("reentrancy", "rebate", "price"))


# ------------------------------------------------------------------ act 2: legitimate traffic
def test_small_traffic_passes_with_no_signature_directly_and_through_a_router(run):
    for sid in ("2.1", "2.2", "2.3", "2.4"):
        facts = run.facts(sid)
        assert facts["open_status"] == facts["guarded_status"] == "mined", sid
        assert 21_000 < facts["open_gas"] < facts["guarded_gas"] < 400_000, sid   # the guard costs gas, and says how much
        assert all(tx["error"] is None for tx in run.result.step(sid).txs)
    assert wei(run.facts("2.2")["received_wei"]) == net(ETH)          # direct
    assert wei(run.facts("2.3")["router_balance_wei"]) == ETH         # the router is the vault's caller
    assert wei(run.facts("2.4")["received_wei"]) == net(ETH)          # routed
    # No screener was asked anywhere in the first two acts.
    assert all(s["step"].split(".")[0] not in ("1", "2") for s in run.result.summary["screener"]["decisions"])


def test_the_caps_count_what_an_account_takes_out_beyond_what_it_put_in_this_window(run):
    """`counted_wei` is how far the guard's own window counter (`capUsage`) moved over the step."""
    # Alice takes back the 1 ETH she deposited a step earlier; the router takes back its own deposit.
    assert wei(run.facts("2.2")["counted_wei"]) == 0 and wei(run.facts("2.4")["counted_wei"]) == 0
    assert "counted 0 ETH" in run.result.step("2.2").observed
    # Alice has nothing left of this window's deposit, bob never made one: these are counted in full.
    assert wei(run.facts("3.2")["counted_wei"]) == 6 * ETH
    assert wei(run.facts("4.4")["counted_wei"]) == ETH
    gas = {row["call"]: row for row in run.result.summary["gas"]}
    covered, older = gas["withdraw 1 ETH"], gas["withdraw 1 ETH (an older deposit)"]
    assert "nothing is counted against the caps" in covered["note"] and "1 ETH is counted" in older["note"]
    assert gas["withdraw 1 ETH through a router"]["note"] == covered["note"]
    assert "first outflow this window counts against the caps" in gas["withdraw 6 ETH (guarded: with an attestation)"]["note"]
    # The same call on the open twin costs the same both times. On the guarded twin the counted
    # withdrawal reads and writes the cap counters, which the covered one never touches.
    assert covered["open_gas"] == older["open_gas"] and covered["guarded_gas"] < older["guarded_gas"]


# ------------------------------------------------------------------ act 3: attestation
def test_large_withdrawal_needs_an_attestation_and_goes_through_with_one(run):
    refused, paid = run.facts("3.1"), run.facts("3.2")
    assert (refused["status"], refused["error"]) == ("reverted", "AttestationRequired")
    assert paid["decision"] == "approve" and paid["codes"] == [] and paid["status"] == "mined"
    assert wei(paid["received_wei"]) == net(6 * ETH) and wei(paid["debited_wei"]) == 6 * ETH
    assert paid["nonce_used"] is True and wei(paid["simulated_outflow_wei"]) == 6 * ETH
    assert 0 < paid["latency_ms"] < 30_000
    attested = run.result.step("3.2").txs[-1]
    assert attested["call"].startswith("attestedCall(") and attested["status"] == "mined" and attested["protected"]


def test_attack_contract_is_declined_with_the_evidence(run):
    facts = run.facts("3.3")
    assert facts["decision"] == "decline" and facts["signature_returned"] is False
    assert facts["codes"] == ["simulation_reverted", "reentrancy_pattern"] and facts["route"] is None
    assert facts["simulated_revert"] == "GuardReentrancy" and facts["detector"] == "reentrancy_pattern"
    assert facts["severity"] in ("high", "critical") and "called again" in facts["evidence"]
    assert run.result.step("3.3").txs == []   # asking is not a transaction


def test_missing_access_control_is_open_on_one_twin_and_attested_on_the_other(run):
    hijack, refused, owner = run.facts("3.4"), run.facts("3.5"), run.facts("3.6")
    assert hijack["status"] == "mined" and hijack["fee_recipient_name"] == "attacker"
    assert (refused["status"], refused["error"]) == ("reverted", "AttestationRequired")
    assert refused["decision"] == "decline" and refused["codes"] == ["privileged_untrusted_caller", "simulation_reverted"]
    assert refused["simulated_revert"] == "InvariantViolated(id=admin-auth)"   # the guard's own second line
    assert refused["fee_recipient_name"] == "treasury"
    assert owner["decision"] == "approve" and owner["status"] == "mined" and owner["fee_recipient_name"] == "new treasury"
    assert owner["fee_recipient"] == run.result.info["actors"]["new treasury"]


# ------------------------------------------------------------------ act 4: hold and verdict
def test_exit_above_the_hold_threshold_is_held_approved_and_paid(run):
    direct, held, paid = run.facts("4.1"), run.facts("4.2"), run.facts("4.3")
    assert (direct["status"], direct["error"]) == ("reverted", "HoldRequired")
    assert direct["decision"] == "decline" and direct["route"] == "hold" and "hold_required" in direct["codes"]
    assert held["hold_status"] == "pending" and not held["forced"] and held["delay_s"] == 3_600
    assert wei(held["amount_wei"]) == wei(held["debited_wei"]) == wei(held["pending_total_wei"]) == 30 * ETH
    assert wei(held["left_the_vault_wei"]) == 0
    assert paid["verdict"] == "approve" and paid["executed"] and paid["codes"] == ["clean"]
    assert paid["hold_status"] == "released" and paid["approved"] is True
    assert wei(paid["received_wei"]) == net(30 * ETH)
    labels = [tx["label"] for tx in run.result.step("4.3").txs]
    assert labels == ["approveHold (verdict service)", "finalizeHold (verdict service)"]
    assert run.result.step("4.3").txs[0]["call"] == "approveHold(1, digest)"


def test_breachzero_offline_delays_an_exit_and_cannot_freeze_it(run):
    small, stuck, early, late = run.facts("4.4"), run.facts("4.5"), run.facts("4.6"), run.facts("4.7")
    assert small["screener_on"] is False and small["verdicts_on"] is False
    assert small["status"] == "mined" and wei(small["received_wei"]) == net(ETH)
    assert stuck["screener_offline"] is True
    assert (stuck["direct_status"], stuck["direct_error"]) == ("reverted", "AttestationRequired")
    assert stuck["hold_status"] == "pending" and stuck["approved"] is False and stuck["verdicts"] == 0
    assert wei(stuck["amount_wei"]) == 10 * ETH and stuck["delay_s"] == 3_600
    assert (early["status"], early["error"]) == ("reverted", "HoldNotReleasable")
    assert late["status"] == "mined" and late["hold_status"] == "released" and late["approved"] is False
    assert late["finalized_by"] == "bob" and wei(late["received_wei"]) == net(10 * ETH)   # paid to alice, sent by bob
    assert late["verdict_signer_transactions"] == 0
    finalize = run.result.step("4.7").txs[-1]
    assert finalize["actor"] == "bob" and finalize["from"] == run.result.info["actors"]["bob"]
    paid_to = {b["name"]: int(b["delta_wei"]) for b in finalize["balances"]}
    assert paid_to["alice"] == net(10 * ETH) and paid_to["bob"] == 0


def test_cancelled_hold_is_credited_back_and_the_next_one_is_forced_and_still_pays(run):
    cancelled, forced, paid = run.facts("4.8"), run.facts("4.9"), run.facts("4.10")
    assert cancelled["verdict"] == "cancel" and cancelled["executed"] and cancelled["codes"] == ["fresh_contract"]
    assert cancelled["detector"] == "fresh_contract_caller" and cancelled["hold_status"] == "cancelled"
    assert wei(cancelled["credited_back_wei"]) == 30 * ETH and wei(cancelled["paid_out_wei"]) == 0
    assert wei(cancelled["pending_total_wei"]) == 0 and cancelled["stale_verdicts"] == 0
    assert cancelled["next_hold_forced"] is True and cancelled["next_hold_delay_s"] == 21_600

    # Two days pass before the account asks again (guard v1 forgot a cancellation after one): still forced.
    assert forced["waited_s"] == 2 * 86_400 and forced["marked_after_the_wait"] is True
    assert forced["forced"] is True and forced["hold_status"] == "pending" and forced["delay_s"] == 21_600
    assert forced["verdict"] == "leave" and forced["executed"] is False and forced["codes"] == ["fresh_contract", "forced"]
    # The verdict key's cancellation carried the hold's own digest: it was refused for being forced.
    assert (forced["cancel_status"], forced["cancel_error"]) == ("reverted", "HoldNotCancellable")
    assert run.result.step("4.9").txs[-1]["call"] == 'cancelHold(4, "again", digest)'

    assert paid["hold_status"] == "released" and paid["forced"] is True and paid["executed"] is True
    assert wei(paid["received_wei"]) == net(30 * ETH)
    assert [h["hold_id"] for h in run.result.summary["holds"]] == [1, 2, 3, 4, 5, 6, 7]


def test_an_account_takes_its_own_hold_back_and_nothing_is_held_against_it(run):
    facts, step = run.facts("4.11"), run.result.step("4.11")
    assert facts["hold_id"] == 5
    # Nobody else can: the stranger's call reverts and the hold is still pending afterwards.
    assert (facts["stranger_status"], facts["stranger_error"]) == ("reverted", "NotHoldAccount")
    assert facts["expected_error"] == "NotHoldAccount" and facts["status_after_the_stranger"] == "pending"
    # Its own account can, at once: credited back inside the vault, nothing paid out.
    assert (facts["status"], facts["error"], facts["hold_status"]) == ("mined", None, "cancelled")
    assert facts["cancel_reason"] == "account"                       # what HoldCancelled carries on-chain
    assert wei(facts["credited_back_wei"]) == 8 * ETH and wei(facts["paid_out_wei"]) == 0
    assert wei(facts["left_the_vault_wei"]) == 0 and wei(facts["pending_total_wei"]) == 0
    # Not a verdict: the next hold is an ordinary one.
    assert facts["next_hold_forced"] is False and facts["next_hold_delay_s"] == 3_600
    request, stranger, own = step.txs
    assert [tx["actor"] for tx in step.txs] == ["bob", "attacker", "bob"]
    assert request["call"] == "requestWithdraw(8 ETH)" and stranger["call"] == own["call"] == "cancelOwnHold(5)"
    assert (stranger["status"], stranger["error"]["name"], own["status"]) == ("reverted", "NotHoldAccount", "mined")
    # The transaction as reported agrees: the account's balance and the vault's did not move.
    assert {b["name"]: int(b["delta_wei"]) for b in own["balances"]} == {"bob": 0, "GuardedVault": 0}
    assert request["legitimate"] and own["legitimate"] and not stranger["legitimate"]
    row = next(h for h in run.result.summary["holds"] if h["hold_id"] == 5)
    assert row["account"] == "bob" and row["step"] == "4.11" and row["forced"] is False and "taken back" in row["outcome"]


def test_a_verdict_with_the_digest_of_another_hold_is_refused_and_the_hold_is_untouched(run):
    facts, step = run.facts("4.12"), run.result.step("4.12")
    # The member's next hold after taking one back: ordinary, as step 4.11 said it would be.
    assert facts["hold_id"] == 6 and facts["forced"] is False and facts["delay_s"] == 3_600
    # The wrong digest is that of the hold of 4.11: the same account and amount, another request time.
    assert facts["other_hold_id"] == 5 == run.facts("4.11")["hold_id"]
    assert facts["same_account_and_amount"] is True and facts["requested_at"] > facts["other_requested_at"]
    assert facts["digest"] != facts["wrong_digest"]
    assert all(len(facts[k]) == 66 and facts[k].startswith("0x") for k in ("digest", "wrong_digest"))
    assert (facts["approve_status"], facts["approve_error"]) == ("reverted", "HoldMismatch")
    assert (facts["cancel_status"], facts["cancel_error"]) == ("reverted", "HoldMismatch")
    assert facts["expected_error"] == "HoldMismatch" and facts["untouched"] is True
    # The verdict that carries the hold's own digest goes through and the hold is paid.
    assert facts["verdict"] == "approve" and facts["executed"] is True and facts["codes"] == ["clean"]
    assert facts["hold_status"] == "released" and facts["approved"] is True
    assert wei(facts["received_wei"]) == net(8 * ETH)

    request, approve, cancel, approved, paid = step.txs
    assert request["actor"] == "bob" and request["legitimate"]
    for refused in (approve, cancel):
        assert refused["actor"] == "verdict signer" and refused["status"] == "reverted"
        assert refused["error"] == {"name": "HoldMismatch", "signature": "HoldMismatch(uint256)", "args": {"id": 6}}
        assert refused["from"] == run.result.info["signers"]["verdict_signer"] and "digest of hold 5" in refused["call"]
    assert approve["call"].startswith("approveHold(6, ") and cancel["call"].startswith("cancelHold(6, ")
    assert [tx["label"] for tx in (approved, paid)] == ["approveHold (verdict service)", "finalizeHold (verdict service)"]
    assert approved["status"] == paid["status"] == "mined" and approved["call"] == "approveHold(6, digest)"
    assert {b["name"]: int(b["delta_wei"]) for b in paid["balances"]}["bob"] == net(8 * ETH)
    row = next(h for h in run.result.summary["holds"] if h["hold_id"] == 6)
    assert row["step"] == "4.12" and "digest of hold 5 was refused" in row["outcome"] and row["outcome"].endswith("released")


# ------------------------------------------------------------------ act 5: monitor and scoped pause
def test_burst_is_seen_by_the_monitor_and_pauses_one_scope_for_a_bounded_time(run):
    watch, burst, pause = run.facts("5.1"), run.facts("5.2"), run.facts("5.3")
    assert watch["decisions"] == ["watch"] and watch["detector"] == "attack_contract_deployed"
    assert watch["severity"] == "medium" and watch["paused"] is False
    assert watch["watched"] == ["attacker", "new attack contract"]
    assert burst["statuses"] == ["mined"] * 3 and wei(burst["total_wei"]) == 3 * 49 * ETH // 10
    assert pause["detector"] == "outflow_burst" and pause["codes"] == ["burst_accumulation"]
    assert pause["executed"] is True and pause["paused"] is True and pause["scope"] == "withdrawals"
    assert pause["duration_s"] == 900 <= pause["max_pause_s"]

    during, after, again = run.facts("5.4"), run.facts("5.5"), run.facts("5.6")
    assert (during["withdraw_status"], during["withdraw_error"]) == ("reverted", "ScopeIsPaused")
    assert during["paused_scope"] == "withdrawals" and during["until"] == pause["until"]
    assert during["deposit_status"] == "mined"                      # another scope keeps working
    assert after["expired"] is True and after["unpause_transactions"] == 0 and after["status"] == "mined"
    assert after["chain_time"] >= after["paused_until"] == pause["until"]
    assert (again["status"], again["error"]) == ("reverted", "PauseCoolingDown")
    assert again["available_at"] == pause["until"] + again["cooldown_s"] and again["paused"] is False


# ------------------------------------------------------------------ act 6: limits that need no service
def test_window_cap_stops_attested_withdrawals_and_leaves_the_hold_path_open(run):
    facts, step = run.facts("6.1"), run.result.step("6.1")
    # Nobody helped and nobody interfered: every service was off and the scope was not paused.
    assert (facts["screener_on"], facts["verdicts_on"], facts["guardian_on"], facts["scope_paused"]) == (False,) * 4
    chunk, cap = wei(facts["chunk_wei"]), wei(facts["window_cap_wei"])
    assert chunk == 20 * ETH and wei(facts["attest_threshold_wei"]) <= chunk < wei(facts["hold_threshold_wei"])
    # A fresh window: nothing counted yet, and the cap the contract quoted before it opened is the
    # cap it had once the first withdrawal had opened it. Half of what the vault held at that moment.
    assert wei(facts["counted_before_wei"]) == 0 and wei(facts["counted_after_first_wei"]) == chunk
    assert wei(facts["window_cap_quoted_wei"]) == cap == wei(facts["vault_before_wei"]) // 2 == 9115 * ETH // 100
    # The account could have paid for one more: its own deposit was not what ran out.
    mined, total = facts["chunks_mined"], wei(facts["mined_total_wei"])
    assert (mined, total) == (4, 80 * ETH) and wei(facts["account_deposit_wei"]) >= total + chunk
    assert total <= cap < total + chunk
    # Each mined withdrawal used its attestation; the refused one carried one too and did not get to use it.
    assert facts["attestations_used"] == mined and facts["refused_attestation_used"] is False
    assert (facts["refused_status"], facts["refused_error"]) == ("reverted", "WindowOutflowCapExceeded")
    assert facts["expected_error"] == "WindowOutflowCapExceeded"
    assert wei(facts["attempted_wei"]) == wei(facts["expected_attempted_wei"]) == total + chunk == 100 * ETH
    assert wei(facts["cap_in_error_wei"]) == cap
    # The refused call counted nothing and moved nothing: the vault fell by exactly what was mined.
    assert wei(facts["counted_after_wei"]) == total and wei(facts["window_cap_after_wei"]) == cap
    assert wei(facts["vault_fell_by_wei"]) == total
    # The hold path stayed open, and nothing is left pending.
    assert (facts["hold_id"], facts["hold_status"], facts["hold_forced"]) == (7, "pending", False)
    assert wei(facts["hold_amount_wei"]) == chunk and facts["hold_status_after"] == "cancelled"
    assert wei(facts["pending_total_wei"]) == 0
    assert wei(facts["account_deposit_after_wei"]) == wei(facts["account_deposit_wei"]) - total

    # The transactions as reported say the same thing.
    *withdrawals, request, back = step.txs
    assert [tx["status"] for tx in withdrawals] == ["mined"] * 4 + ["reverted"]
    assert all(tx["call"] == "attestedCall(attestation, signatures, withdraw(20 ETH))" and tx["actor"] == "whale"
               and tx["twin"] == "guarded" and not tx["legitimate"] for tx in withdrawals)
    assert len({tx["block"] for tx in withdrawals}) == 5          # one block each: the block cap is not what stopped it
    for tx in withdrawals[:4]:
        moved = {b["name"]: int(b["delta_wei"]) for b in tx["balances"]}
        assert moved == {"whale": net(chunk), "GuardedVault": -chunk, "new treasury": chunk - net(chunk)}
    assert withdrawals[4]["error"] == {"name": "WindowOutflowCapExceeded",
                                       "signature": "WindowOutflowCapExceeded(uint256,uint256)",
                                       "args": {"attempted": str(100 * ETH), "cap": str(cap)}}
    assert (request["call"], request["status"]) == ("requestWithdraw(20 ETH)", "mined")
    assert (back["call"], back["status"]) == ("cancelOwnHold(7)", "mined")
    assert "own money" in step.observed and "nothing was taken from anyone" in step.observed
    assert "theft" not in step.observed.lower() and "stolen" in step.expected   # the premise is said out loud
    row = next(h for h in run.result.summary["holds"] if h["hold_id"] == 7)
    assert (row["step"], row["account"], row["forced"]) == ("6.1", "whale", False)
    assert "window cap was reached" in row["outcome"] and row["outcome"].endswith("cancelled")


def test_money_cannot_leave_in_the_block_in_which_five_eth_of_it_came_in(run):
    facts, step = run.facts("6.2"), run.result.step("6.2")
    assert wei(facts["deposit_wei"]) == 6 * ETH >= wei(facts["threshold_wei"]) == 5 * ETH
    assert wei(facts["withdrawal_wei"]) == ETH
    open_in, open_out, guarded_in, guarded_out, later = step.txs
    # The open twin: both mined, and really in one block.
    assert (facts["open_deposit_status"], facts["open_withdrawal_status"]) == ("mined", "mined")
    assert facts["open_same_block"] is True and facts["open_deposit_block"] == facts["open_withdrawal_block"]
    assert open_in["block"] == open_out["block"] == facts["open_deposit_block"]
    assert (open_in["twin"], open_out["twin"], open_in["status"], open_out["status"]) == ("open", "open", "mined", "mined")
    # The guarded twin: the deposit is mined, the withdrawal of the same block is refused by name.
    assert (facts["guarded_deposit_status"], facts["guarded_withdrawal_status"]) == ("mined", "reverted")
    assert facts["guarded_withdrawal_error"] == facts["expected_error"] == "SameBlockRoundTrip"
    assert facts["guarded_same_block"] is True and guarded_in["block"] == guarded_out["block"] == facts["guarded_deposit_block"]
    assert guarded_in["block"] == open_in["block"] + 1
    assert facts["banned_account"].lower() == guarded_out["from"].lower() == run.result.info["actors"]["attacker"].lower()
    assert guarded_out["error"]["name"] == "SameBlockRoundTrip" and guarded_out["error"]["signature"] == "SameBlockRoundTrip(address)"
    assert wei(facts["vault_rose_by_wei"]) == 6 * ETH
    # One block later the same call is mined: the rule costs the account a block, not its money.
    assert (facts["later_status"], facts["later_error"]) == ("mined", None)
    assert facts["later_block"] == later["block"] == guarded_in["block"] + 1
    assert wei(facts["later_received_wei"]) == net(ETH) and later["call"] == guarded_out["call"] == "withdraw(1 ETH)"

    # Two transactions in one block are still reported one by one: the second starts where the first
    # ended, and the reverted one moved nothing.
    for first, second in ((open_in, open_out), (guarded_in, guarded_out)):
        assert first["from"] == second["from"] and first["tx_hash"] != second["tx_hash"]
        ends = {b["address"]: b["after_wei"] for b in first["balances"]}
        assert {b["address"]: b["before_wei"] for b in second["balances"]} == ends
    assert {b["name"]: int(b["delta_wei"]) for b in guarded_in["balances"]} == {"attacker": -6 * ETH, "GuardedVault": 6 * ETH}
    assert {b["name"]: int(b["delta_wei"]) for b in guarded_out["balances"]} == {"attacker": 0, "GuardedVault": 0}
    assert {b["name"]: int(b["delta_wei"]) for b in open_out["balances"]}["OpenVault"] == -ETH
    assert not any(tx["legitimate"] for tx in step.txs)


def test_a_small_deposit_and_withdrawal_in_one_block_pass(run):
    facts, step = run.facts("6.3"), run.result.step("6.3")
    assert wei(facts["deposit_wei"]) == wei(facts["withdrawal_wei"]) == ETH < wei(facts["threshold_wei"]) == 5 * ETH
    assert (facts["deposit_status"], facts["withdrawal_status"], facts["withdrawal_error"]) == ("mined", "mined", None)
    assert facts["same_block"] is True and facts["deposit_block"] == facts["withdrawal_block"]
    assert wei(facts["received_wei"]) == net(ETH)
    deposit, withdrawal = step.txs
    assert deposit["block"] == withdrawal["block"] == facts["deposit_block"] == run.facts("6.2")["later_block"] + 1
    assert deposit["actor"] == withdrawal["actor"] == "alice" and deposit["legitimate"] and withdrawal["legitimate"]
    assert {b["name"]: int(b["delta_wei"]) for b in withdrawal["balances"]} == {
        "alice": net(ETH), "GuardedVault": -ETH, "new treasury": ETH - net(ETH)}


def test_value_moves_reads_what_a_traced_transaction_kept():
    a, b, c, d = ("0x" + ch * 40 for ch in "abcd")
    frame = lambda kind, src, dst, value, **more: {"type": kind, "from": src, "to": dst, "value": hex(value), **more}  # noqa: E731
    trace = frame("CALL", a.upper().replace("0X", "0x"), b, 5, calls=[
        frame("CALL", b, c, 2),
        frame("DELEGATECALL", b, b, 5),                               # the same value seen again: moves nothing
        {"type": "STATICCALL", "from": b, "to": d},                   # no value field at all
        frame("CALL", b, d, 1, error="execution reverted", calls=[frame("CALL", d, a, 1)]),   # undone, with what is under it
        frame("CALL", b, a, 0),
    ])
    assert DR.value_moves(trace) == [(a, b, 5), (b, c, 2)]
    assert DR.value_moves({**trace, "error": "execution reverted"}) == [] and DR.value_moves({}) == []


# ------------------------------------------------------------------ the summary
def test_summary_reports_what_was_blocked_what_passed_and_what_it_cost(run):
    s = run.result.summary
    assert [(e["id"], e["stopped_by"], e["layer"], e["blocked"]) for e in s["exploits"]] == [
        ("reentrancy", "GuardReentrancy", 2, True), ("rebate", "InvariantViolated", 2, True),
        ("price", "OracleDeviation", 2, True), ("split", "AttestationRequired", 3, True)]
    for e in s["exploits"]:
        assert wei(e["open"]["taken_wei"]) > 0 and e["open"]["status"] == "mined"
        assert wei(e["guarded"]["taken_wei"]) == wei(e["guarded"]["lost_wei"]) == 0 and e["guarded"]["status"] == "reverted"
        assert (wei(e["open"]["lost_wei"]) > 0) == (e["kind"] == "theft")
    assert s["legitimate"]["passed"] == s["legitimate"]["total"] == len(s["legitimate"]["calls"]) >= 12

    assert [row["call"] for row in s["gas"]] == [
        "deposit 1 ETH", "withdraw 1 ETH", "deposit 1 ETH through a router", "withdraw 1 ETH through a router",
        "withdraw 6 ETH (guarded: with an attestation)", "exit 30 ETH (guarded: hold request plus finalize)",
        "withdraw 1 ETH (an older deposit)"]
    for row in s["gas"]:
        assert row["guarded_gas"] > row["open_gas"] > 21_000 and row["note"]
        assert row["overhead_gas"] == row["guarded_gas"] - row["open_gas"] and row["overhead_pct"] > 0

    scr = s["screener"]
    assert (scr["requests"], scr["approved"], scr["declined"]) == (5, 2, 3)
    assert [d["step"] for d in scr["decisions"]] == ["3.2", "3.3", "3.5", "3.6", "4.1"]
    assert 0 < scr["latency_ms"]["min"] <= scr["latency_ms"]["median"] <= scr["latency_ms"]["max"] < 30_000

    assert [(f["id"], f["steps"]) for f in s["liveness"]] == [
        ("offline", ["4.4", "4.5", "4.6", "4.7"]), ("one_veto", ["4.8", "4.9", "4.10"]), ("own_cancel", ["4.11"]),
        ("verdict_binding", ["4.12"]), ("bounded_pause", ["5.3", "5.4", "5.5", "5.6"]), ("window_cap", ["6.1"]),
        ("same_block", ["6.2", "6.3"])]
    assert "5 ETH or more" in s["liveness"][-1]["title"]
    assert all(f["shown"] is True and f["title"] and f["detail"] for f in s["liveness"])
    assert s["pause"] == {"scope": "withdrawals", "duration_s": 900, "until": run.facts("5.3")["until"],
                          "expired": True, "second_refused": True, "refused_with": "PauseCoolingDown"}
    # Act 6 reaches an outflow cap, so the summary no longer says that no step does. It says who signed there.
    assert len(s["limits"]) >= 4 and DR.NO_CAP_REACHED not in s["limits"]
    assert not any("reaches an outflow cap" in item for item in s["limits"])
    assert any("In act 6 the drill signs the attestations itself" in item for item in s["limits"])
    # Act 6 is not counted among the exploit attempts: its accounts move their own money.
    assert len(s["exploits"]) == 4 and all(e[side]["step"].startswith("1.") for e in s["exploits"] for side in ("open", "guarded"))
    assert [c["step"] for c in s["legitimate"]["calls"]][-2:] == ["6.3", "6.3"] and s["legitimate"]["total"] == 20


# ------------------------------------------------------------------ the event stream
def test_event_stream_is_the_documented_one_in_a_usable_order(run):
    kinds = [k for k, _ in run.events]
    assert kinds[:2] == ["drill.setup", "firewall.started"] and kinds[-1] == "firewall.finished"
    assert kinds.count("firewall.started") == kinds.count("firewall.finished") == 1
    assert OWN_EVENTS | SERVICE_EVENTS <= set(kinds)
    assert set(kinds) <= OWN_EVENTS | SERVICE_EVENTS | {"monitor.block"}
    json.dumps([d for _, d in run.events])   # every payload is JSON as it is

    started = run.events[1][1]
    assert started["chain_id"] == 31337 and started["sandbox"] is True
    names = {c["name"]: c for c in started["contracts"]}
    assert names["OpenVault"]["twin"] == "open" and names["GuardedVault"]["twin"] == "guarded"
    assert {"owner", "alice", "bob", "whale", "attacker", "treasury", "new treasury"} == set(started["actors"])
    assert started["config"]["attestThreshold"] == str(5 * ETH) and started["config"]["holdThreshold"] == str(25 * ETH)
    # The configuration of guard v2: a cap ceiling (none here), and no memory of a cancellation to run out.
    assert started["config"]["capCeiling"] == 0 and started["config"]["capFloor"] == str(10 * ETH)
    assert "cancelMemory" not in started["config"] and len(started["config"]) == 14
    assert [g["name"] for g in started["guards"]] == ["GuardedVault", "GuardedLender"]
    assert started["guards"][0]["scopes"] == ["withdrawals", "deposits", "admin"]
    assert [layer["layer"] for layer in started["layers"]] == [1, 2, 3, 4, 5]
    assert started == run.result.info

    # Acts in order; every step opens, reports and closes before the next one starts.
    assert [d["act"] for k, d in run.events if k == "drill.act"] == [1, 2, 3, 4, 5, 6]
    assert [(d["act"], d["layer"]) for k, d in run.events if k == "drill.act"] == [(1, 2), (2, 2), (3, 3), (4, 4), (5, 5),
                                                                                (6, 2)]
    assert all(set(d) == {"act", "title", "layer", "summary"} for k, d in run.events if k == "drill.act")
    assert [d["title"] for k, d in run.events if k == "drill.act"][-1] == "Speed limits that need nobody"
    assert started["acts"] == [{"act": d["act"], "title": d["title"], "layer": d["layer"]}
                               for k, d in run.events if k == "drill.act"]
    current, act, order, inside = None, 0, [], {}
    for kind, data in run.events[2:-1]:
        if kind == "drill.act":
            assert current is None and data["act"] == act + 1
            act = data["act"]
        elif kind == "drill.step":
            assert current is None and data["act"] == act
            assert set(data) == {"id", "act", "title", "actor", "expected"}
            current = data["id"]
            order.append(current)
            inside[current] = []
        elif kind == "drill.result":
            assert data["id"] == current
            assert set(data) == {"id", "act", "title", "actor", "expected", "observed", "ok", "facts"}
            step = run.result.step(current)
            assert (data["ok"], data["observed"], data["facts"]) == (step.ok, step.observed, step.facts)
            current = None
        else:
            assert current is not None, f"{kind} outside a step"
            inside[current].append(kind)
            if kind in ("firewall.tx", "firewall.services", "firewall.clock"):
                assert data["step"] == current
    assert order == STEP_IDS and current is None

    # The services' own events land in the steps that poll them.
    def steps_with(kind: str) -> list[str]:
        return [sid for sid in STEP_IDS for k in inside[sid] if k == kind]

    assert steps_with("firewall.decision") == ["3.2", "3.3", "3.5", "3.6", "4.1"]
    # The hold of 4.11 was taken back before the service looked: it is never announced or ruled on.
    assert steps_with("firewall.hold") == ["4.3", "4.8", "4.9", "4.12"] == steps_with("firewall.verdict")
    assert [d["hold"]["hold_id"] for k, d in run.events if k == "firewall.hold"] == [1, 3, 4, 6]
    assert all(len(d["hold"]["digest"]) == 66 for k, d in run.events if k == "firewall.hold")
    assert steps_with("firewall.release") == ["4.10"]
    assert steps_with("firewall.services") == ["4.4", "4.8", "5.1", "6.1"]
    assert steps_with("firewall.clock") == ["4.7", "4.9", "4.10", "5.5", "6.1"]
    # No service says anything in act 6: it is the contract alone, and transactions.
    assert all(set(inside[sid]) <= {"firewall.tx", "firewall.services", "firewall.clock"} for sid in ("6.1", "6.2", "6.3"))
    assert steps_with("firewall.watch") == ["5.1"] and steps_with("firewall.pause") == ["5.3"]
    assert steps_with("monitor.alert") == ["5.1", "5.3"]
    assert not any(k.startswith("monitor.") for sid in STEP_IDS if not sid.startswith("5.") for k in inside[sid])

    switches = [(d["screener"], d["verdicts"], d["guardian"]) for k, d in run.events if k == "firewall.services"]
    assert switches == [(False, False, False), (True, True, False), (True, True, True), (False, False, False)]
    clocks = [d["advanced_s"] for k, d in run.events if k == "firewall.clock"]
    assert clocks[:3] == [3_601, 2 * 86_400, 21_601] and 0 < clocks[3] <= 901 and clocks[4:] == [3_601]

    finished = run.events[-1][1]
    assert finished == {"ok": True, "stopped": False, "steps_total": 40, "steps_passed": 40,
                        "summary": run.result.summary}


def test_every_transaction_event_is_flat_and_carries_what_the_ui_shows(run):
    txs = [d for k, d in run.events if k == "firewall.tx"]
    assert txs == [tx for step in run.result.steps for tx in step.txs] and len(txs) > 50
    hashes = set()
    for tx in txs:
        assert set(tx) == TX_KEYS
        assert tx["status"] in ("mined", "reverted") and tx["twin"] in ("open", "guarded", None)
        assert tx["protected"] is (None if tx["twin"] is None else tx["twin"] == "guarded")
        assert re.fullmatch(r"0x[0-9a-f]{64}", tx["tx_hash"]) and tx["tx_hash"] not in hashes
        hashes.add(tx["tx_hash"])
        assert tx["gas_used"] > 21_000 and wei(tx["fee_wei"]) > 0 and wei(tx["value_wei"]) >= 0 and tx["block"] > 0
        if tx["status"] == "reverted":
            assert set(tx["error"]) == {"name", "signature", "args"} and tx["error_text"].startswith(tx["error"]["name"])
            # A reverted transaction moved nothing: every balance it lists is where it was.
            assert all(wei(b["delta_wei"]) == 0 for b in tx["balances"]), tx["label"]
        else:
            assert tx["error"] is None and tx["error_text"] is None
        assert tx["balances"] and tx["balances"][0]["address"] == tx["from"]
        for b in tx["balances"]:
            assert set(b) == BALANCE_KEYS and b["name"]
            fee = wei(tx["fee_wei"]) if b["address"] == tx["from"] else 0
            assert wei(b["after_wei"]) - wei(b["before_wei"]) + fee == wei(b["delta_wei"])
    # Every named error the run met.
    assert {tx["error"]["name"] for tx in txs if tx["error"]} == {
        "GuardReentrancy", "InvariantViolated", "OracleDeviation", "AttestationRequired", "HoldRequired",
        "HoldNotReleasable", "HoldNotCancellable", "NotHoldAccount", "HoldMismatch", "ScopeIsPaused",
        "PauseCoolingDown", "WindowOutflowCapExceeded", "SameBlockRoundTrip"}
    # Only the pairs of act 6 share a block, and each such pair is one sender's deposit and withdrawal.
    by_block: dict[int, list[dict]] = {}
    for tx in txs:
        by_block.setdefault(tx["block"], []).append(tx)
    shared = [group for group in by_block.values() if len(group) > 1]
    assert [[tx["step"] for tx in group] for group in shared] == [["6.2", "6.2"], ["6.2", "6.2"], ["6.3", "6.3"]]
    assert all(len({tx["from"] for tx in group}) == 1 for group in shared)
    # Legitimate calls on the guarded twin all went through.
    legit = [tx for tx in txs if tx["legitimate"]]
    assert legit and all(tx["status"] == "mined" and tx["twin"] == "guarded" for tx in legit)


# ------------------------------------------------------------------ stopping, and small pieces
def test_a_stopped_drill_says_so_and_cleans_up(tmp_path):
    _require_sandbox()
    stop = threading.Event()
    seen: list[str] = []
    ready: list[dict] = []
    # Stop as soon as the contracts are up: the drill ends before the first act.
    with events.capture(lambda kind, data: seen.append(kind)):
        result = DR.run_drill(tmp_path, pace_s=0, stop=stop, on_ready=lambda info: (ready.append(info), stop.set()))
    assert result.stopped and not result.ok and result.steps == []
    assert seen == ["drill.setup", "firewall.started", "firewall.finished"]
    assert ready and ready[0]["chain_id"] == 31337
    # Nothing was shown, and the summary says so instead of repeating the story.
    assert all(f["shown"] is False and f["detail"].startswith("Not shown in this run") for f in result.summary["liveness"])
    assert all(e["blocked"] is False and e["stopped_by"] is None and e["note"].startswith("Not shown as blocked")
               for e in result.summary["exploits"])
    assert result.summary["legitimate"] == {"passed": 0, "total": 0, "calls": []} and result.summary["gas"] == []
    assert DR.NO_CAP_REACHED in result.summary["limits"]    # a run that met no cap says so


def test_a_step_that_does_not_behave_as_the_story_says_is_reported_and_the_drill_goes_on(tmp_path, monkeypatch):
    """The story is broken on purpose in two places. The drill must say what happened instead, mark
    exactly those steps as failed, carry on, and not repeat the story's claims in its summary."""
    _require_sandbox()
    # 3 ETH is under the attestation threshold: the withdrawal the story expects to be refused is not.
    monkeypatch.setattr(DR, "ATTESTED", 3 * ETH)

    def no_forwarder(target: str) -> str:
        raise RuntimeError("no forwarder today")

    monkeypatch.setattr(DR, "forwarder_init", no_forwarder)   # the suspicious hold cannot even be set up
    seen: list[tuple[str, dict]] = []
    with events.capture(lambda kind, data: seen.append((kind, data))):
        result = DR.run_drill(tmp_path, pace_s=0)

    assert result.ok is False and result.stopped is False
    assert [s.id for s in result.steps] == STEP_IDS                       # every step still ran
    assert [s.id for s in result.steps if not s.ok] == ["3.1", "3.2", "4.8", "4.9", "4.10"]

    unrefused = result.step("3.1")
    assert "reverts with AttestationRequired" in unrefused.expected
    assert unrefused.observed == "The withdrawal was mined without an attestation."
    assert unrefused.facts == {"status": "mined", "error": None, "expected_error": "AttestationRequired"}
    unneeded = result.step("3.2")
    assert unneeded.facts["status"] == "mined" and unneeded.facts["nonce_used"] is False
    assert unneeded.facts["codes"] == ["attestation_not_required"] and "was NOT used" in unneeded.observed

    broken = result.step("4.8")
    assert broken.observed == "The step could not be completed: RuntimeError: no forwarder today"
    assert broken.facts == {"exception": "RuntimeError"}
    assert all(result.step(sid).observed.startswith("The step could not be completed") for sid in ("4.9", "4.10"))

    # The summary follows what happened: the facts whose steps passed were shown, the other one was not.
    shown = {f["id"]: f for f in result.summary["liveness"]}
    assert [fid for fid, f in shown.items() if f["shown"]] == ["offline", "own_cancel", "verdict_binding", "bounded_pause",
                                                                "window_cap", "same_block"]
    assert shown["one_veto"]["detail"].startswith("Not shown in this run: steps 4.8, 4.9, 4.10")
    assert all(e["blocked"] for e in result.summary["exploits"])            # act 1 was not touched
    # The last two steps of the act do not lean on the ones that broke: their holds are simply the next two.
    assert [(h["hold_id"], h["step"]) for h in result.summary["holds"]] == [(1, "4.3"), (2, "4.7"), (3, "4.11"), (4, "4.12"),
                                                                            (5, "6.1")]
    # Act 6 does not lean on the steps that broke either. It reads its cap from the chain: half of what
    # the vault holds by then (the two unplanned 3 ETH withdrawals of act 3 took out what the planned
    # 6 ETH would have).
    cap = result.step("6.1").facts
    assert result.step("6.1").ok and int(cap["window_cap_wei"]) == int(cap["vault_before_wei"]) // 2 == 9115 * ETH // 100
    assert (cap["chunks_mined"], cap["refused_error"], int(cap["attempted_wei"])) == (4, "WindowOutflowCapExceeded", 100 * ETH)
    assert result.step("6.2").ok and result.step("6.3").ok
    assert DR.NO_CAP_REACHED not in result.summary["limits"]
    assert result.step("4.12").facts["other_hold_id"] == 3 and result.step("4.12").facts["untouched"] is True
    outcomes = {d["id"]: d["ok"] for kind, d in seen if kind == "drill.result"}
    assert [sid for sid, ok in outcomes.items() if not ok] == ["3.1", "3.2", "4.8", "4.9", "4.10"]
    kind, finished = seen[-1]
    assert kind == "firewall.finished" and finished["ok"] is False and finished["stopped"] is False
    assert (finished["steps_total"], finished["steps_passed"]) == (40, 35)


def test_amounts_and_the_forwarder_bytes():
    assert DR.eth(29_850_000_000_000_000_000) == "29.85 ETH" and DR.eth("0") == "0 ETH" and DR.eth(ETH) == "1 ETH"
    code = DR.forwarder_init("0x" + "ab" * 20)
    assert len(bytes.fromhex(code[2:])) == 9 + 52 and "ab" * 20 in code
    assert [a["act"] for a in DR.ACTS] == [1, 2, 3, 4, 5, 6] and [x["layer"] for x in DR.LAYERS] == [1, 2, 3, 4, 5]
    assert [a["layer"] for a in DR.ACTS] == [2, 2, 3, 4, 5, 2]
