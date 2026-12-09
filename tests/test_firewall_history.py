"""Replay of a contract's real transaction history against its guarded twin.

Every test makes history first: real transactions to the unprotected `OpenVault` on a throwaway
chain, grouped into blocks the way the scenario needs. The replay then has to find them on its own
(direct ones in the blocks, routed ones in the traces) and say what the guarded twin would have
done with each. The seeding deposits of the fixture are part of that history, so every denominator
below counts them.
"""

from __future__ import annotations

import json

import pytest
from web3 import Web3

from breachzero.firewall import abi as A
from breachzero.firewall import deploy as D
from breachzero.firewall import history as H

ETH = 10 ** 18
SEEDS = 3          # deploy_demo's deposits of whale, alice and bob into the open vault
OFF = 2 ** 128 - 1  # a threshold that is switched off


# ------------------------------------------------------------------ making history
def send(w3: Web3, sender: str, to: str, data: str = "0x", value: int = 0, gas: int = 3_000_000) -> dict:
    """One transaction in its own block, mined whether or not it reverts."""
    return dict(w3.eth.wait_for_transaction_receipt(
        w3.eth.send_transaction({"from": sender, "to": to, "data": data, "value": value, "gas": gas})))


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


def deploy(w3: Web3, name: str, sender: str, *args):
    factory = w3.eth.contract(abi=A.abi(name), bytecode=A.bytecode(name))
    receipt = w3.eth.wait_for_transaction_receipt(factory.constructor(*args).transact({"from": sender}))
    return w3.eth.contract(address=receipt["contractAddress"], abi=A.abi(name))


def tx_hash(receipt: dict) -> str:
    return Web3.to_hex(receipt["transactionHash"])


@pytest.fixture
def env(fw):
    """The open vault, its people and shorthand for the calls they make."""
    vault = fw.contract("OpenVault")
    roles = fw.dep.roles

    class Env:
        w3, url, dep = fw.w3, fw.url, fw.dep
        alice, bob, whale, attacker, operator, owner = (roles[r] for r in ("alice", "bob", "whale", "attacker",
                                                                           "routerOperator", "governance"))

        def deposit(self, who: str, amount: int) -> dict:
            return {"from": who, "to": vault.address, "data": vault.encode_abi("deposit"), "value": amount}

        def withdraw(self, who: str, amount: int) -> dict:
            return {"from": who, "to": vault.address, "data": vault.encode_abi("withdraw", [amount])}

        def do(self, tx: dict) -> dict:
            return send(fw.w3, tx["from"], tx["to"], tx["data"], tx.get("value", 0))

        def replay(self, **options) -> H.ReplayReport:
            return H.replay_demo_vault(fw.url, vault.address, labels=dict(fw.dep.contracts), **options)

    e = Env()
    e.vault = vault
    return e


def row(report: H.ReplayReport, receipt: dict) -> H.TxRow:
    return next(r for r in report.transactions if r.hash == tx_hash(receipt))


def assert_adds_up(report: H.ReplayReport) -> None:
    """Every historically successful transaction is in exactly one class, and the headline is blocked over all of them."""
    c = report.counts
    assert sum(c[cls] for cls in H.CLASSES) == c["succeeded_originally"]
    assert c["succeeded_originally"] + c["failed_originally"] == c["transactions"] == len(report.transactions)
    assert report.headline["blocked"] == c["blocked"] and report.headline["of"] == c["succeeded_originally"]
    assert report.headline["rate"] == pytest.approx(c["blocked"] / c["succeeded_originally"])
    for route in ("direct", "routed"):
        assert report.by_route[route]["transactions"] == sum(1 for r in report.transactions if r.route == route)
    assert report.by_route["direct"]["blocked"] + report.by_route["routed"]["blocked"] == c["blocked"]


def assert_same_blocks(report: H.ReplayReport, w3: Web3) -> None:
    """With the twin at the original address every transaction was mined in a block with the original number and time."""
    assert report.twin["placement"] == "same_address" and report.notes == []
    for r in report.transactions:
        original = w3.eth.get_block(r.block)
        assert [(x["block"], x["timestamp"]) for x in r.replay] == [(r.block, original["timestamp"])] and r.timestamp == original["timestamp"]


# ------------------------------------------------------------------ no chain
def test_calls_into_a_contract_are_read_from_a_trace_with_reentries_folded_in():
    v, r, user, other = ("0x" + c * 40 for c in "abcd")
    call = lambda frm, to, kind="CALL", calls=(), **kw: {"type": kind, "from": frm, "to": to, "input": "0x2e1a7d4d",
                                                         "value": "0x0", "calls": list(calls), **kw}
    trace = call(user, r, calls=[
        call(r, v, calls=[call(v, r, calls=[call(r, v), call(r, v, error="execution reverted")])]),   # two re-entries
        call(r, other, calls=[call(other, v, value="0x5")]),                                           # one level deeper
        call(r, v, kind="STATICCALL"), call(r, v, kind="DELEGATECALL"),                                # not entries
        call(r, v, error="execution reverted"),
    ])
    calls, path = H.calls_into(trace, v)
    assert [(c.caller.lower(), c.nested, c.ok, c.value) for c in calls] == [(r, 2, True, "0"), (other, 0, True, "5"),
                                                                           (r, 0, False, "0")]
    assert [p.lower() for p in path] == [r, other]
    assert H.calls_into(call(user, other), v) == ([], [])


def test_a_guard_revert_is_found_in_a_trace_whether_it_ends_the_transaction_or_is_caught():
    names = H.guard_error_names()
    assert {"GuardReentrancy", "AttestationRequired", "HoldRequired", "SameBlockRoundTrip"} <= names
    assert "InsufficientBalance" not in names
    lock = "0x" + Web3.keccak(text="GuardReentrancy()")[:4].hex()
    other = "0x" + Web3.keccak(text="InsufficientBalance()")[:4].hex()
    frame = lambda output=None, calls=(): {"from": "0x" + "aa" * 20, "to": "0x" + "bb" * 20, "input": "0x2e1a7d4d",
                                           "value": "0x0", "calls": list(calls),
                                           **({"error": "execution reverted", "output": output} if output else {})}
    # It bubbles up unchanged: the call it reverted is the deepest one, and it took the transaction down.
    found = H.guard_revert(frame(lock, [frame(lock, [frame(), frame(lock)])]), names)
    assert (found["name"], found["to_root"], found["text"]) == ("GuardReentrancy", True, "GuardReentrancy()")
    # A contract on the way replaced the data: still the guard's doing, because every call above it reverted too.
    assert H.guard_revert(frame("0x08c379a0", [frame(lock)]), names)["to_root"] is True
    # Caught on the way up: the transaction went through, and the guard still got in the way.
    assert H.guard_revert(frame(None, [frame(lock)]), names)["to_root"] is False
    assert H.guard_revert(frame(other), names) is None and H.guard_revert(None, names) is None
    assert [H.class_of(n) for n in ("AttestationRequired", "HoldRequired", "TxOutflowCapExceeded", "GuardReentrancy",
                                    "SameBlockRoundTrip", "InvariantViolated", "ScopeIsPaused", "OracleDeviation")] == [
        "needs_attestation", "needs_hold", "needs_hold", "blocked", "blocked", "blocked", "blocked", "blocked"]


# ------------------------------------------------------------------ legitimate traffic
def test_a_realistic_mix_of_small_traffic_passes_untouched(env):
    e, w3 = env, env.w3
    made = [e.do(e.deposit(e.alice, 2 * ETH)), e.do(e.withdraw(e.bob, 1 * ETH)), e.do(e.deposit(e.operator, 3 * ETH))]
    # Three different people in one block, one of them twice: ordinary, and it must stay one block.
    together = one_block(w3, [e.withdraw(e.alice, 1 * ETH), e.deposit(e.bob, ETH // 2), e.withdraw(e.whale, 4 * ETH),
                              e.withdraw(e.alice, 1 * ETH)])
    D.warp(w3, 7_200)                                                    # two quiet hours
    later = [e.do(e.withdraw(e.operator, 2 * ETH)), e.do(e.withdraw(e.whale, 4 * ETH)),
             e.do(e.deposit(e.alice, 1 * ETH)), e.do(e.withdraw(e.alice, 3 * ETH))]
    failed = e.do(e.withdraw(e.attacker, 1 * ETH))                       # never deposited: failed then, fails now
    assert failed["status"] == 0

    report = e.replay()
    assert_adds_up(report)
    total = SEEDS + len(made) + len(together) + len(later)
    assert report.counts == {"transactions": total + 1, "succeeded_originally": total, "failed_originally": 1,
                             "passes": total, "not_reproduced": 0, "diverged": 0, "needs_attestation": 0,
                             "needs_hold": 0, "blocked": 0, "supporting": 0}
    assert report.headline == {"blocked": 0, "of": total, "rate": 0.0, "text":
                               f"0 of {total} transactions that succeeded historically were blocked by the guard (0.00%)."}
    assert report.guard_errors == {} and report.divergence == {"first_cause": None, "after_it": 0, "diverged": 0}
    assert all(r.twin == "success" and not r.after_divergence for r in report.transactions if r.original == "success")
    assert (row(report, failed).result, row(report, failed).twin) == ("failed_originally", "reverted")
    assert row(report, failed).twin_error == "InsufficientBalance()"

    # The twin sits at the original address and saw the same blocks at the same times.
    assert report.twin["placement"] == "same_address" and report.twin["address"] == e.vault.address
    assert_same_blocks(report, w3)
    for receipt in made + together + later:
        r = row(report, receipt)
        original = w3.eth.get_block(receipt["blockNumber"])
        assert [(x["block"], x["timestamp"]) for x in r.replay] == [(original["number"], original["timestamp"])]
        assert r.replay[0]["sender"] == receipt["from"] and r.route == "direct"
    assert len({row(report, r).replay[0]["block"] for r in together}) == 1
    assert row(report, later[0]).timestamp - row(report, together[0]).timestamp >= 7_200
    # Nothing diverged, so the twin ends with exactly the ETH the original has.
    assert report.twin["balance_wei"] == report.source["balance_wei"] == str(w3.eth.get_balance(e.vault.address))
    assert [r.function for r in report.transactions[:4]] == ["deposit()"] * 4
    assert row(report, later[0]).function == "withdraw(uint256)"

    # The configuration in the report is read back from the deployed twin, not echoed from the arguments.
    cfg = report.guard["config"]
    assert (cfg["attestThreshold"], cfg["holdThreshold"], cfg["txCapBps"]) == (str(5 * ETH), str(25 * ETH), 2000)
    assert cfg["banSameBlockRoundTrip"] is True and report.guard["config_delay"] == 86_400
    assert report.guard["roles"]["attesters"] == [e.dep.roles["attester"]] and report.guard["scopes"] == [
        "withdrawals", "deposits", "admin"]


def test_report_is_plain_json_with_a_text_form_and_the_caveats_in_plain_words(env):
    e = env
    e.do(e.deposit(e.alice, ETH))
    report = e.replay()
    data = json.loads(json.dumps(report.to_json()))
    assert data["kind"] == "history_replay" and data["version"] == 1 and data["options"]["screen"] is False
    assert set(data["transactions"][0]) >= {"hash", "block", "sender", "function", "original", "twin", "result",
                                            "guard_error"}
    caveats = " ".join(data["caveats"])
    for needle in ("history has to be complete", "at the state of the fork point", "changes everything after it",
                   "says nothing about how many attacks",
                   # what guard v2 does with windows, own deposits and small round trips, in plain words
                   "The first window opens with the twin's first guarded call, as a rule on an empty contract",
                   "is not counted against the caps when it takes it out again in the same window",
                   "A smaller deposit and withdrawal in one block passes"):
        assert needle in caveats
    assert "—" not in caveats and "secure" not in caveats
    text = report.text()
    assert report.headline["text"] in text and "Guard configuration (read from the twin)" in text
    assert data["transactions"][0]["hash"][:10] in text and "Caveats:" in text and "deposit()" in text


# ------------------------------------------------------------------ what the guard objects to
def test_a_large_deposit_and_a_withdrawal_by_one_account_in_one_block_is_blocked_as_a_round_trip(env):
    e, w3 = env, env.w3
    quiet = e.do(e.deposit(e.alice, 2 * ETH))
    # Below the attestation threshold (5 ETH) the rule does not arm: 3 ETH in and 1 ETH out in one block is
    # ordinary traffic to guard v2, and so is 4.5 ETH in two deposits.
    small = one_block(w3, [e.deposit(e.operator, 3 * ETH), e.withdraw(e.operator, 1 * ETH),
                           e.deposit(e.operator, 3 * ETH // 2), e.withdraw(e.operator, 1 * ETH)])
    # At the threshold it does. Two deposits that only add up to it count as one inflow of the block.
    inflow, more, outflow, bystander = one_block(w3, [e.deposit(e.alice, 3 * ETH), e.deposit(e.alice, 2 * ETH),
                                                      e.withdraw(e.alice, 1 * ETH), e.withdraw(e.bob, 1 * ETH)])
    assert outflow["status"] == 1                         # history let it through
    after = e.do(e.withdraw(e.alice, 1 * ETH))

    report = e.replay()
    assert_adds_up(report)
    assert [row(report, r).result for r in small] == ["passes"] * 4
    blocked = row(report, outflow)
    assert (blocked.result, blocked.twin, blocked.guard_error) == ("blocked", "reverted", "SameBlockRoundTrip")
    assert blocked.guard_error_detail == f"SameBlockRoundTrip(account={e.alice.lower()})" and blocked.twin_error is None
    # Same block, other account: untouched. The ban is per account, and only the outflow is refused.
    assert [row(report, r).result for r in (quiet, inflow, more, bystander, after)] == ["passes"] * 5
    total = SEEDS + 10
    assert report.headline["blocked"] == 1 and report.headline["of"] == total
    assert report.headline["rate"] == pytest.approx(1 / total) and report.guard_errors == {"SameBlockRoundTrip": 1}
    # The block is where history stopped being the twin's history; what follows is marked, also when it passes.
    assert report.divergence["first_cause"] == {"hash": blocked.hash, "block": blocked.block, "result": "blocked",
                                                "guard_error": "SameBlockRoundTrip"}
    assert not blocked.after_divergence and row(report, bystander).after_divergence and row(report, after).after_divergence
    assert report.divergence["after_it"] == 2 and report.counts["diverged"] == 0
    assert int(report.twin["balance_wei"]) - int(report.source["balance_wei"]) == 1 * ETH    # the blocked ETH stayed in

    # The same two calls one block apart are ordinary traffic.
    e.do(e.deposit(e.bob, 6 * ETH))
    apart = e.do(e.withdraw(e.bob, 1 * ETH))
    assert row(e.replay(), apart).result == "passes"


def test_a_large_withdrawal_needs_an_attestation_and_the_screener_keeps_the_replay_in_step(env):
    e = env
    large = e.do(e.withdraw(e.whale, 8 * ETH))                                   # at or above T1 = 5 ETH
    fee = send(e.w3, e.owner, e.vault.address, e.vault.encode_abi("setFee", [100]))             # privileged, by the owner
    hijack = send(e.w3, e.attacker, e.vault.address, e.vault.encode_abi("setFeeRecipient", [e.attacker]))  # defect 3
    after = e.do(e.withdraw(e.whale, 2 * ETH))
    assert fee["status"] == hijack["status"] == 1
    total = SEEDS + 4

    off = e.replay()
    assert_adds_up(off)
    assert [(row(off, r).result, row(off, r).guard_error) for r in (large, fee, hijack)] == [
        ("needs_attestation", "AttestationRequired")] * 3
    assert row(off, large).twin == "reverted" and row(off, large).screener is None and off.screener is None
    assert off.counts["needs_attestation"] == 3 and off.counts["blocked"] == 0
    assert off.headline["blocked"] == 0 and off.headline["of"] == total and off.headline["rate"] == 0.0
    # Not blocked, but not executed either: the twin has left history and says so.
    assert off.divergence["first_cause"]["hash"] == tx_hash(large) and row(off, after).after_divergence
    assert row(off, after).result == "passes"

    on = e.replay(screen=True)
    assert_adds_up(on)
    assert_same_blocks(on, e.w3)          # also after going back to ask the screener and building the block again
    approved = row(on, large)
    assert (approved.result, approved.twin, approved.guard_error) == ("needs_attestation", "success", None)
    assert approved.screener["decision"] == "approve" and approved.screener["delivered"] is True
    assert approved.screener["with_attestation"] == "passes" and approved.screener["account"] == e.whale
    assert approved.replay[0]["attested"] is True and approved.replay[0]["function"] == "withdraw(uint256)"
    assert row(on, fee).screener["decision"] == "approve" and row(on, fee).twin == "success"
    # The screener refuses the one call that was an attack: a privileged function called by a stranger.
    declined = row(on, hijack)
    assert (declined.result, declined.twin, declined.guard_error) == ("needs_attestation", "reverted", "AttestationRequired")
    assert declined.screener["decision"] == "decline" and declined.screener["delivered"] is False
    assert "privileged_untrusted_caller" in [r["code"] for r in declined.screener["reasons"]]
    assert on.screener["asked"] == 3 and on.screener["approved"] == 2 and on.screener["declined"] == 1
    assert on.screener["passed_with_attestation"] == 2 and on.screener["decline_reasons"]["privileged_untrusted_caller"] == 1
    assert "approved 2 and declined 1" in on.screener["text"] and on.screener["text"] in on.text()
    assert on.counts["needs_attestation"] == 3 and on.headline == {**off.headline}
    # With the approvals delivered the state stayed in step until the declined call.
    assert on.divergence["first_cause"]["hash"] == tx_hash(hijack)
    assert not row(on, fee).after_divergence and not row(on, hijack).after_divergence and row(on, after).after_divergence
    # The fee change went through on the twin, so both vaults paid the same fees and hold the same ETH.
    assert on.twin["balance_wei"] == on.source["balance_wei"]
    assert int(off.twin["balance_wei"]) - int(off.source["balance_wei"]) == 8 * ETH


def test_a_withdrawal_over_the_hold_threshold_or_a_cap_needs_the_hold_path(env):
    e = env
    hold = e.do(e.withdraw(e.whale, 30 * ETH))            # T2 = 25 ETH
    cap = e.do(e.withdraw(e.whale, 45 * ETH))             # more than 20% of what the twin holds in one transaction
    report = e.replay(screen=True)
    assert_adds_up(report)
    assert (row(report, hold).result, row(report, hold).guard_error) == ("needs_hold", "HoldRequired")
    assert (row(report, cap).result, row(report, cap).guard_error) == ("needs_hold", "TxOutflowCapExceeded")
    assert row(report, hold).guard_error_detail == f"HoldRequired(attempted={30 * ETH}, threshold={25 * ETH})"
    assert report.counts["needs_hold"] == 2 and report.counts["blocked"] == 0
    assert report.headline["blocked"] == 0 and report.headline["of"] == SEEDS + 2 and report.headline["rate"] == 0.0
    # Size is not the screener's question: it is never asked about a call the hold path is for.
    assert report.screener["asked"] == 0 and row(report, hold).screener is None
    assert report.guard_errors == {"HoldRequired": 1, "TxOutflowCapExceeded": 1}
    # The cap was a percentage: 20% of the 200 ETH the twin held when the window opened (the first
    # withdrawal reverted on the twin, so nothing had left it).
    assert row(report, cap).guard_error_detail == f"TxOutflowCapExceeded(attempted={45 * ETH}, cap={40 * ETH})"
    assert not row(report, cap).cap_was_floor and report.notes == []

    # With a 1% transaction cap the percentage (2 ETH) is under the 10 ETH floor, so the floor is the cap in
    # force. The report marks those rows: a floor is an absolute number someone chose, not a share of the pool.
    floored = e.replay(config={"txCapBps": 100})
    assert row(floored, hold).guard_error_detail == f"TxOutflowCapExceeded(attempted={30 * ETH}, cap={10 * ETH})"
    assert [row(floored, r).cap_was_floor for r in (hold, cap)] == [True, True]
    assert floored.counts["needs_hold"] == 2 and floored.guard_errors == {"TxOutflowCapExceeded": 2}
    assert any(n.startswith(f"2 transaction(s) met a cap that was the floor ({10 * ETH} wei)") for n in floored.notes)


def test_caps_count_what_an_account_takes_out_beyond_what_it_put_in_during_the_window(env):
    e = env
    caps_alone = {"attestThreshold": OFF, "holdThreshold": OFF}          # thresholds compare the gross outflow
    put = e.do(e.deposit(e.operator, 60 * ETH))     # the first call after the seeding window: opens a window on 200 ETH
    back = e.do(e.withdraw(e.operator, 60 * ETH))   # over the 40 ETH transaction cap, and every wei of it the operator's own
    other = e.do(e.withdraw(e.whale, 45 * ETH))     # 45 ETH of older money
    report = e.replay(config=caps_alone)
    assert_adds_up(report)
    assert [row(report, r).result for r in (put, back)] == ["passes", "passes"]
    # The whale's exit is counted in full, against a cap the operator's deposit did not raise: the base of
    # a window is what the twin held when it opened, and nothing that arrives afterwards moves it.
    capped = row(report, other)
    assert (capped.result, capped.guard_error, capped.cap_was_floor) == ("needs_hold", "TxOutflowCapExceeded", False)
    assert capped.guard_error_detail == f"TxOutflowCapExceeded(attempted={45 * ETH}, cap={40 * ETH})"
    assert report.counts["needs_hold"] == 1 and report.counts["blocked"] == 0
    assert (report.guard["config"]["attestThreshold"], report.guard["config"]["capCeiling"]) == (str(OFF), 0)
    assert "cancelMemory" not in report.guard["config"] and report.guard["version"] == "2"

    # Under the demo thresholds the same 60 ETH exit is over the hold threshold, whoever's money it is.
    assert (row(e.replay(), back).result, row(e.replay(), back).guard_error) == ("needs_hold", "HoldRequired")


# ------------------------------------------------------------------ an attack in the history
def drain(e) -> dict:
    """A reentrancy drain of the open vault and what came after it. Returns the receipts by name."""
    w3 = e.w3
    # Something unrelated first: it is not part of the vault's history, so on the fork the attacker's
    # nonce is behind, and the attack contract still has to land at the address it really had.
    send(w3, e.attacker, e.bob, value=1)
    attacker = deploy(w3, "ReentrancyAttacker", e.attacker, e.vault.address)
    out = {"contract": attacker,
           "prime": D.send(w3, attacker.functions.prime(), e.attacker, value=20 * ETH),
           "attack": D.send(w3, attacker.functions.attack(), e.attacker, gas=5_000_000)}
    assert w3.eth.get_balance(e.vault.address) == 0                      # 220 ETH gone
    out["deposit"] = e.do(e.deposit(e.alice, 40 * ETH))
    # The drain left the attack contract a phantom balance (the unchecked subtraction wrapped), and
    # history shows it being spent: 38 ETH of Alice's fresh deposit. A development chain can send
    # that call from the contract's own address.
    w3.provider.make_request("anvil_impersonateAccount", [attacker.address])
    out["phantom"] = e.do(e.withdraw(attacker.address, 38 * ETH))
    out["victim"] = e.do(e.withdraw(e.bob, 4 * ETH))                     # Bob's money is gone: this failed
    assert (out["phantom"]["status"], out["victim"]["status"]) == (1, 0)
    return out


def test_a_historical_reentrancy_drain_is_blocked_and_what_follows_is_reported_as_diverged(env):
    e = env
    made = drain(e)
    report = e.replay()
    assert_adds_up(report)
    assert_same_blocks(report, e.w3)

    attack = row(report, made["attack"])
    assert (attack.result, attack.twin, attack.guard_error, attack.route) == ("blocked", "reverted", "GuardReentrancy", "routed")
    assert attack.function == "withdraw(uint256)" and attack.entry.endswith("0x9e5faafc")       # attack()
    assert attack.sender == e.attacker and attack.replay[0]["to"] == made["contract"].address   # re-sent as it was
    assert not attack.after_divergence
    # The attack contract exists on the fork because its creation was replayed too, at the same address.
    assert report.supporting == [{"hash": report.supporting[0]["hash"], "block": report.supporting[0]["block"],
                                  "sender": e.attacker, "created": made["contract"].address, "replayed": True,
                                  "ok": True, "same_address": True}]
    assert (row(report, made["prime"]).result, row(report, made["prime"]).route) == ("passes", "routed")

    # Everything after the block ran on a state history never had, and is reported as such.
    assert report.divergence["first_cause"] == {"hash": attack.hash, "block": attack.block, "result": "blocked",
                                                "guard_error": "GuardReentrancy"}
    deposit, phantom, victim = (row(report, made[k]) for k in ("deposit", "phantom", "victim"))
    assert all(r.after_divergence for r in (deposit, phantom, victim)) and report.divergence["after_it"] == 3
    assert deposit.result == "passes"
    # The phantom balance never existed on the twin. That is a divergence, not a block.
    assert (phantom.result, phantom.twin, phantom.guard_error) == ("diverged", "reverted", None)
    assert phantom.twin_error == "InsufficientBalance()" and phantom.diverged_after == attack.hash
    # And the member the drain robbed can withdraw on the twin.
    assert (victim.result, victim.original, victim.twin) == ("failed_originally", "failed", "success")

    total = SEEDS + 4                                      # prime, attack, deposit, phantom withdrawal
    assert report.counts["blocked"] == 1 and report.counts["diverged"] == 1 and report.counts["failed_originally"] == 1
    assert report.counts["passes"] == total - 2 and report.counts["supporting"] == 1
    assert report.headline["blocked"] == 1 and report.headline["of"] == total
    assert report.headline["rate"] == pytest.approx(1 / total)
    assert report.by_route["routed"] == {"transactions": 2, "succeeded_originally": 2, "failed_originally": 0,
                                         "passes": 1, "not_reproduced": 0, "diverged": 0, "needs_attestation": 0,
                                         "needs_hold": 0, "blocked": 1}
    text = report.text()
    assert f"The twin's state left history at {attack.hash}" in text and "GuardReentrancy()" in text
    assert "* replayed after the twin's state left history" in text


def test_relocated_twin_replays_the_inner_call_and_says_what_that_cannot_reproduce(env):
    e = env
    made = drain(e)
    report = e.replay(placement="relocated")
    assert_adds_up(report)
    assert report.twin["placement"] == "relocated" and report.twin["address"] != e.vault.address
    attack = row(report, made["attack"])
    # The inner withdraw(20 ETH) is sent from the attack contract's address. Its code is not there
    # to call back, so the re-entry never happens: all the guard sees is one withdrawal of 20 ETH,
    # which needs an attestation like any other of that size. The drain is not recognised.
    assert (attack.result, attack.guard_error, attack.route) == ("needs_attestation", "AttestationRequired", "routed")
    assert attack.replay[0]["sender"] == made["contract"].address and attack.replay[0]["to"] == report.twin["address"]
    assert any("re-entered the contract 10 time(s)" in n for n in attack.notes)
    assert report.supporting[0]["replayed"] is False and "not replayed" in report.supporting[0]["note"]
    assert report.counts["blocked"] == 0 and report.headline["rate"] == 0.0
    assert any("by impersonation" in c and "re-entrancy" in c for c in report.caveats)
    # Direct calls are simply pointed at the twin.
    assert row(report, made["deposit"]).replay[0]["to"] == report.twin["address"]


# ------------------------------------------------------------------ calls that arrive through another contract
def test_calls_routed_through_a_router_are_replayed_and_counted_separately(env):
    e, w3 = env, env.w3
    router = deploy(w3, "DemoRouter", e.operator, e.vault.address)
    put = D.send(w3, router.functions.deposit(), e.alice, value=12 * ETH)
    small = D.send(w3, router.functions.withdraw(2 * ETH), e.alice)
    D.mine(w3, 55)                                                       # the router is no longer a new contract
    big = D.send(w3, router.functions.withdraw(6 * ETH), e.alice)         # at or above T1, and the account is the router
    labels = {"DemoRouter(open)": router.address}

    report = H.replay_demo_vault(e.url, e.vault.address, labels=labels, screen=True)
    assert_adds_up(report)
    assert_same_blocks(report, w3)        # the 55 quiet blocks were mined too, so block numbers still match
    for receipt in (put, small):
        r = row(report, receipt)
        assert (r.result, r.route, r.twin) == ("passes", "routed", "success")
        assert r.sender == e.alice and r.to == router.address and r.replay[0]["to"] == router.address
    assert row(report, put).function == "deposit()" and row(report, put).entry == "DemoRouter(open) 0xd0e30db0"
    assert row(report, small).function == "withdraw(uint256)"
    assert report.supporting[0]["created"] == router.address and report.supporting[0]["same_address"] is True
    # The routed call that needs an attestation: the screener is asked about the router's call and approves,
    # but nothing can hand the attestation to a router that does not stage one. It stays reverted.
    needs = row(report, big)
    assert (needs.result, needs.guard_error, needs.twin) == ("needs_attestation", "AttestationRequired", "reverted")
    assert needs.guard_error_detail.startswith(f"AttestationRequired(account={router.address.lower()}")
    assert needs.screener["decision"] == "approve" and needs.screener["account"] == router.address
    assert needs.screener["delivered"] is False and "not delivered" in needs.screener["note"]
    assert report.screener["approved"] == 1 and report.screener["delivered"] == 0
    assert report.by_route["routed"]["transactions"] == 3 and report.by_route["routed"]["passes"] == 2
    assert report.by_route["routed"]["needs_attestation"] == 1 and report.by_route["direct"]["transactions"] == SEEDS
    assert report.headline["blocked"] == 0 and report.headline["of"] == SEEDS + 3
    assert "routed through another contract: 3 of 6" in report.text() and "[screener: approve]" in report.text()

    # Why the quiet blocks are mined: with the gap cut down to three blocks the router looks like a contract
    # deployed moments ago, and the screener sends a new contract's large exit to the hold path.
    history = H.collect_history(e.url, e.vault.address)
    short = H.replay(e.url, history, H.demo_vault_twin(history, e.dep.roles), screen=True, max_gap_blocks=3)
    assert row(short, big).replay[0]["block"] < big["blockNumber"] - 50 and "longer than 3 blocks were shortened" in short.notes[0]
    assert row(short, big).replay[0]["timestamp"] == w3.eth.get_block(big["blockNumber"])["timestamp"]
    verdict = row(short, big).screener
    assert verdict["decision"] == "decline" and verdict["route"] == "hold"
    assert "fresh_contract_caller" in [r["code"] for r in verdict["reasons"]]
    assert short.screener["declined"] == 1 and short.screener["decline_reasons"]["fresh_contract_caller"] == 1

    # The other method: the inner call, from the router's address by impersonation. Here the attestation
    # can be delivered, because the replay itself sends the router's call.
    moved = H.replay_demo_vault(e.url, e.vault.address, labels=labels, screen=True, placement="relocated")
    assert_adds_up(moved)
    for receipt in (put, small):
        r = row(moved, receipt)
        assert (r.result, r.route) == ("passes", "routed")
        assert r.replay[0]["sender"] == router.address and r.replay[0]["to"] == moved.twin["address"]
    needs = row(moved, big)
    assert (needs.result, needs.twin) == ("needs_attestation", "success")
    assert needs.screener["decision"] == "approve" and needs.screener["with_attestation"] == "passes"
    assert moved.twin["balance_wei"] == moved.source["balance_wei"]


def test_a_split_exit_adds_up_only_when_the_transaction_is_replayed_whole(env):
    e, w3 = env, env.w3
    splitter = deploy(w3, "SybilSplitter", e.attacker, e.vault.address, 4)      # four member accounts, one owner
    D.send(w3, splitter.functions.prime(), e.attacker, value=12 * ETH)
    run = D.send(w3, splitter.functions.run(2 * ETH), e.attacker)              # 4 x 2 ETH in ONE transaction

    whole = e.replay()
    assert_adds_up(whole)
    r = row(whole, run)
    # 2, 4, then 6 ETH: the third member's withdrawal crosses T1 in the guard's per-transaction total.
    third = splitter.functions.children(2).call()
    assert (r.result, r.guard_error, r.route) == ("needs_attestation", "AttestationRequired", "routed")
    assert r.guard_error_detail.startswith(f"AttestationRequired(account={third.lower()}")
    assert len(r.replay) == 1 and r.replay[0]["to"] == splitter.address
    # The member accounts were created inside the splitter's constructor; replaying that one creation
    # at the same address brings all of them back where they were.
    assert whole.supporting[0]["created"] == splitter.address and whole.supporting[0]["same_address"] is True

    # Replayed as four separate inner calls, the split goes unnoticed, and the report says why.
    pieces = e.replay(placement="relocated")
    r = row(pieces, run)
    assert r.result == "passes" and len(r.replay) == 4 and all(x["ok"] for x in r.replay)
    assert any("per-transaction totals did not add up" in n for n in r.notes)


def test_a_contract_created_in_the_middle_of_a_block_gets_its_twin_at_the_same_address(env):
    e, w3 = env, env.w3
    nonce = w3.eth.get_transaction_count(e.owner)
    address = H._create_address(e.owner, nonce + 1)
    creation = w3.eth.contract(abi=A.abi("OpenVault"), bytecode=A.bytecode("OpenVault")).constructor(e.bob).data_in_transaction
    vault = D.contract(w3, "OpenVault", address)
    # One block: an unrelated transaction of the deployer, the creation, and the first deposit right behind it.
    _, created, first = one_block(w3, [{"from": e.owner, "to": e.alice, "value": 1},
                                       {"from": e.owner, "data": creation},
                                       {"from": e.alice, "to": address, "data": vault.encode_abi("deposit"), "value": ETH}])
    assert created["contractAddress"] == address and first["status"] == 1
    later = send(w3, e.alice, address, vault.encode_abi("withdraw", [ETH // 2]))

    history = H.collect_history(e.url, address)
    assert (history.creation.block, history.creation.index, history.creation.nonce) == (created["blockNumber"], 1, nonce + 1)
    assert [t.hash for t in history.transactions] == [tx_hash(first), tx_hash(later)]
    report = H.replay(e.url, history, H.demo_vault_twin(history, e.dep.roles))
    # On the fork the deployer's nonce is one behind (its unrelated transaction is not replayed);
    # the replay restores it, so CREATE gives the original address.
    assert report.twin["address"] == address and report.twin["placement"] == "same_address"
    assert report.twin["constructor_args"][0] == e.bob                    # the fee recipient the original was given
    assert [r.result for r in report.transactions] == ["passes", "passes"]
    assert row(report, first).replay[0]["block"] == created["blockNumber"]
    assert report.twin["balance_wei"] == report.source["balance_wei"] == str(ETH // 2)


def test_a_routed_transaction_that_never_reaches_the_twin_is_not_counted_as_a_pass(env):
    e, w3 = env, env.w3
    router = deploy(w3, "DemoRouter", e.operator, e.vault.address)
    put = D.send(w3, router.functions.deposit(), e.alice, value=3 * ETH)
    full = H.collect_history(e.url, e.vault.address)
    assert [t.kind for t in full.transactions[-2:]] == ["supporting", "routed"]
    # A prepared list that forgot the router's creation: on the fork there is no router, and a call
    # to an address without code succeeds and does nothing.
    partial = H.collect_history(e.url, e.vault.address, creation_tx=full.creation.tx,
                                tx_hashes=[t.hash for t in full.transactions if t.kind != "supporting"])
    report = H.replay(e.url, partial, H.demo_vault_twin(partial, e.dep.roles))
    assert_adds_up(report)
    r = row(report, put)
    assert (r.result, r.twin) == ("not_reproduced", "success") and "never reached the contract" in r.twin_error
    assert report.counts["not_reproduced"] == 1 and report.counts["passes"] == SEEDS
    assert report.divergence["first_cause"]["hash"] == r.hash
    # With the complete history it is an ordinary routed deposit.
    assert row(H.replay(e.url, full, H.demo_vault_twin(full, e.dep.roles)), put).result == "passes"


# ------------------------------------------------------------------ the general interface
def test_any_twin_can_be_plugged_in_and_a_prepared_list_of_transactions_replaces_the_scan(env):
    e, w3 = env, env.w3
    made = [e.do(e.deposit(e.alice, ETH)), e.do(e.withdraw(e.bob, 6 * ETH))]
    scanned = H.collect_history(e.url, e.vault.address)
    assert scanned.creation.top_level and scanned.creation.creator == e.owner and scanned.chain_id == 31337
    assert [t.kind for t in scanned.transactions] == ["direct"] * (SEEDS + 2)
    assert scanned.scanned["traced"] > 0 and scanned.scanned["blocks"] == w3.eth.block_number - scanned.creation.block + 1
    # From an indexer one would have the hashes already; then nothing else is read or traced.
    listed = H.collect_history(e.url, e.vault.address, tx_hashes=[t.hash for t in reversed(scanned.transactions)],
                               creation_tx=scanned.creation.tx)
    assert listed.transactions == scanned.transactions and listed.scanned["traced"] == 0
    assert H.original_constructor_args(scanned, A.abi("OpenVault"), A.bytecode("OpenVault")) == (e.dep.roles["spare"].lower(),)

    # A twin with its own limits, given as artifact name and constructor arguments.
    cfg = {**D.DEMO_CONFIG, "attestThreshold": 20 * ETH}
    args = (e.dep.roles["spare"], D.roles_tuple(D.roles_struct(e.dep.roles)), D.config_tuple(cfg), 3_600)
    report = H.replay_history(e.url, e.vault.address, H.Twin.from_artifact("GuardedVault", args), to_block=w3.eth.block_number)
    assert_adds_up(report)
    assert report.counts["passes"] == SEEDS + 2 and row(report, made[1]).result == "passes"    # 6 ETH is under this T1
    assert report.guard["config"]["attestThreshold"] == str(20 * ETH) and report.guard["config_delay"] == 3_600
    assert report.twin["constructor_args"][0] == e.dep.roles["spare"] and report.source["name"] is None
    # The same history under the demo limits: the 6 ETH withdrawal needs an attestation.
    assert row(H.replay(e.url, scanned, H.demo_vault_twin(scanned, e.dep.roles)), made[1]).result == "needs_attestation"

    # History that stops earlier is a shorter history.
    early = H.replay_history(e.url, e.vault.address, H.Twin.from_artifact("GuardedVault", args), to_block=made[0]["blockNumber"])
    assert early.counts["transactions"] == SEEDS + 1 and early.source["to_block"] == made[0]["blockNumber"]


def test_what_cannot_be_replayed_is_an_error_not_a_number(env):
    e = env
    with pytest.raises(H.HistoryError, match="has no code"):
        H.collect_history(e.url, e.alice)
    history = H.collect_history(e.url, e.vault.address)
    bad = {**D.DEMO_CONFIG, "holdThreshold": 1}                          # below the attestation threshold: ConfigInvalid
    with pytest.raises(H.HistoryError, match="could not be deployed"):
        H.replay(e.url, history, H.demo_vault_twin(history, e.dep.roles, config=bad))
    with pytest.raises(H.HistoryError, match="does not answer as a BreachZero guard"):
        H.replay(e.url, history, H.Twin.from_artifact("OpenVault", (e.dep.roles["spare"],)))
    with pytest.raises(ValueError):
        H.replay(e.url, history, H.demo_vault_twin(history, e.dep.roles), placement="elsewhere")
    with pytest.raises(H.HistoryError, match="not created from the given creation code"):
        H.original_constructor_args(history, A.abi("DemoToken"), A.bytecode("DemoToken"))
