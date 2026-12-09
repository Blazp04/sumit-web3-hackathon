"""Layer 4 of the firewall: rules on the holds a guarded contract opened.

A hold is value the protected contract kept back, because it was too large to leave in one call or
because no attestation came with it. This service looks at every new hold twice. Backwards, at the
transaction that opened it, with the monitor's detectors. Forwards, at what releasing it would do,
by running `finalizeHold` on a private fork at the hold's release time. Then it approves the hold
(released now), cancels it (the amount goes back to the account inside the contract) or leaves it
alone.

The service can only shorten a wait or stop a payout once. The contract does the rest: a cancelled
account's next hold is forced, whenever it is opened, and cannot be cancelled again; once a hold's
delay has passed anyone may finalize it; and the account can take a pending hold back itself at any
time. So when this service is down, slow or wrong, holds still release, and when it cannot act
(forced hold, delay elapsed, scope paused, not on the sandbox) the verdict says so instead of
failing.

A verdict names its hold twice: by id and by the digest of the fields that never change. The guard
refuses a verdict whose digest is not that of the hold now stored under the id (`HoldMismatch`),
so a verdict only ever applies to the hold that was judged. When that happens the service reports
the refused verdict and judges the hold that is there now for itself.

Off the local sandbox nothing is sent (see `breachzero.policy`): a verdict then carries the exact
call to make, for the protocol's own operators to sign.

What it emits and returns
-------------------------
hold     {guard, guard_name, hold_id, account, amount_wei, scope, status, forced, approved, requested_at,
          release_at, releasable, seconds_left, digest, verdict}       `pending()`, and event `firewall.hold` {hold, tx, block}
verdict  {id, t, guard, guard_name, hold_id, account, amount_wei, scope, forced, release_at,
          verdict: "approve" | "cancel" | "leave", reasons: [{code, detail, detector, severity}], executed, proposed,
          tx, finalize_tx, request_tx, request_block, hold_digest, simulation: {ok, revert, error, at, note}}
                                                                       `poll()`, and event `firewall.verdict` {verdict}
release  {id, t, guard, guard_name, hold_id, account, amount_wei, scope, forced, release_at, executed, proposed, tx,
          outcome}                                                     `finalize_due()`, and event `firewall.release` {release}
Reason codes of a verdict: clean, noted, invariant, the short codes of `DEFAULT_BLOCKING` (reentrancy, correlated,
attack_contract, fresh_contract, privileged_call), forced, delay_elapsed, paused, release_reverts, not_simulated,
not_inspected, error, and about the action itself propose_only, action_failed, hold_mismatch, finalize_failed.
`proposed` is {to, data, function, args, value, chain_id, signer}; for `approveHold(id, digest)` and
`cancelHold(id, reason, digest)` the digest in `args` is 0x hex.
"""

from __future__ import annotations

import contextvars
import threading
import time
import uuid
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

from eth_abi import encode as abi_encode
from eth_account.signers.local import LocalAccount
from web3 import Web3
from web3.contract import Contract
from web3.exceptions import ContractLogicError

from breachzero import events
from breachzero.firewall import abi as A
from breachzero.firewall import deploy as D
from breachzero.firewall import keys
from breachzero.firewall.fork import Fork, block_alerts, watched_guard
from breachzero.models import Alert, Severity
from breachzero.policy import assert_sandbox_rpc

HOLD_STATUS = ("none", "pending", "released", "cancelled")   # IBreachZeroGuard.HoldStatus
# `guardVersion()` of the guard these services are written for. Version 1 has another `GuardConfig`
# with the same number of words, so its configuration decodes without an error and with every
# value from `maxPauseDuration` on in the wrong field, and its verdict calls take no digest. Whoever
# attaches to a deployment checks the version first.
SUPPORTED_GUARD_VERSION = "2"
LOG_CHUNK = 2_000          # blocks per eth_getLogs call; public nodes refuse wide ranges
GAS_MARGIN = 1.5           # a payout calls into the recipient, so the estimate gets room
# Sends the simulated finalizeHold. Any account may finalize; this one is nobody in particular.
SIM_CALLER = Web3.to_checksum_address(Web3.keccak(text="breachzero.firewall.verdicts.simulation")[-20:])


# ------------------------------------------------------------------ shared with the guardian
@dataclass(frozen=True)
class GuardedContract:
    """One contract a firewall service works for."""

    address: str
    name: str = ""
    trusted_admins: frozenset[str] = frozenset()   # the protocol's own admins, for the detectors

    def __post_init__(self) -> None:
        object.__setattr__(self, "address", Web3.to_checksum_address(self.address))
        object.__setattr__(self, "trusted_admins", frozenset(a.lower() for a in self.trusted_admins))

    @property
    def key(self) -> str:
        return self.address.lower()

    @property
    def label(self) -> str:
        return self.name or self.address


class CallFailed(RuntimeError):
    """A transaction of a service reverted, or could not be sent. `revert` is the decoded error."""

    def __init__(self, message: str, revert: dict | None = None):
        super().__init__(message)
        self.revert = revert


def reason(code: str, detail: str, detector: str | None = None, severity: str | None = None) -> dict:
    """One entry of a decision's `reasons`: a stable short code plus a sentence a person can read."""
    return {"code": code, "detail": detail, "detector": detector, "severity": severity}


def chain_now(w3: Web3) -> int:
    """Chain time. Delays, deadlines and pauses are compared against this, never the wall clock."""
    return int(w3.eth.get_block("latest")["timestamp"])


def scope_raw(name: str) -> bytes:
    """The bytes32 behind a scope as `abi.scope_name` shows it (text, or hex when it is not text)."""
    if name.startswith("0x") and len(name) == 66:
        return bytes.fromhex(name[2:])
    return A.scope_bytes(name)


def hold_digest(account: str, amount: int, requested_at: int, scope: bytes) -> bytes:
    """What identifies a hold beyond its number, exactly as the guard's `holdDigest(id)` computes it.

    A verdict names the hold it was given for by id AND by this digest of the fields that never
    change (account, amount, time of the request, scope). Ids are a counter: after a chain
    reorganisation the same id can belong to another hold, and the guard refuses a verdict whose
    digest is not that of the hold now stored under the id (`HoldMismatch`).
    """
    return bytes(Web3.keccak(abi_encode(["address", "uint128", "uint64", "bytes32"],
                                        [Web3.to_checksum_address(account), int(amount), int(requested_at), bytes(scope)])))


def event_topic(name: str) -> str:
    item = next(i for i in A.guard_abi() if i.get("type") == "event" and i.get("name") == name)
    return Web3.to_hex(Web3.keccak(text=f"{name}({','.join(i['type'] for i in item['inputs'])})"))


def _plain(value: Any) -> Any:
    if isinstance(value, (bytes, bytearray)):
        return A.scope_name(bytes(value))
    if isinstance(value, int) and not isinstance(value, bool):
        return value if abs(value) < 2 ** 53 else str(value)
    return value


def proposal(guard: Contract, fn: str, args: list, *, chain_id: int, signer: str) -> dict:
    """The exact call a decision asks for, for when the service itself may not send it."""
    item = next(i for i in guard.abi if i.get("type") == "function" and i.get("name") == fn)
    # A scope or a reason is short text in a bytes32 and is shown as that text. A hold digest is a
    # hash: always hex, also in the rare case that its bytes happen to be printable.
    shown = ["0x" + bytes(a).hex() if i.get("name") == "digest" and isinstance(a, (bytes, bytearray)) else _plain(a)
             for i, a in zip(item["inputs"], args)]
    return {"to": guard.address, "data": guard.encode_abi(fn, args),
            "function": f"{fn}({','.join(i['type'] for i in item['inputs'])})",
            "args": shown, "value": "0", "chain_id": chain_id, "signer": signer}


def send_signed(w3: Web3, rpc_url: str, account: LocalAccount, to: str, data: str, timeout: float = 120) -> str:
    """Build, sign and send one call on the sandbox, wait for it and return its hash.

    Raises `CallFailed` when the call would revert or did, with the guard's named error decoded.
    """
    chain_id = w3.eth.chain_id
    assert_sandbox_rpc(rpc_url, chain_id)   # asked of the node again, right before a key is used
    tx: dict[str, Any] = {"to": Web3.to_checksum_address(to), "data": data, "from": account.address, "value": 0,
                          "chainId": chain_id, "nonce": w3.eth.get_transaction_count(account.address, "pending")}
    try:
        tx["gas"] = int(w3.eth.estimate_gas(tx) * GAS_MARGIN)
    except ContractLogicError as e:
        err = A.decode_error(e.data) if isinstance(getattr(e, "data", None), (str, bytes)) else None
        raise CallFailed(A.describe_error(err) if err else (e.message or "reverted without a reason"), err) from e
    except Exception as e:  # no funds for gas, node unreachable: the caller reports it, the loop goes on
        raise CallFailed(f"{type(e).__name__}: {e}") from e
    fee = w3.eth.gas_price
    tx["maxFeePerGas"], tx["maxPriorityFeePerGas"] = fee * 2, min(fee, Web3.to_wei(2, "gwei"))
    try:
        tx_hash = w3.eth.send_raw_transaction(account.sign_transaction(tx).raw_transaction)
        receipt = w3.eth.wait_for_transaction_receipt(tx_hash, timeout=timeout)
    except Exception as e:
        raise CallFailed(f"{type(e).__name__}: {e}") from e
    if int(receipt["status"]) != 1:
        raise CallFailed(f"transaction {Web3.to_hex(tx_hash)} reverted")
    return Web3.to_hex(tx_hash)


def _eth(wei: int) -> str:
    """An amount of the guarded asset for a sentence. Both demo guards hold ETH (18 decimals)."""
    return f"{wei / 10 ** 18:.4f}".rstrip("0").rstrip(".")


# ------------------------------------------------------------------ policy
@dataclass(frozen=True)
class BlockingRule:
    """When an alert on the transaction that opened a hold is a reason to cancel the hold."""

    code: str                                   # also the bytes32 reason `cancelHold` records
    min_severity: Severity = Severity.HIGH
    large_only: bool = False                    # only together with a large amount


# What the request transaction did decides, never who sent it. A flash loan alone is ordinary
# (arbitrage, refinancing), so `flash_loan` is deliberately not in this table.
DEFAULT_BLOCKING: dict[str, BlockingRule] = {
    "reentrancy_pattern": BlockingRule("reentrancy"),
    "correlated_sequence": BlockingRule("correlated"),
    "attack_contract_deployed": BlockingRule("attack_contract", Severity.HIGH),   # flash-loan callback present
    "fresh_contract_caller": BlockingRule("fresh_contract", Severity.MEDIUM, large_only=True),
    "privileged_call": BlockingRule("privileged_call", Severity.CRITICAL),        # critical = it succeeded
}


@dataclass(frozen=True)
class VerdictPolicy:
    blocking: Mapping[str, BlockingRule] = field(default_factory=lambda: dict(DEFAULT_BLOCKING))
    # "Large" for `large_only` rules. None: the guard's own holdThreshold, the line above which the
    # protocol itself refuses a direct exit.
    large_amount_wei: int | None = None
    # A forced hold is the review window the contract opens after a cancellation. The service
    # cannot cancel it, so by default it does not shorten it either.
    approve_forced: bool = False


def decide(hold: dict, alerts: list[Alert], simulation: dict, *, now: int, large_amount_wei: int,
           policy: VerdictPolicy | None = None, paused_until: int = 0, inspected: bool = True,
           inspection_note: str = "") -> tuple[str, list[dict]]:
    """The verdict for one pending hold: ("approve" | "cancel" | "leave", reasons).

    `hold` is the dict `VerdictService.pending()` returns, `alerts` what the detectors raised for
    the transaction that opened it, `simulation` the outcome of `finalizeHold` on a fork at the
    release time. Pure: nothing is read or sent here.
    """
    policy = policy or VerdictPolicy()
    amount, release_at = int(hold["amount_wei"]), int(hold["release_at"])
    cancel: list[dict] = []
    noted: list[dict] = []

    error = simulation.get("error") or {}
    if error.get("name") == "InvariantViolated":
        cancel.append(reason("invariant", "Releasing this hold would break one of the contract's own post-conditions: "
                             f"finalizeHold, simulated at the release time, reverts with {simulation.get('revert')}."))
    for a in alerts:
        rule = policy.blocking.get(a.detector)
        sev = a.severity.value
        if rule is None or a.severity.rank < rule.min_severity.rank:
            noted.append(reason("noted", f"{a.title}. Not a reason to cancel on its own.", a.detector, sev))
        elif rule.large_only and amount < large_amount_wei:
            noted.append(reason("noted", f"{a.title}. The hold is for {_eth(amount)} ETH, below the large-amount "
                                f"line of {_eth(large_amount_wei)} ETH, so this does not block it.", a.detector, sev))
        else:
            detail = f"{a.title}: {a.suspected_behavior.rstrip('.')}."
            if rule.large_only:
                detail += (f" The hold is for {_eth(amount)} ETH, at or above the large-amount line of "
                           f"{_eth(large_amount_wei)} ETH.")
            cancel.append(reason(rule.code, detail, a.detector, sev))

    paused = error.get("name") == "ScopeIsPaused" or paused_until > now
    if cancel:
        if hold.get("forced"):
            return "leave", cancel + noted + [reason(
                "forced", "This is a forced hold: an earlier hold of the same account was cancelled, and the contract "
                "does not let a forced hold be cancelled. It stays pending, is flagged for the protocol's own "
                f"governance, and anyone can finalize it from chain time {release_at}.")]
        if now >= release_at:
            return "leave", cancel + noted + [reason(
                "delay_elapsed", f"Delay elapsed: the hold's release time {release_at} has passed (chain time {now}). "
                "The contract no longer accepts a cancellation and anyone can finalize the hold. Flagged for the "
                "protocol's own governance.")]
        return "cancel", cancel + noted
    if paused:
        until = (error.get("args") or {}).get("until") or paused_until
        return "leave", noted + [reason(
            "paused", f"The hold's scope is paused until chain time {until}. A pause is not a reason to approve or to "
            "cancel: the hold is left as it is and can be finalized once the pause and its delay are over.")]
    if not simulation.get("ok"):
        if simulation.get("revert"):
            return "leave", noted + [reason(
                "release_reverts", f"The simulated release reverts with {simulation['revert']}. That is not an "
                "invariant of the contract, so it is no reason to cancel, and the hold is not approved either.")]
        return "leave", noted + [reason(
            "not_simulated", f"The release could not be simulated ({simulation.get('note') or 'no result'}), so the "
            "hold is not approved. Its delay runs its course.")]
    if not inspected:
        return "leave", noted + [reason(
            "not_inspected", "The transaction that opened the hold could not be inspected "
            f"({inspection_note or 'no call trace'}), so the hold is not approved. Its delay runs its course.")]
    if hold.get("forced") and not policy.approve_forced:
        return "leave", noted + [reason(
            "forced", "This is a forced hold: an earlier hold of the same account was cancelled. Nothing blocking was "
            "found this time, but the service does not bring a forced hold forward; its longer delay is the review "
            f"window for the protocol's own governance. Anyone can finalize it from chain time {release_at}.")]
    return "approve", [reason("clean", "The simulated release succeeds and the transaction that opened the hold "
                              "raised no blocking alert.")] + noted


# ------------------------------------------------------------------ the service
class VerdictService:
    """Rules on the holds of a set of guarded contracts on one chain."""

    ROLE = "verdictSigner"

    def __init__(self, rpc_url: str, guards: Iterable[GuardedContract], *, start_block: int | None = None,
                 auto_finalize: bool = True, enabled: bool = True, propose_only: bool = False,
                 policy: VerdictPolicy | None = None, thresholds: dict | None = None, confirmations: int = 0,
                 max_attempts: int = 3, log_size: int = 500):
        self.rpc_url = rpc_url
        self.w3 = Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": 30}))
        self.chain_id = int(self.w3.eth.chain_id)
        self.guards = list(guards)
        self._by_key = {g.key: g for g in self.guards}
        self.auto_finalize = auto_finalize   # after an approval also send the permissionless finalizeHold
        self.enabled = enabled               # while False, poll() does nothing
        self.propose_only = propose_only     # never send, even on the sandbox
        self.policy = policy or VerdictPolicy()
        self.thresholds = dict(thresholds or {})   # overrides of the monitor's detector thresholds
        self.confirmations = max(0, confirmations)
        self.max_attempts = max(1, max_attempts)
        self.last_error: str | None = None
        self._next_block = int(start_block) if start_block is not None else int(self.w3.eth.block_number)
        self._topic = event_topic("HoldRequested")
        self._judged: set[tuple[str, int]] = set()
        self._settled: set[tuple[str, int]] = set()
        self._announced: set[tuple[str, int]] = set()
        self._attempts: dict[tuple[str, int], int] = {}
        self._verdict_of: dict[tuple[str, int], str] = {}
        self._log: deque[dict] = deque(maxlen=log_size)
        self._lock = threading.RLock()
        self._traces: bool | None = None
        self._thread: threading.Thread | None = None
        self._stop: threading.Event | None = None

    @classmethod
    def from_deployment(cls, dep: D.FirewallDeployment, rpc_url: str | None = None, **kw: Any) -> "VerdictService":
        """Serve every guard of a deployment; the protocol's governance is the trusted admin."""
        admins = frozenset({dep.roles["governance"]}) if dep.roles.get("governance") else frozenset()
        guards = [GuardedContract(g["address"], g["name"], admins) for g in dep.guards]
        return cls(rpc_url or dep.rpc_url, guards, **kw)

    # ------------------------------------------------------------------ switches and state
    @property
    def sandbox(self) -> bool:
        return keys.is_sandbox(self.rpc_url, self.chain_id)

    @property
    def can_send(self) -> bool:
        """Only on the local sandbox. Everywhere else a verdict is a proposal."""
        return self.sandbox and not self.propose_only

    def status(self) -> dict:
        counts = {"approve": 0, "cancel": 0, "leave": 0}
        for v in self._log:
            counts[v["verdict"]] += 1
        return {"enabled": self.enabled, "sandbox": self.sandbox, "mode": "execute" if self.can_send else "propose",
                "chain_id": self.chain_id, "auto_finalize": self.auto_finalize, "next_block": self._next_block,
                "signer": keys.dev_account(self.ROLE).address if self.sandbox else None,
                "guards": [{"address": g.address, "name": g.name} for g in self.guards],
                "verdicts": counts, "last_error": self.last_error}

    def verdicts(self, limit: int = 50) -> list[dict]:
        """The most recent verdicts, newest first."""
        return list(self._log)[::-1][:max(0, limit)]

    # ------------------------------------------------------------------ reading holds
    def _contract(self, guard: GuardedContract) -> Contract:
        return D.guard(self.w3, guard.address)

    def _hold(self, guard: GuardedContract, hold_id: int, now: int) -> dict:
        account, amount, requested_at, release_at, scope, status, forced, approved = \
            self._contract(guard).functions.getHold(hold_id).call()
        return {"guard": guard.address, "guard_name": guard.name, "hold_id": int(hold_id), "account": account,
                "amount_wei": str(amount), "scope": A.scope_name(scope), "status": HOLD_STATUS[int(status)],
                "forced": bool(forced), "approved": bool(approved), "requested_at": int(requested_at),
                "release_at": int(release_at), "releasable": now >= int(release_at),
                "seconds_left": max(0, int(release_at) - now),
                # Of the hold as it was read here: a verdict is given for this hold, not for the id.
                "digest": "0x" + hold_digest(account, amount, requested_at, bytes(scope)).hex(),
                "verdict": self._verdict_of.get((guard.key, int(hold_id)))}

    def pending(self) -> list[dict]:
        """Every pending hold of the served guards, read from the contracts."""
        now = chain_now(self.w3)
        out: list[dict] = []
        for g in self.guards:
            for hold_id in range(1, int(self._contract(g).functions.holdCount().call()) + 1):
                if (g.key, hold_id) in self._settled:
                    continue
                hold = self._hold(g, hold_id, now)
                if hold["status"] == "pending":
                    out.append(hold)
                else:
                    self._settled.add((g.key, hold_id))   # released and cancelled are final
        return out

    def _hold_logs(self, first: int, last: int) -> list[tuple[int, int, str, int, str]]:
        """(block, log index, guard key, hold id, tx hash) of every HoldRequested in the range, in order."""
        found: list[tuple[int, int, str, int, str]] = []
        for start in range(first, last + 1, LOG_CHUNK):
            logs = self.w3.eth.get_logs({"fromBlock": start, "toBlock": min(last, start + LOG_CHUNK - 1),
                                         "address": [g.address for g in self.guards], "topics": [self._topic]})
            for log in logs:
                key = log["address"].lower()
                if key in self._by_key and len(log["topics"]) > 1:
                    found.append((int(log["blockNumber"]), int(log["logIndex"]), key,
                                  int.from_bytes(bytes(log["topics"][1]), "big"), Web3.to_hex(log["transactionHash"])))
        return sorted(found)

    # ------------------------------------------------------------------ the loop
    def poll(self) -> list[dict]:
        """Judge the holds opened since the last call and return the verdicts reached.

        Call it as often as wanted: a hold is judged once. When judging fails for a reason that
        may pass (the node, the fork), the same hold is tried again on the next call, and after
        `max_attempts` it is recorded as left. A verdict the guard refused with `HoldMismatch` is
        recorded as refused, and the hold now stored under that id is judged on the next call.
        """
        if not self.enabled or not self.guards:
            return []
        with self._lock:
            head = int(self.w3.eth.block_number) - self.confirmations
            if head < self._next_block:
                return []
            out: list[dict] = []
            for block, _, key, hold_id, tx_hash in self._hold_logs(self._next_block, head):
                mark = (key, hold_id)
                if mark in self._judged:
                    continue
                guard = self._by_key[key]
                try:
                    verdict = self._judge(guard, hold_id, tx_hash, block)
                except Exception as e:
                    self.last_error = f"hold {hold_id} of {guard.label}: {type(e).__name__}: {e}"
                    self._attempts[mark] = self._attempts.get(mark, 0) + 1
                    if self._attempts[mark] < self.max_attempts:
                        self._next_block = block   # start here again; what was judged before is remembered
                        return out
                    verdict = self._gave_up(guard, hold_id, tx_hash, block, self.last_error)
                if verdict is not None and any(r["code"] == "hold_mismatch" for r in verdict["reasons"]):
                    # The hold under this id is not the one that was read a moment ago (the chain
                    # was reorganised in between). The refused verdict is on record; whatever is
                    # under the id now is a hold nobody has looked at, so it is read and judged
                    # afresh, from the request log the chain has now. Bounded like any retry.
                    out.append(self._record(verdict))
                    self._attempts[mark] = self._attempts.get(mark, 0) + 1
                    if self._attempts[mark] < self.max_attempts:
                        self._announced.discard(mark)
                        self._next_block = block
                        return out
                    self._judged.add(mark)
                    continue
                self._judged.add(mark)
                if verdict is not None:
                    out.append(self._record(verdict))
            self._next_block = head + 1
            return out

    def run(self, stop_event: threading.Event, interval: float = 2.0) -> None:
        """Call `poll()` until `stop_event` is set. An error in one round does not end the loop."""
        while not stop_event.is_set():
            try:
                self.poll()
            except Exception as e:
                self.last_error = f"{type(e).__name__}: {e}"
            stop_event.wait(interval)

    def start(self, interval: float = 2.0) -> threading.Thread:
        """`run()` in a background thread that reports to the caller's event sink."""
        self.stop()
        self._stop = threading.Event()
        ctx = contextvars.copy_context()
        self._thread = threading.Thread(target=lambda: ctx.run(self.run, self._stop, interval), daemon=True,
                                        name="firewall-verdicts")
        self._thread.start()
        return self._thread

    def stop(self, timeout: float = 5.0) -> None:
        if self._stop is not None:
            self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=timeout)
        self._thread = self._stop = None

    # ------------------------------------------------------------------ judging one hold
    def _judge(self, guard: GuardedContract, hold_id: int, tx_hash: str, block: int) -> dict | None:
        now = chain_now(self.w3)
        hold = self._hold(guard, hold_id, now)
        if hold["status"] != "pending":
            self._settled.add((guard.key, hold_id))
            return None   # settled before the service got to it (a restart replays old requests)
        if (guard.key, hold_id) not in self._announced:   # a retried hold is still seen only once
            self._announced.add((guard.key, hold_id))
            events.emit("firewall.hold", hold=hold, tx=tx_hash, block=block)

        alerts, inspected, note = self._request_alerts(guard, tx_hash, block)
        simulation = self._simulate_release(guard, hold_id, hold["release_at"])
        contract = self._contract(guard)
        paused_until = int(contract.functions.pausedUntil(scope_raw(hold["scope"])).call())
        large = self.policy.large_amount_wei
        if large is None:
            large = int(D.config_dict(contract.functions.guardConfig().call())["holdThreshold"])
        verdict, reasons = decide(hold, alerts, simulation, now=now, large_amount_wei=large, policy=self.policy,
                                  paused_until=paused_until, inspected=inspected, inspection_note=note)

        out = self._blank(hold, tx_hash, block, verdict, reasons, simulation)
        if verdict != "leave":
            self._act(guard, contract, hold_id, verdict, out, bytes.fromhex(hold["digest"][2:]))
        return out

    def _request_alerts(self, guard: GuardedContract, tx_hash: str, block: int) -> tuple[list[Alert], bool, str]:
        """What the monitor's detectors say about the transaction that opened the hold.

        Returns (alerts, inspected, note). Without call traces the detectors that matter here see
        nothing, and a hold nobody could look at is not one to approve.
        """
        if self._traces is not True:
            try:
                res = self.w3.provider.make_request("debug_traceTransaction", [tx_hash, {"tracer": "callTracer"}])
                self._traces = "error" not in res
            except Exception:
                self._traces = False
        if not self._traces:
            return [], False, "the node does not serve call traces"
        watched = [watched_guard(guard.address, guard.name, set(guard.trusted_admins))]
        alerts = block_alerts(self.rpc_url, block, watched, self.thresholds)
        mine = [a for a in alerts if a.contract.lower() == guard.key
                and tx_hash.lower() in {t.lower() for t in a.transactions}]
        return mine, True, ""

    def _simulate_release(self, guard: GuardedContract, hold_id: int, release_at: int) -> dict:
        """`finalizeHold(id)` from an unrelated account, on a fork moved to the hold's release time."""
        data = self._contract(guard).encode_abi("finalizeHold", [hold_id])
        try:
            with Fork(self.rpc_url) as fork:
                wait = release_at - fork.now()
                if wait > 0:
                    fork.warp(wait)
                result = fork.send({"from": SIM_CALLER, "to": guard.address, "data": data})
                at = int(fork.w3.eth.get_block(result.block)["timestamp"])
        except Exception as e:
            return {"ok": False, "revert": None, "error": None, "at": None, "note": f"{type(e).__name__}: {e}"}
        return {"ok": result.ok, "revert": result.revert_text, "error": result.revert, "at": at, "note": ""}

    def _blank(self, hold: dict, tx_hash: str | None, block: int | None, verdict: str, reasons: list[dict],
               simulation: dict) -> dict:
        return {"id": f"VD-{uuid.uuid4().hex[:8]}", "t": round(time.time(), 3), "guard": hold["guard"],
                "guard_name": hold["guard_name"], "hold_id": hold["hold_id"], "account": hold["account"],
                "amount_wei": hold["amount_wei"], "scope": hold["scope"], "forced": hold["forced"],
                "release_at": hold["release_at"], "verdict": verdict, "reasons": reasons, "executed": False,
                "proposed": None, "tx": None, "finalize_tx": None, "simulation": simulation,
                "request_tx": tx_hash, "request_block": block,
                # Of the hold as it was judged (None when it could not be read): what a verdict
                # has to name besides the id, whoever ends up delivering it.
                "hold_digest": hold.get("digest")}

    def _gave_up(self, guard: GuardedContract, hold_id: int, tx_hash: str, block: int, error: str) -> dict:
        hold = {"guard": guard.address, "guard_name": guard.name, "hold_id": hold_id, "account": None,
                "amount_wei": "0", "scope": None, "forced": False, "release_at": 0}
        try:
            hold = self._hold(guard, hold_id, chain_now(self.w3))
        except Exception:
            pass
        return self._blank(hold, tx_hash, block, "leave", [reason(
            "error", f"The hold could not be judged after {self.max_attempts} attempts ({error}). It is left as it "
            "is: its delay runs its course and anyone can finalize it afterwards.")],
            {"ok": False, "revert": None, "error": None, "at": None, "note": "not run"})

    # ------------------------------------------------------------------ acting
    def _act(self, guard: GuardedContract, contract: Contract, hold_id: int, verdict: str, out: dict,
             digest: bytes) -> None:
        # `digest` is of the hold that was judged. The guard checks it against the hold stored under
        # the id now and refuses the verdict (`HoldMismatch`) when they differ.
        if verdict == "approve":
            fn, args = "approveHold", [hold_id, digest]
        else:
            code = next(r["code"] for r in out["reasons"] if r["code"] != "noted")
            fn, args = "cancelHold", [hold_id, A.scope_bytes(code), digest]   # reason: a bytes32 short code, like a scope
        call = proposal(contract, fn, args, chain_id=self.chain_id, signer=self.ROLE)
        if not self.can_send:
            out["proposed"] = call
            why = "The service is set to propose only" if self.sandbox else "Not on the local sandbox"
            out["reasons"].append(reason("propose_only", f"{why}: nothing was sent. The exact call is in `proposed`, "
                                         f"for the guard's {self.ROLE} to sign."))
            return
        try:
            account = keys.service_account(self.ROLE, self.rpc_url, self.chain_id)
            out["tx"] = send_signed(self.w3, self.rpc_url, account, call["to"], call["data"])
            out["executed"] = True
        except Exception as e:
            if isinstance(e, CallFailed) and (e.revert or {}).get("name") == "HoldMismatch":
                out["reasons"].append(reason(
                    "hold_mismatch", f"The guard refused {fn} with {e}: the hold stored under id {hold_id} is not "
                    "the hold this verdict was given for (its account, amount, request time or scope differ), "
                    "which is what a chain reorganisation leaves behind. Nothing was changed. The hold that is "
                    "there now is judged for itself."))
            else:
                out["reasons"].append(reason("action_failed", f"{fn} was not executed: {e}"))
            return
        if verdict == "approve" and self.auto_finalize:
            # Permissionless, and it pays the account stored in the hold: the caller chooses nothing.
            try:
                out["finalize_tx"] = send_signed(self.w3, self.rpc_url, account, contract.address,
                                                 contract.encode_abi("finalizeHold", [hold_id]))
            except Exception as e:
                out["reasons"].append(reason("finalize_failed", f"The hold is approved but was not paid out: {e}. "
                                             "Anyone can call finalizeHold once that no longer applies."))

    def _record(self, verdict: dict) -> dict:
        self._verdict_of[(verdict["guard"].lower(), verdict["hold_id"])] = verdict["verdict"]
        self._log.append(verdict)
        events.emit("firewall.verdict", verdict=verdict)
        return verdict

    # ------------------------------------------------------------------ release after the delay
    def finalize_due(self) -> list[dict]:
        """Finalize every pending hold whose delay has passed.

        Anyone may do this on-chain and the payout goes to the hold's own account, so this is a
        convenience, not a power: it also works while the service is switched off.
        """
        with self._lock:
            return [self._finalize(h) for h in self.pending() if h["releasable"]]

    def _finalize(self, hold: dict) -> dict:
        guard = self._by_key[hold["guard"].lower()]
        contract = self._contract(guard)
        out = {"id": f"FN-{uuid.uuid4().hex[:8]}", "t": round(time.time(), 3), "guard": hold["guard"],
               "guard_name": hold["guard_name"], "hold_id": hold["hold_id"], "account": hold["account"],
               "amount_wei": hold["amount_wei"], "scope": hold["scope"], "forced": hold["forced"],
               "release_at": hold["release_at"], "executed": False, "proposed": None, "tx": None, "outcome": ""}
        call = proposal(contract, "finalizeHold", [hold["hold_id"]], chain_id=self.chain_id, signer="anyone")
        if not self.can_send:
            out["proposed"] = call
            out["outcome"] = "proposed only: nothing was sent. Anyone can make this call."
        else:
            try:
                account = keys.service_account(self.ROLE, self.rpc_url, self.chain_id)
                out["tx"] = send_signed(self.w3, self.rpc_url, account, call["to"], call["data"])
                out["executed"] = True
                amount = _eth(int(hold["amount_wei"]))
                out["outcome"] = (f"released: finalizeHold paid hold {hold['hold_id']} ({amount} ETH before the "
                                  "contract's own fee) to its account")
                self._settled.add((guard.key, hold["hold_id"]))
            except Exception as e:
                out["outcome"] = f"not released: {e}"
        events.emit("firewall.release", release=out)
        return out
