"""Layer 5 of the firewall: turns monitor alerts into a bounded pause of one scope.

The monitor sees what a single transaction cannot show: an attack contract deployed before it is
used, a drain split over many ordinary-looking withdrawals. The guardian decides which of those
alerts justify stopping one market for a while, and sends `guardianPause(scope, duration)`.

A pause is a power strangers can try to borrow. Anyone can deploy a contract that mentions a
protocol, or send a transaction that reverts, so the policy pauses only on signals that are hard to
fake cheaply or that confirm one another, and merely remembers the parties of the weaker ones. The
contract bounds the rest: one scope, at most `maxPauseDuration`, then a cooldown at least as long.
When the guardian cannot pause (already paused, cooling down, not on the sandbox) the decision says
so and nothing is sent.

Off the local sandbox nothing is sent at all (see `breachzero.policy`): the decision then carries
the exact call, for the protocol's own operators to sign.
"""

from __future__ import annotations

import contextvars
import json
import re
import threading
import time
import uuid
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping

from web3 import Web3
from web3.contract import Contract

from breachzero import events
from breachzero.firewall import abi as A
from breachzero.firewall import deploy as D
from breachzero.firewall import keys
from breachzero.firewall.fork import watched_guard
from breachzero.firewall.verdicts import GuardedContract, chain_now, proposal, reason, send_signed
from breachzero.models import Alert, Severity
from breachzero.monitor.alerts import console as alert_console
from breachzero.monitor.watcher import DEFAULT_THRESHOLDS, Monitor, MonitorConfig

# Demo deployment: what an outflow signal pauses on each kind of guard, and what the monitor probes.
SCOPES_BY_KIND: dict[str, dict[str, str]] = {"vault": {"outflow": "withdrawals"}, "lender": {"outflow": "borrowing"}}
PROBES_BY_KIND: dict[str, tuple[str, ...]] = {"vault": ("owner()(address)", "feeRecipient()(address)",
                                                        "feeBps()(uint256)")}
_ADDRESS = re.compile(r"(?<![0-9a-fA-F])0x[0-9a-fA-F]{40}(?![0-9a-fA-F])")
_ZERO = "0x" + "00" * 20


@dataclass(frozen=True)
class PauseTarget(GuardedContract):
    """A guarded contract, and which of its scopes to pause for which kind of signal."""

    scopes: Mapping[str, str] = field(default_factory=dict)   # signal kind -> scope name; "*" is a fallback
    view_probes: tuple[str, ...] = ()                         # extra state the monitor watches for changes

    def scope_for(self, signal: str) -> str | None:
        return self.scopes.get(signal) or self.scopes.get("*")


# ------------------------------------------------------------------ policy (data, not branches)
@dataclass(frozen=True)
class Rule:
    """What one detector's alert means to the guardian."""

    signal: str = "outflow"             # which of the target's scopes the detector speaks about
    code: str = ""                      # reason code when the rule pauses
    pause_at: Severity | None = None    # pause at or above this severity ...
    condition: str | None = None        # ... if this named test also holds (see Guardian.CONDITIONS)
    watch_at: Severity | None = None    # at or above this severity, remember the parties
    watch: tuple[str, ...] = ()         # the evidence fields that name them


DEFAULT_RULES: dict[str, Rule] = {
    # Critical means value left during the re-entry. Below that the attempt moved nothing.
    "reentrancy_pattern": Rule(code="reentrancy", pause_at=Severity.CRITICAL, condition="value_left",
                               watch_at=Severity.HIGH, watch=("tx_from", "reentrant_caller")),
    "correlated_sequence": Rule(code="correlated_sequence", pause_at=Severity.INFO),
    # High means the new code can also take a flash loan. Medium is only a mention of the guard.
    "attack_contract_deployed": Rule(code="attack_contract", pause_at=Severity.HIGH,
                                     watch_at=Severity.MEDIUM, watch=("created_address", "deployer")),
    "outflow_burst": Rule(code="outflow_burst", pause_at=Severity.INFO, condition="accumulation"),
    "privileged_call": Rule(signal="admin"),
    "privileged_event": Rule(signal="admin"),
    "state_change": Rule(signal="admin"),
}
_NO_RULE = Rule()


@dataclass(frozen=True)
class GuardianPolicy:
    rules: Mapping[str, Rule] = field(default_factory=lambda: dict(DEFAULT_RULES))
    pause_seconds: int = 900                 # asked for; capped by the guard's maxPauseDuration
    # outflow_burst: a burst whose largest transaction is at least this share of the total is one
    # big exit next to small ones, and needs another alert from one of its senders to count.
    burst_single_share: float = 0.70
    corroboration_blocks: int = 50
    corroboration_min: Severity = Severity.MEDIUM
    # Other views of the same outflow say nothing new about who is behind it.
    not_corroborating: frozenset[str] = frozenset({"outflow_burst", "value_outflow", "token_outflow"})
    escalate_at: Severity = Severity.HIGH    # an alert this severe that involves a watched party pauses
    watch_blocks: int | None = 7_200         # how long a party stays watched; None for no expiry
    max_watched: int = 2_000

    def rule(self, detector: str) -> Rule:
        return self.rules.get(detector, _NO_RULE)


# ------------------------------------------------------------------ monitor plumbing
class _Quiet:
    """The monitor's own alert sink with its console panels swallowed. The alert file and the
    webhook, when the monitor has them, still get every alert."""

    def __init__(self, inner: Any):
        self.inner = inner

    @property
    def path(self) -> Path | None:
        return getattr(self.inner, "path", None)

    def emit(self, alert: Alert) -> None:
        with alert_console.capture():
            self.inner.emit(alert)


class _Feed:
    """Stands in for the monitor's alert sink: every alert the monitor raises reaches the guardian."""

    def __init__(self, guardian: "Guardian", inner: Any):
        self.guardian = guardian
        self.inner = inner

    @property
    def path(self) -> Path | None:
        return getattr(self.inner, "path", None)

    def emit(self, alert: Alert) -> None:
        try:
            self.inner.emit(alert)
        except Exception:
            pass  # a full disk or a dead webhook must not keep an alert from the guardian
        self.guardian._on_alert(alert)


# ------------------------------------------------------------------ the service
class Guardian:
    """Pauses one scope of a guarded contract, for a bounded time, when the monitor's alerts warrant it."""

    ROLE = "guardian"

    def __init__(self, rpc_url: str, targets: Iterable[PauseTarget], *, policy: GuardianPolicy | None = None,
                 enabled: bool = True, propose_only: bool = False, thresholds: dict | None = None,
                 start_block: int | None = None, quiet: bool = True, alerts_file: Path | None = None,
                 trace_all_txs: bool | None = None, log_size: int = 500):
        self.rpc_url = rpc_url
        self.w3 = Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": 30}))
        self.chain_id = int(self.w3.eth.chain_id)
        self.targets = list(targets)
        self._by_key = {t.key: t for t in self.targets}
        self.policy = policy or GuardianPolicy()
        self.enabled = enabled               # while False, alerts are seen but no decision is made
        self.propose_only = propose_only     # never send, even on the sandbox
        self.thresholds = dict(thresholds or {})   # overrides of the monitor's detector thresholds
        self.quiet = quiet                   # no alert panels on the console
        self.alerts_file = alerts_file       # the monitor's JSONL alert log; None for no file
        # An attack through a contract shows only in call traces. Tracing every transaction is
        # cheap on a development chain and expensive on a public node.
        self.trace_all_txs = self.sandbox if trace_all_txs is None else trace_all_txs
        self.last_error: str | None = None
        self._next_block = int(start_block) if start_block is not None else int(self.w3.eth.block_number) + 1
        self._monitor: Monitor | None = None
        self._watched: OrderedDict[str, dict] = OrderedDict()
        self._recent: deque[dict] = deque(maxlen=500)     # alerts seen, for corroborating a later burst
        self._bursts: deque[dict] = deque(maxlen=50)      # bursts still waiting for a second signal
        self._log: deque[dict] = deque(maxlen=log_size)
        self._fresh: list[dict] | None = None
        self._lock = threading.RLock()
        self._poll_lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._stop: threading.Event | None = None

    @classmethod
    def from_deployment(cls, dep: D.FirewallDeployment, rpc_url: str | None = None, **kw: Any) -> "Guardian":
        """Guard every contract of a deployment: outflow signals pause withdrawals on the vault and
        borrowing on the lender. The protocol's governance is the trusted admin."""
        admins = frozenset({dep.roles["governance"]}) if dep.roles.get("governance") else frozenset()
        targets = [PauseTarget(g["address"], g["name"], admins, scopes=dict(SCOPES_BY_KIND.get(g["kind"], {})),
                               view_probes=PROBES_BY_KIND.get(g["kind"], ())) for g in dep.guards]
        return cls(rpc_url or dep.rpc_url, targets, **kw)

    # ------------------------------------------------------------------ switches and state
    @property
    def sandbox(self) -> bool:
        return keys.is_sandbox(self.rpc_url, self.chain_id)

    @property
    def can_send(self) -> bool:
        """Only on the local sandbox. Everywhere else a pause is a proposal."""
        return self.sandbox and not self.propose_only

    def status(self) -> dict:
        return {"enabled": self.enabled, "sandbox": self.sandbox, "mode": "execute" if self.can_send else "propose",
                "chain_id": self.chain_id, "next_block": self._next_block, "pause_seconds": self.policy.pause_seconds,
                "signer": keys.dev_account(self.ROLE).address if self.sandbox else None,
                "guards": [{"address": t.address, "name": t.name, "scopes": dict(t.scopes)} for t in self.targets],
                "watched": len(self._watched), "pauses": sum(1 for d in self._log if d["executed"]),
                "last_error": self.last_error}

    def actions(self, limit: int = 50) -> list[dict]:
        """The most recent decisions, newest first: pauses, attempts, watches and declined alerts."""
        return list(self._log)[::-1][:max(0, limit)]

    def watched(self) -> list[dict]:
        """The parties a later alert at HIGH or above will pause for."""
        return list(self._watched.values())

    def pause_state(self) -> list[dict]:
        """Every scope of every target as the contract has it: paused, cooling down, or free."""
        now = chain_now(self.w3)
        out: list[dict] = []
        for t in self.targets:
            c = self._contract(t)
            for raw in c.functions.guardScopes().call():
                until = int(c.functions.pausedUntil(raw).call())
                available = int(c.functions.pauseAvailableAt(raw).call())
                out.append({"guard": t.address, "guard_name": t.name, "scope": A.scope_name(raw), "now": now,
                            "paused": until > now, "paused_until": until, "cooling_down": until <= now < available,
                            "pause_available_at": available})
        return out

    def _contract(self, target: GuardedContract) -> Contract:
        return D.guard(self.w3, target.address)

    # ------------------------------------------------------------------ the decision
    def handle(self, alert: Alert) -> dict | None:
        """Decide what one monitor alert calls for, and act on it.

        Returns the decision, or None when the guardian is switched off or the alert is about a
        contract it does not guard (or the same address on another chain).
        """
        target = self._by_key.get((alert.contract or "").lower())
        if not self.enabled or target is None or alert.chain_id != self.chain_id:
            return None
        with self._lock:
            action, signal, reasons, watching = self._assess(target, alert)
            scope = target.scope_for(signal)
            decision = {"id": f"GA-{uuid.uuid4().hex[:8]}", "t": round(time.time(), 3), "guard": target.address,
                        "guard_name": target.name, "scope": scope, "action": action, "duration": 0, "until": None,
                        "reasons": reasons,
                        "trigger": {"alert_id": alert.id, "detector": alert.detector, "severity": alert.severity.value,
                                    "title": alert.title, "block": alert.block_number,
                                    "transactions": list(alert.transactions[:5])},
                        "executed": False, "proposed": None, "tx": None, "outcome": "", "watched": watching}
            if action == "pause":
                self._pause(target, scope, signal, decision)
            elif action == "watch":
                decision["outcome"] = f"no pause; now watching {', '.join(watching)}"
            else:
                decision["outcome"] = "no pause"
            self._log.append(decision)
            if action == "pause":
                events.emit("firewall.pause", action=decision)
            elif action == "watch":
                events.emit("firewall.watch", action=decision)
            return decision

    def _assess(self, target: PauseTarget, alert: Alert) -> tuple[str, str, list[dict], list[str]]:
        """(action, signal, reasons, parties now watched) for one alert. Reads and updates the
        guardian's memory; sends nothing."""
        pol, rule, sev = self.policy, self.policy.rule(alert.detector), alert.severity
        causes: list[dict] = []   # what pauses, first in the decision
        notes: list[dict] = []    # what was looked at and did not
        signal: str | None = None

        # 1. The detector's own rule.
        if rule.pause_at is not None:
            if sev.rank < rule.pause_at.rank:
                notes.append(reason("below_pause_line", f"{alert.title}. A {alert.detector} alert pauses at "
                                    f"{rule.pause_at.value} or above; this one is {sev.value}.",
                                    alert.detector, sev.value))
            else:
                ok, code, detail = (self.CONDITIONS[rule.condition](self, target, alert) if rule.condition
                                    else (True, rule.code, f"{alert.title}: {alert.suspected_behavior.rstrip('.')}."))
                (causes if ok else notes).append(reason(code, detail, alert.detector, sev.value))
                if ok:
                    signal = rule.signal

        # 2. A watched party behind a serious alert of any kind.
        if sev.rank >= pol.escalate_at.rank:
            hits = [e for p in sorted(self._parties(target, alert)) if (e := self._watch_entry(p, alert.block_number))]
            if hits:
                causes.append(reason(
                    "watched_party", f"{alert.title}, at {sev.value}, involves "
                    + ", ".join(f"{e['address']} (watched since {e['detector']} alert {e['alert_id']})" for e in hits)
                    + ". Two separate signals about the same party.", alert.detector, sev.value))
                signal = signal or hits[0]["signal"]

        # 3. The second signal an earlier burst was waiting for.
        burst = self._corroborated_burst(target, alert)
        if burst is not None:
            causes.append(reason(
                "burst_corroborated", f"{alert.title} comes from {alert.evidence.get('tx_from')}, one of the senders "
                f"of the outflow burst in alert {burst['alert_id']}. On its own that burst looked like one large "
                "exit; with this it does not.", alert.detector, sev.value))
            signal = signal or burst["signal"]

        watching: list[str] = []
        if rule.watch_at is not None and sev.rank >= rule.watch_at.rank:
            watching = self._watch(target, alert, rule)
            if watching:
                notes.append(reason("watching", f"Remembered {', '.join(watching)}: a later alert at "
                                    f"{pol.escalate_at.value} or above that involves one of them pauses.",
                                    alert.detector, sev.value))
        self._recent.append({"guard": target.key, "block": alert.block_number, "detector": alert.detector,
                             "rank": sev.rank, "sender": str(alert.evidence.get("tx_from") or "").lower(),
                             "alert_id": alert.id})

        if signal is not None:
            return "pause", signal, causes + notes, watching
        if watching:
            return "watch", rule.signal, notes, watching
        if not notes:
            notes.append(reason("not_a_pause_signal", f"{alert.title}. A {alert.detector} alert is not a reason to "
                                "pause on its own.", alert.detector, sev.value))
        return "none", rule.signal, notes, watching

    # ------------------------------------------------------------------ conditions
    def _value_left(self, target: PauseTarget, alert: Alert) -> tuple[bool, str, str]:
        """Re-entrancy pauses when value left the contract. The monitor adds up the call frames of
        a transaction whether or not it reverted, so the receipt has the last word."""
        if self._tx_status(alert) == 0:
            return False, "reentrancy_blocked", (
                "A re-entrant call pattern in a transaction that reverted: nothing left the contract, whatever "
                "outflow the alert lists (those call frames were undone). One blocked attempt costs its sender only "
                "gas, so it is not a reason to pause on its own.")
        out, back = int(alert.evidence.get("wei_out") or 0), int(alert.evidence.get("wei_in") or 0)
        moved = f" ({(out - back) / 10 ** 18:.4f} ETH net)" if out > back else ""
        return True, "reentrancy", f"The contract was re-entered and value left it in the same transaction{moved}."

    def _accumulation(self, target: PauseTarget, alert: Alert) -> tuple[bool, str, str]:
        """A burst pauses when it is a real accumulation, or when another alert points at a sender."""
        pol, ev = self.policy, alert.evidence
        total, largest = int(ev.get("wei_out_total") or 0), int(ev.get("largest_tx_wei") or 0)
        senders = {str(s).lower() for s in ev.get("senders") or []}
        share = largest / total if total else 1.0   # evidence missing: treat as one transaction
        what = f"{ev.get('tx_count', '?')} transactions took {total / 10 ** 18:.4f} ETH out"
        if share < pol.burst_single_share:
            return True, "burst_accumulation", (
                f"{what}, and the largest is {share:.0%} of that, under the {pol.burst_single_share:.0%} line: "
                "the outflow adds up over many transactions.")
        earlier = next((r for r in reversed(self._recent) if r["guard"] == target.key and r["alert_id"] != alert.id
                        and r["sender"] in senders and self._corroborates(r["detector"], r["rank"])
                        and self._within(r["block"], alert.block_number, pol.corroboration_blocks)), None)
        if earlier is not None:
            return True, "burst_corroborated", (
                f"{what}. One transaction is {share:.0%} of that, but {earlier['sender']}, one of the senders, also "
                f"raised a {earlier['detector']} alert ({earlier['alert_id']}).")
        self._bursts.append({"guard": target.key, "block": alert.block_number, "senders": senders,
                             "alert_id": alert.id, "signal": pol.rule(alert.detector).signal})
        return False, "burst_single_exit", (
            f"{what}, but one transaction is {share:.0%} of that: this looks like one large exit next to smaller "
            "ones, and no other alert came from its senders. A market is not paused for that.")

    CONDITIONS = {"value_left": _value_left, "accumulation": _accumulation}

    def _corroborates(self, detector: str, rank: int) -> bool:
        return detector not in self.policy.not_corroborating and rank >= self.policy.corroboration_min.rank

    @staticmethod
    def _within(earlier: int | None, later: int | None, blocks: int) -> bool:
        return earlier is None or later is None or abs(later - earlier) <= blocks

    def _corroborated_burst(self, target: PauseTarget, alert: Alert) -> dict | None:
        if not self._corroborates(alert.detector, alert.severity.rank):
            return None
        sender = str(alert.evidence.get("tx_from") or "").lower()
        for burst in list(self._bursts):
            if not self._within(burst["block"], alert.block_number, self.policy.corroboration_blocks):
                self._bursts.remove(burst)
            elif burst["guard"] == target.key and sender in burst["senders"]:
                self._bursts.remove(burst)
                return burst
        return None

    def _tx_status(self, alert: Alert) -> int | None:
        """1 or 0 for the alert's transaction; None when it cannot be looked up (then the alert stands)."""
        try:
            return int(self.w3.eth.get_transaction_receipt(alert.transactions[0])["status"])
        except Exception:
            return None

    # ------------------------------------------------------------------ the watch list
    def _never_watched(self, target: PauseTarget) -> set[str]:
        return set(self._by_key) | set(target.trusted_admins) | {_ZERO}

    def _parties(self, target: PauseTarget, alert: Alert) -> set[str]:
        """Every address the alert's evidence names, other than the guards and their admins."""
        found = {m.lower() for m in _ADDRESS.findall(json.dumps(alert.evidence, default=str))}
        return found - self._never_watched(target)

    @staticmethod
    def _named(alert: Alert, key: str) -> list[str]:
        if key == "reentrant_caller":
            # A call path reads "sender -> a -> guard -> b -> guard (CALL)": `b` called back in.
            hops = [[h.split(" ")[0] for h in str(p).split(" -> ")] for p in alert.evidence.get("call_paths") or []]
            return [h[-2] for h in hops if len(h) >= 2]
        value = alert.evidence.get(key)
        return [value] if isinstance(value, str) else []

    def _watch(self, target: PauseTarget, alert: Alert, rule: Rule) -> list[str]:
        skip = self._never_watched(target)
        added: list[str] = []
        for key in rule.watch:
            for raw in self._named(alert, key):
                addr = raw.lower()
                if not _ADDRESS.fullmatch(addr) or addr in skip or addr in added:
                    continue
                self._watched.pop(addr, None)
                self._watched[addr] = {"address": addr, "guard": target.address, "guard_name": target.name,
                                       "signal": rule.signal, "since_block": alert.block_number,
                                       "alert_id": alert.id, "detector": alert.detector, "t": round(time.time(), 3)}
                added.append(addr)
        while len(self._watched) > self.policy.max_watched:
            self._watched.popitem(last=False)
        return added

    def _watch_entry(self, address: str, block: int | None) -> dict | None:
        entry = self._watched.get(address)
        limit = self.policy.watch_blocks
        if entry and limit is not None and block is not None and entry["since_block"] is not None \
                and block - entry["since_block"] > limit:
            del self._watched[address]
            return None
        return entry

    # ------------------------------------------------------------------ pausing
    def _pause(self, target: PauseTarget, scope: str | None, signal: str, decision: dict) -> None:
        """Pause `scope` unless the contract would refuse, and write what happened into `decision`."""
        if scope is None:
            decision["outcome"] = f"cannot pause: no scope is configured for {signal} signals on {target.label}"
            return
        contract, raw = self._contract(target), A.scope_bytes(scope)
        try:
            config = D.config_dict(contract.functions.guardConfig().call())
            now = chain_now(self.w3)
            until = int(contract.functions.pausedUntil(raw).call())
            available = int(contract.functions.pauseAvailableAt(raw).call())
        except Exception as e:
            decision["outcome"] = f"cannot pause: the guard could not be read ({type(e).__name__}: {e})"
            return
        duration = min(int(config["maxPauseDuration"]), self.policy.pause_seconds)
        decision["duration"] = duration
        if until > now:
            decision["until"] = until
            decision["outcome"] = f"already paused until chain time {until}; nothing sent"
            return
        if now < available:
            decision["outcome"] = (f"cannot pause: cooling down until chain time {available} "
                                   "(the contract allows the next pause then); nothing sent")
            return
        if duration <= 0:
            decision["outcome"] = "cannot pause: the guard's maxPauseDuration is 0; nothing sent"
            return
        if not config["enabled"]:
            decision["outcome"] = "cannot pause: the guard is switched off in its configuration; nothing sent"
            return
        call = proposal(contract, "guardianPause", [raw, duration], chain_id=self.chain_id, signer=self.ROLE)
        if not self.can_send:
            decision["proposed"] = call
            why = "the guardian is set to propose only" if self.sandbox else "not on the local sandbox"
            decision["outcome"] = (f"proposed only ({why}): nothing sent. The call in `proposed` pauses {scope} for "
                                   f"{duration} s once the guard's guardian signs it.")
            return
        try:
            account = keys.service_account(self.ROLE, self.rpc_url, self.chain_id)
            decision["tx"] = send_signed(self.w3, self.rpc_url, account, call["to"], call["data"])
        except Exception as e:
            decision["outcome"] = f"cannot pause: {e}; nothing took effect"
            return
        decision["executed"] = True
        decision["until"] = int(contract.functions.pausedUntil(raw).call())
        decision["outcome"] = (f"paused {scope} on {target.label} for {duration} s, until chain time "
                               f"{decision['until']}. It ends by itself; other scopes are not affected.")

    # ------------------------------------------------------------------ the monitor
    def attach(self, monitor: Monitor, quiet: bool | None = None) -> Monitor:
        """Feed every alert `monitor` raises to `handle()`. With `quiet`, its console panels are
        dropped; its alert file and webhook, if it has them, are kept.

        Drive the monitor either yourself (`monitor.run`, `monitor.process_block`) or through
        `poll()` / `run()` / `start()`, not both.
        """
        inner = monitor.sink.inner if isinstance(monitor.sink, _Feed) else monitor.sink   # attach twice, feed once
        inner = inner.inner if isinstance(inner, _Quiet) else inner
        if self.quiet if quiet is None else quiet:
            inner = _Quiet(inner)
        monitor.sink = _Feed(self, inner)   # type: ignore[assignment]
        self._monitor = monitor
        return monitor

    @property
    def monitor(self) -> Monitor:
        """The monitor behind `poll()`: the attached one, or one built for the targets on first use."""
        if self._monitor is None:
            watched = [watched_guard(t.address, t.name, set(t.trusted_admins), view_probes=list(t.view_probes) or None)
                       for t in self.targets]
            cfg = MonitorConfig(rpc=self.rpc_url, contracts=watched, trace_all_txs=self.trace_all_txs,
                                thresholds={**DEFAULT_THRESHOLDS, **self.thresholds},
                                alerts_file=self.alerts_file)  # type: ignore[arg-type]
            self.attach(Monitor(cfg))
        assert self._monitor is not None
        return self._monitor

    def _on_alert(self, alert: Alert) -> None:
        try:
            decision = self.handle(alert)
        except Exception as e:  # one alert the guardian chokes on must not stop the monitor
            self.last_error = f"alert {alert.id}: {type(e).__name__}: {e}"
            return
        if decision is not None and self._fresh is not None:
            self._fresh.append(decision)

    def poll(self) -> list[dict]:
        """Run the monitor over the blocks mined since the last call and return the decisions made.

        While the guardian is switched off the monitor still reads the blocks, so its baselines
        stay current and alerts raised meanwhile are not acted on later.
        """
        with self._poll_lock:
            monitor = self.monitor
            head = int(self.w3.eth.block_number)
            fresh: list[dict] = []
            self._fresh = fresh
            try:
                while self._next_block <= head:
                    monitor.process_block(self._next_block)
                    self._next_block += 1
            finally:
                self._fresh = None
            return fresh

    def run(self, stop_event: threading.Event, interval: float = 1.0) -> None:
        """Watch the targets and pause when warranted, until `stop_event` is set."""
        while not stop_event.is_set():
            try:
                self.poll()
            except Exception as e:  # the same block is read again on the next round
                self.last_error = f"{type(e).__name__}: {e}"
            stop_event.wait(interval)

    def start(self, interval: float = 1.0) -> threading.Thread:
        """`run()` in a background thread that reports to the caller's event sink."""
        self.stop()
        self._stop = threading.Event()
        ctx = contextvars.copy_context()
        self._thread = threading.Thread(target=lambda: ctx.run(self.run, self._stop, interval), daemon=True,
                                        name="firewall-guardian")
        self._thread.start()
        return self._thread

    def stop(self, timeout: float = 5.0) -> None:
        if self._stop is not None:
            self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=timeout)
        self._thread = self._stop = None
