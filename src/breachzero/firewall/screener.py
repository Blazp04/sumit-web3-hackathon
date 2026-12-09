"""Layer 3 of the contract firewall: the screener.

A guarded contract lets a large or privileged call through only with an attestation. A caller asks
the screener first. The screener copies the chain, runs the very call the caller wants to make on
the copy, looks at what it did (revert reason, call trace, the monitor's detectors, how much left
the contract) and either signs an EIP-712 attestation the contract accepts in the same transaction,
or declines and, when the only objection is size, points the caller to the hold path.

What the screener is and is not:

- It judges the outcome of the call, never the identity of the caller. There is no address list.
  The one place an address matters is a privileged function, which only the contract's own admins
  (its governance and its owner) may get an attestation for.
- Its signature moves nothing. It lets one account make one exact call within a short time and a
  few blocks, and every on-chain check of the guard still runs when that call executes. The
  simulation is a second opinion, not the enforcement.
- It fails closed. If it cannot simulate, it declines; small traffic needs no attestation and the
  hold path needs no screener, so the protected contract keeps working when this service is off.
- An attestation covers a call, not the transaction around it. A contract account can stage it
  after doing other things in the same transaction, which is why the guard does not rely on what
  was seen here and why a new contract moving a large amount is sent to the hold path.
- An attestation is for the account that makes the guarded call, and to the guard a router is one
  account whoever it acts for. A router that serves many users therefore tags its call with the
  user: `DemoRouter` appends the user's address to the call data. For a routed call the screener
  is asked with the router as the sender and with exactly those bytes
  (`router.withdrawCallData(user, amount)`, or `attestation.routed_call_data(call, user)`), and the
  attestation it signs is of use to that user only. An attestation over the bare call matches no
  call the router makes.

The attestation is signed BEFORE the decision, because the simulation needs a valid one to run the
call the way it will really run. That is harmless: the fork is private and thrown away, and a
signature is only ever returned with an approval.
"""

from __future__ import annotations

import json
import logging
import math
import threading
import time
import uuid
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from itertools import islice
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence

from eth_account.signers.local import LocalAccount
from eth_utils.abi import abi_to_signature
from pydantic import BaseModel, Field
from web3 import Web3

from breachzero import events
from breachzero.firewall import abi as A
from breachzero.firewall import deploy as DEP
from breachzero.firewall import keys as K
from breachzero.firewall.attestation import (Attestation, NonceAllocator, encode_attested_call, sign, stage_args,
                                             to_bytes)
from breachzero.firewall.fork import SIM_GAS, Fork, ForkError, SimResult, watched_guard
from breachzero.models import Alert, Severity
from breachzero.monitor import detectors as D
from breachzero.monitor.watcher import DEFAULT_THRESHOLDS
from breachzero.policy import PolicyViolation

log = logging.getLogger("breachzero.firewall.screener")

# Guard errors that only say "too much at once". The same amount can still leave through a hold.
HOLD_ERRORS = {"HoldRequired", "TxOutflowCapExceeded", "BlockOutflowCapExceeded", "WindowOutflowCapExceeded"}
# Declines that are the screener's own limits, not a verdict on the call. They do not count towards
# the cool-down that follows several declines in a row.
SERVICE_CODES = {"rate_limited", "quorum_unavailable", "simulation_unavailable"}
# Reason codes that are recorded and never decline a request. Every other code is blocking.
NOTE_CODES = {"flash_loan_observed", "outflow_observed", "attestation_not_required"}
MAX_CALLDATA_BYTES = 128 * 1024  # what a node accepts in one transaction
_CONSUMED_TOPIC = D.sig_topic("AttestationConsumed(address,bytes4,uint256,uint256)")
_GUARDED_ASSETS = D.selector("guardedAssets()")

# The demo contracts, for `Screener.from_deployment`. Which functions are privileged is a fact about
# the source (the `guardedPrivileged` modifier) that neither the ABI nor the chain exposes.
DEMO_PRIVILEGED = {"GuardedVault": ["setFeeRecipient(address)", "setFee(uint256)"]}
DEMO_PROBES = {"GuardedVault": ["owner()(address)", "feeRecipient()(address)", "feeBps()(uint256)"]}


class ScreenerOffline(RuntimeError):
    """The screener is switched off. No attestation can be issued; calls below the attestation
    threshold and the hold path do not need one."""


class _CallRejected(Exception):
    """The node refused the simulated transaction before running it (the sender cannot pay `value`)."""


# ------------------------------------------------------------------ what the screener serves
@dataclass
class GuardedContract:
    """One protected contract as the screener knows it."""

    address: str
    name: str = ""
    trusted_admins: set[str] = field(default_factory=set)   # governance and owner(): may call privileged functions
    privileged: list[str] = field(default_factory=list)     # signatures, e.g. "setFee(uint256)"
    abi: list[dict] | None = None                           # only used to name the function in a decision
    view_probes: list[str] | None = None                    # state the detectors compare before and after

    def __post_init__(self) -> None:
        self.address = _address(self.address, "guard address")
        # The monitor's view of the contract. It adds the monitor's stock list of administrative
        # signatures (transferOwnership, upgradeTo, ...) to `privileged`, and the screener uses the
        # same merged table, so the two never disagree about what counts as privileged.
        self.watched: D.WatchedContract = watched_guard(self.address, self.name, set(self.trusted_admins),
                                                        list(self.privileged), self.view_probes)
        self.trusted_admins = self.watched.trusted_admins   # one set, lower-cased, for both
        self._functions = {D.selector(sig): sig for sig in
                           (abi_to_signature(i) for i in (self.abi or []) if i.get("type") == "function")}

    def privileged_signature(self, selector: str) -> str | None:
        return self.watched.privileged_selectors.get(selector)

    def function_name(self, selector: str) -> str | None:
        return self._functions.get(selector) or self.privileged_signature(selector)

    @classmethod
    def read(cls, w3: Web3, address: str, name: str = "", privileged: Iterable[str] = (), abi: list[dict] | None = None,
             view_probes: list[str] | None = None, extra_admins: Iterable[str] = ()) -> "GuardedContract":
        """Describe a guarded contract from the chain: its trusted admins are the guard's governance
        and, when the contract has one, its `owner()`."""
        checked = _address(address, "guard address")
        admins = {a.lower() for a in extra_admins}
        admins.add(DEP.roles_dict(DEP.guard(w3, checked).functions.guardRoles().call())["governance"].lower())
        try:
            raw = w3.eth.call({"to": checked, "data": D.selector("owner()")})
            if len(raw) == 32 and int.from_bytes(raw, "big"):
                admins.add("0x" + bytes(raw)[-20:].hex())
        except Exception:  # no owner(): governance is the only admin
            pass
        return cls(address=checked, name=name, trusted_admins=admins, privileged=list(privileged), abi=abi,
                   view_probes=view_probes)


# ------------------------------------------------------------------ the decision
class Reason(BaseModel):
    code: str
    detail: str
    detector: str | None = None      # the monitor detector behind it, when there is one
    severity: str | None = None
    # Whether this reason alone declines the request. Kept out of the JSON, whose shape is fixed;
    # a consumer of the JSON tells the two apart by NOTE_CODES.
    blocking: bool = Field(default=True, exclude=True)


class AlertSummary(BaseModel):
    detector: str
    severity: str
    risk_score: int
    title: str
    suspected_behavior: str


class Simulation(BaseModel):
    ok: bool = False
    revert: dict | None = None       # {name, signature, args}
    gas_used: int = 0
    outflow_wei: str = "0"
    block: int = 0                   # block of the simulated call on the fork; 0 when nothing was read
    alerts: list[AlertSummary] = Field(default_factory=list)


class Decision(BaseModel):
    """What `Screener.screen` returns. `to_json()` is the wire format."""

    id: str
    t: float
    guard: str
    guard_name: str
    account: str
    selector: str
    function: str | None = None
    decision: str = "decline"        # "approve" | "decline"
    route: str | None = None         # "hold": use the hold path instead
    reasons: list[Reason] = Field(default_factory=list)
    attestation: dict | None = None
    signatures: str | None = None
    attested_calldata: str | None = None
    simulation: Simulation = Field(default_factory=Simulation)
    latency_ms: int = 0

    @property
    def approved(self) -> bool:
        return self.decision == "approve"

    def to_json(self) -> dict:
        return self.model_dump(mode="json")

    def reason(self, code: str) -> Reason | None:
        return next((r for r in self.reasons if r.code == code), None)

    def stage_args(self) -> tuple[tuple, bytes]:
        """`(attestation tuple, signatures)` for `stageAttestation`, or for a router's own entry
        point that stages before it calls (`DemoRouter.withdrawAttested(amount, *stage_args)`, sent
        by the user the request named: the router builds its call from its own caller's address,
        so nobody else's call matches). `attested_calldata` is of no use to a router's user: it
        would have to be sent by the router itself."""
        if not self.approved or self.attestation is None or self.signatures is None:
            raise ValueError("a declined request has no attestation")
        return stage_args(Attestation.from_json(self.attestation), self.signatures)


def judge(guard: GuardedContract, account: str, selector: str, sim: SimResult, *, outflow: int, attest_threshold: int,
          fresh: bool, consumed: bool = True, fresh_window: int = DEFAULT_THRESHOLDS["fresh_contract_blocks"],
          ) -> tuple[list[Reason], str | None]:
    """Turn a simulation into reasons (blocking ones first) and a route. Pure: no chain, no clock.

    The request is approved exactly when no reason is blocking.
    """
    trusted = account.lower() in guard.trusted_admins
    blocking: list[Reason] = []
    notes: list[Reason] = []
    route: str | None = None
    label = guard.name or guard.address

    privileged = guard.privileged_signature(selector)
    if privileged and not trusted:
        blocking.append(Reason(code="privileged_untrusted_caller",
                               detail=f"{privileged} is a privileged function of {label} and {account} is not one of "
                                      "its trusted admins (governance or owner)."))

    if not sim.ok:
        blocking.append(Reason(code="simulation_reverted", detail=A.describe_error(sim.revert)))
        if (sim.revert or {}).get("name") in HOLD_ERRORS:
            route = "hold"
            blocking.append(Reason(code="hold_required",
                                   detail=f"The amount is over what may leave {label} directly in one transaction, "
                                          "block or window. Open a hold instead: it pays out after the hold delay, "
                                          "or sooner if the verdict service approves it."))

    for alert in sim.alerts:
        kind, code = _classify(alert, trusted)
        if kind is None:
            continue
        reason = Reason(code=code, detail=alert.suspected_behavior or alert.title, detector=alert.detector,
                        severity=alert.severity.value, blocking=kind == "block")
        (blocking if reason.blocking else notes).append(reason)

    # A contract deployed moments ago that takes a large amount out is the usual shape of an attack
    # contract, and also of a brand new integration. It is not refused: it is sent to the hold path,
    # where it gets its money after a delay. `outflow` is zero for a reverted simulation.
    if fresh and sim.ok and outflow > 0 and outflow >= attest_threshold:
        route = "hold"
        blocking.append(Reason(code="fresh_contract_caller", detector="fresh_contract_caller",
                               severity=Severity.MEDIUM.value,
                               detail=f"{account} is a contract deployed within the last {fresh_window} blocks and "
                                      f"this call takes {outflow} wei out of {label}, at or above the attestation "
                                      f"threshold of {attest_threshold} wei. A new contract can still exit through "
                                      "the hold path, with a delay."))

    if sim.ok and not blocking and not consumed:
        notes.append(Reason(code="attestation_not_required", blocking=False,
                            detail="The call went through without using the attestation, so it can also be sent "
                                   "directly: it is below the attestation threshold and not privileged, or the "
                                   "guard is disabled."))
    return blocking + notes, route


def _classify(alert: Alert, trusted: bool) -> tuple[str | None, str]:
    """("block" | "note" | None, reason code) for one detector alert of the simulated call."""
    det = alert.detector
    if det in ("reentrancy_pattern", "correlated_sequence"):
        return "block", det
    if det == "privileged_call":
        # Only a privileged call that went through. A rejected attempt already shows as the revert.
        return ("block" if alert.evidence.get("succeeded") else None), det
    if det == "state_change":
        # CRITICAL is the detector's rating for a changed owner, admin or implementation that does not
        # end up at a trusted admin. The contract's own admin is entitled to make that change; anyone
        # else causing it is a takeover.
        return ("block" if alert.severity == Severity.CRITICAL and not trusted else None), det
    if det == "attack_contract_deployed":
        return ("block" if alert.severity.rank >= Severity.HIGH.rank else None), det
    if det == "flash_loan":
        # Flash loans also finance arbitrage and liquidations. The loan is recorded; what the call
        # did with it is judged by the other rules and by the contract's own checks.
        return "note", "flash_loan_observed"
    if det in ("value_outflow", "token_outflow", "outflow_burst"):
        # A large exit is exactly what an attestation is for. Size is the business of the hold
        # threshold and the caps, which the contract enforces itself.
        return "note", "outflow_observed"
    return None, det


# ------------------------------------------------------------------ rate limiting
class RateLimiter:
    """Sliding-window request cap plus a cool-down after several declines in a row, per key.

    A signing endpoint that answers without limit lets an attacker adjust a payload until it
    passes. The window caps how fast anyone can ask; the cool-down caps how fast anyone can fail.
    Once the streak is reached every further decline starts a new cool-down, so a caller who keeps
    failing gets one attempt per cool-down until a request of theirs is approved.
    """

    WINDOW = 60.0

    def __init__(self, per_minute: int | None, decline_streak: int | None, cooldown_seconds: float,
                 clock: Callable[[], float] = time.monotonic, max_keys: int = 10_000):
        self.per_minute, self.decline_streak, self.cooldown_seconds = per_minute, decline_streak, cooldown_seconds
        self._clock, self._max_keys = clock, max_keys
        self._state: OrderedDict[str, dict] = OrderedDict()
        self._lock = threading.Lock()

    def _entry(self, key: str) -> dict:
        entry = self._state.get(key)
        if entry is None:
            entry = self._state[key] = {"hits": deque(), "streak": 0, "until": 0.0}
            while len(self._state) > self._max_keys:
                self._state.popitem(last=False)   # forget whoever has been quiet the longest
        else:
            self._state.move_to_end(key)
        return entry

    def admit(self, keys: Sequence[str]) -> str | None:
        """Count one request against every key, or say why it is refused (then nothing is counted)."""
        with self._lock:
            now = self._clock()
            entries = [(key, self._entry(key)) for key in keys]
            for key, entry in entries:
                who = "this " + key.split(":", 1)[0]
                if entry["until"] > now:
                    return (f"{entry['streak']} requests of {who} were declined in a row; "
                            f"cooling down for another {math.ceil(entry['until'] - now)} s")
                hits = entry["hits"]
                while hits and now - hits[0] >= self.WINDOW:
                    hits.popleft()
                if self.per_minute is not None and len(hits) >= self.per_minute:
                    return f"more than {self.per_minute} requests of {who} in the last minute"
            for _, entry in entries:
                entry["hits"].append(now)
            return None

    def record(self, keys: Sequence[str], declined: bool) -> None:
        with self._lock:
            now = self._clock()
            for key in keys:
                entry = self._entry(key)
                if not declined:
                    entry["streak"] = 0
                    continue
                entry["streak"] += 1
                if self.decline_streak is not None and entry["streak"] >= self.decline_streak:
                    entry["until"] = now + self.cooldown_seconds


# ------------------------------------------------------------------ the screener
@dataclass
class _ChainState:
    block: int
    latest_time: int     # timestamp of that block
    time: int            # timestamp a transaction sent now would see
    config: dict
    roles: dict


class Screener:
    """Decides, for one chain and a set of guarded contracts, which calls get an attestation.

    `screen` may be called from several threads at once: every call simulates on its own fork, and
    the shared pieces (nonces, rate limits, the decision log) are behind locks.
    """

    def __init__(self, rpc_url: str, guards: Sequence[GuardedContract], signers: Sequence[LocalAccount] | None = None,
                 *, ttl_seconds: int = 120, block_window: int = 20, requests_per_minute: int | None = 30,
                 decline_streak: int | None = 5, cooldown_seconds: float = 60.0, thresholds: dict | None = None,
                 max_concurrent: int = 4, log_size: int = 500, log_path: str | Path | None = None,
                 enabled: bool = True, nonces: NonceAllocator | None = None,
                 clock: Callable[[], float] = time.monotonic):
        if not guards:
            raise ValueError("a screener needs at least one guarded contract")
        if ttl_seconds <= 0 or block_window <= 0 or max_concurrent <= 0:
            raise ValueError("ttl_seconds, block_window and max_concurrent must be positive")
        self.rpc_url = rpc_url
        self.guards: dict[str, GuardedContract] = {g.address.lower(): g for g in guards}
        self.ttl_seconds, self.block_window = int(ttl_seconds), int(block_window)
        self.thresholds = {**DEFAULT_THRESHOLDS, **(thresholds or {})}
        self.fresh_blocks = int(self.thresholds["fresh_contract_blocks"])
        self.enabled = enabled
        self.nonces = nonces or NonceAllocator()
        self.log_path = Path(log_path) if log_path else None
        self.limits = {"requests_per_minute": requests_per_minute, "decline_streak": decline_streak,
                       "cooldown_seconds": cooldown_seconds}
        self._limiter = RateLimiter(requests_per_minute, decline_streak, cooldown_seconds, clock)
        self._slots = threading.BoundedSemaphore(max_concurrent)   # each simulation is a node process
        self._local = threading.local()
        self._log: deque[dict] = deque(maxlen=log_size)
        self._log_lock = threading.Lock()
        self._counts = {"approve": 0, "decline": 0}
        self.chain_id = int(self._upstream().eth.chain_id)
        accounts = list(signers) if signers else [K.service_account("attester", rpc_url, self.chain_id)]
        if not K.is_sandbox(rpc_url, self.chain_id):
            public = {a.lower() for a in K.dev_roles().values()}
            if any(s.address.lower() in public for s in accounts):
                raise PolicyViolation(f"refusing to sign attestations on chain {self.chain_id} with a development key: "
                                      "those keys are public and only ever used on the local sandbox")
        # Ascending by address: the order the contract wants the signatures in.
        self.signers: list[LocalAccount] = sorted({s.address.lower(): s for s in accounts}.values(),
                                                  key=lambda s: int(s.address, 16))

    @classmethod
    def from_deployment(cls, dep: DEP.FirewallDeployment, signers: Sequence[LocalAccount] | None = None,
                        rpc_url: str | None = None, **kwargs: Any) -> "Screener":
        """The screener of the demonstration set: both guarded twins, admins read from the chain."""
        url = rpc_url or dep.rpc_url
        w3 = Web3(Web3.HTTPProvider(url, request_kwargs={"timeout": 30}))
        guards = [GuardedContract.read(w3, g["address"], g["name"], privileged=DEMO_PRIVILEGED.get(g["name"], []),
                                       abi=A.abi(g["name"]), view_probes=DEMO_PROBES.get(g["name"]))
                  for g in dep.guards]
        return cls(url, guards, signers, **kwargs)

    # ------------------------------------------------------------------ public surface
    def screen(self, guard: str, sender: str, data: bytes | str, value: int | str = 0, *,
               client: str | None = None, attestation: Attestation | None = None) -> Decision:
        """Decide whether `sender` gets an attestation for calling `guard` with `data` and `value`.

        `sender` is the msg.sender of the guarded call: the user for a direct call, the router or
        smart account for a routed one. `data` is the call data exactly as the guard will receive
        it. A router that tags its calls with the user (`DemoRouter`) sends the call followed by
        the user's address as one 32-byte word, so for a routed withdrawal `data` is
        `router.withdrawCallData(user, amount)` (see `attestation.routed_call_data`): the
        attestation covers the hash of all of it, and the bare 36-byte call would be a different
        call. `client` is an optional second rate-limit key (for example the remote address) for a
        caller who has one. Raises ValueError for malformed input or an unknown guard and
        ScreenerOffline when switched off; everything else is a Decision.

        With `attestation` nothing is issued: the call is judged with that exact attestation, which
        someone else built (a quorum coordinator, see `firewall.quorum`), and an approval carries
        this screener's one signature over it in `signatures`. `attested_calldata` stays empty,
        because one co-signer's signature need not be a quorum. Whether the attestation is for this
        call and within bounds is the co-signer's check to make before it calls this.
        """
        if not self.enabled:
            raise ScreenerOffline("the screener is switched off: no attestation can be issued. Calls below the "
                                  "attestation threshold and the hold path do not need one.")
        started = time.monotonic()
        g = self._guard(guard)
        account = _address(sender, "sender")
        payload = _calldata(data)
        amount = _wei(value)
        selector = "0x" + payload[:4].hex()
        decision = Decision(id=f"scr-{uuid.uuid4().hex[:12]}", t=time.time(), guard=g.address, guard_name=g.name,
                            account=account, selector=selector, function=g.function_name(selector))
        keys = [f"account:{account.lower()}"] + ([f"client:{client}"] if client else [])
        refused = self._limiter.admit(keys)
        if refused:
            decision.reasons = [Reason(code="rate_limited", detail=refused)]
            return self._finish(decision, started, keys)
        try:
            self._evaluate(decision, g, account, payload, amount, attestation)
        except Exception as e:
            # Fail closed, and say so. Without a simulation there is nothing to base a signature on.
            # The caller is told the kind of failure only: the message of a connection error carries
            # the upstream URL, which for a hosted node includes its API key.
            log.warning("screening %s failed: %s: %s", decision.id, type(e).__name__, e)
            decision.decision = "decline"
            decision.attestation = decision.signatures = decision.attested_calldata = None
            decision.reasons = [Reason(code="simulation_unavailable",
                                       detail=f"The call could not be simulated ({type(e).__name__}). "
                                              "No attestation is issued without a simulation.")]
            decision.route = self._fallback_route(g, selector)
        return self._finish(decision, started, keys)

    def decisions(self, limit: int = 50) -> list[dict]:
        """The most recent decisions as JSON, newest first."""
        with self._log_lock:
            return [dict(d) for d in islice(self._log, max(0, int(limit)))]

    def status(self) -> dict:
        with self._log_lock:
            counts = dict(self._counts)
        return {"enabled": self.enabled, "rpc_url": self.rpc_url, "chain_id": self.chain_id,
                "signers": [s.address for s in self.signers],
                "guards": [{"address": g.address, "name": g.name, "trusted_admins": sorted(g.trusted_admins),
                            "privileged": list(g.privileged)} for g in self.guards.values()],
                "ttl_seconds": self.ttl_seconds, "block_window": self.block_window, "limits": dict(self.limits),
                "decisions": counts}

    # ------------------------------------------------------------------ the decision path
    def _guard(self, address: str) -> GuardedContract:
        g = self.guards.get(_address(address, "guard").lower())
        if g is None:
            raise ValueError(f"{address} is not a guarded contract this screener serves")
        return g

    def _upstream(self) -> Web3:
        w3 = getattr(self._local, "w3", None)
        if w3 is None:  # one connection per thread
            w3 = self._local.w3 = Web3(Web3.HTTPProvider(self.rpc_url, request_kwargs={"timeout": 30}))
        return w3

    @staticmethod
    def _fallback_route(g: GuardedContract, selector: str) -> str | None:
        # When the screener itself cannot help, the hold path is the way out for a value-moving
        # call. A privileged function has no hold path.
        return None if g.privileged_signature(selector) else "hold"

    def _chain_state(self, w3: Web3, g: GuardedContract) -> _ChainState:
        latest = w3.eth.get_block("latest")
        number, stamp = int(latest["number"]), int(latest["timestamp"])
        # Chain time, never this machine's clock. The latest block alone is not enough: on a chain
        # that has been quiet for longer than the ttl (a development node between two clicks) an
        # attestation dated from it would already be expired in the block that includes it. The
        # node's pending block carries the timestamp the next block gets.
        now = stamp
        try:
            now = max(stamp, int(w3.eth.get_block("pending")["timestamp"]))
        except Exception:
            pass
        guard = DEP.guard(w3, g.address)
        return _ChainState(block=number, latest_time=stamp, time=now,
                           config=DEP.config_dict(guard.functions.guardConfig().call(block_identifier=number)),
                           roles=DEP.roles_dict(guard.functions.guardRoles().call(block_identifier=number)))

    def _fresh_contract(self, w3: Web3, account: str, block: int) -> bool:
        """Whether `account` is a contract that did not exist `fresh_contract_blocks` blocks ago."""
        if not w3.eth.get_code(account, block_identifier=block):
            return False
        try:
            return not w3.eth.get_code(account, block_identifier=max(0, block - self.fresh_blocks - 1))
        except Exception:
            return True   # a node without that history: assume new rather than vouch for it

    def _evaluate(self, decision: Decision, g: GuardedContract, account: str, payload: bytes, amount: int,
                  attestation: Attestation | None = None) -> None:
        w3 = self._upstream()
        state = self._chain_state(w3, g)
        decision.simulation.block = state.block

        members = {a.lower() for a in state.roles["attesters"]}
        quorum = int(state.roles["attesterQuorum"])
        held = [s for s in self.signers if s.address.lower() in members]
        # A co-signer adds one signature to a quorum that is collected elsewhere.
        needed = quorum if attestation is None else 1
        if len(held) < needed:
            decision.reasons = [Reason(code="quorum_unavailable",
                                       detail=f"{g.name or g.address} needs {quorum} of its {len(members)} attesters "
                                              f"to sign and this screener holds {len(held)} of their keys.")]
            decision.route = self._fallback_route(g, decision.selector)
            return

        att = attestation or Attestation.for_call(
            account, g.address, payload, amount, nonce=self.nonces.next(g.address),
            deadline=state.time + self.ttl_seconds, max_block=state.block + self.block_window)
        signatures = sign(att, self.chain_id, held[:needed])   # no more signatures than needed: each costs gas
        calldata = encode_attested_call(att, signatures, payload)
        fresh = self._fresh_contract(w3, account, state.block)

        try:
            with self._slots:
                sim, outflow, consumed = self._simulate(g, account, calldata, amount, state)
        except _CallRejected as e:
            decision.reasons = [Reason(code="call_rejected",
                                       detail=f"The node refused the transaction before running it: {e}")]
            return
        decision.simulation = Simulation(
            ok=sim.ok, revert=_revert_json(sim.revert), gas_used=sim.gas_used, outflow_wei=str(outflow),
            block=sim.block,
            alerts=[AlertSummary(detector=a.detector, severity=a.severity.value, risk_score=a.risk_score, title=a.title,
                                 suspected_behavior=a.suspected_behavior) for a in sim.alerts])
        decision.reasons, decision.route = judge(
            g, account, decision.selector, sim, outflow=outflow, attest_threshold=int(state.config["attestThreshold"]),
            fresh=fresh, consumed=consumed, fresh_window=self.fresh_blocks)
        if not any(r.blocking for r in decision.reasons):
            decision.decision = "approve"
            decision.attestation = att.to_json()
            decision.signatures = "0x" + signatures.hex()
            decision.attested_calldata = "0x" + calldata.hex() if attestation is None else None

    def _simulate(self, g: GuardedContract, account: str, calldata: bytes, amount: int,
                  state: _ChainState) -> tuple[SimResult, int, bool]:
        """Run `attestedCall` from `account` on a private fork of block `state.block`.

        Returns the result, the outflow from the guard and whether the attestation was consumed.
        """
        watched = [g.watched] + [o.watched for o in self.guards.values() if o is not g]
        fork = self._start_fork(state.block)
        try:
            self.prepare_fork(fork, g, state)
            # Outflow is measured the way the contract measures it: `guardedAssets()` is the balance
            # its caps and thresholds count (ETH unless the contract overrides it), read on the fork
            # before and after. The fork mines one transaction per block, so the difference is
            # exactly what this call took out, net of anything it put in. A reverted call moved
            # nothing.
            before = _guarded_assets(fork.w3, g.address)
            if state.time > state.latest_time:
                try:   # run the call at the time it would really run, not at the last block's
                    fork.rpc("evm_setNextBlockTimestamp", [hex(state.time)])
                except ForkError:
                    pass
            sim = _send(fork, account, g.address, calldata, amount, watched, self.thresholds)
            if sim.block != state.block + 1:
                # The first transaction on a private fork lands in the block after the fork point.
                raise ForkError(f"the simulated call landed in block {sim.block}, not {state.block + 1}: "
                                "the fork was not private")
            outflow = max(0, before - _guarded_assets(fork.w3, g.address)) if sim.ok else 0
            consumed = any((log.get("address") or "").lower() == g.address.lower() and log.get("topics")
                           and _hex(log["topics"][0]) == _CONSUMED_TOPIC for log in sim.receipt.get("logs", []))
            return sim, outflow, consumed
        finally:
            fork.stop()

    def prepare_fork(self, fork: Fork, g: GuardedContract, state: _ChainState) -> None:
        """Called on the private fork before the call is simulated. Does nothing here. A subclass may
        adjust the throwaway copy: a co-signing node, which holds one key of a quorum, uses it to
        let its one signature carry the simulated call (`firewall.quorum`)."""

    def _start_fork(self, block: int) -> Fork:
        last: Exception | None = None
        for _ in range(2):   # a fork can lose the race for its port to another process; one more try is cheap
            fork = Fork(self.rpc_url, block=block)
            try:
                fork.start()
                if fork.proc is not None and fork.proc.poll() is None:
                    return fork
                last = ForkError("the fork exited right after starting")
            except ForkError as e:
                last = e
            fork.stop()
        raise last or ForkError("the fork did not start")

    def _finish(self, decision: Decision, started: float, keys: Sequence[str]) -> Decision:
        decision.latency_ms = int((time.monotonic() - started) * 1000)
        if not any(r.code in SERVICE_CODES for r in decision.reasons):
            self._limiter.record(keys, declined=not decision.approved)
        payload = decision.to_json()
        with self._log_lock:
            self._log.appendleft(payload)
            self._counts[decision.decision] += 1
            if self.log_path is not None:
                try:
                    self.log_path.parent.mkdir(parents=True, exist_ok=True)
                    with self.log_path.open("a") as fh:
                        fh.write(json.dumps(payload) + "\n")
                except OSError:
                    pass   # an audit file that cannot be written must not turn into a refused request
        events.emit("firewall.decision", decision=payload)
        return decision


# ------------------------------------------------------------------ helpers
def _send(fork: Fork, sender: str, to: str, data: bytes, value: int, watched: list[D.WatchedContract],
          thresholds: dict) -> SimResult:
    """One impersonated transaction on the fork, with a gas price of zero.

    `Fork.send` leaves the gas price to the node, and a forking Anvil still quotes 1 gwei, so a
    sender without ETH (a router, a smart account, an attack contract) is refused before it runs
    and a sender with ETH pays a fee the simulation should not charge. Until the shared helper
    sets the price itself, the screener sends through the fork's raw RPC and builds the same result.
    """
    request = {"from": sender, "to": to, "data": "0x" + data.hex(), "value": hex(value), "gas": hex(SIM_GAS),
               "gasPrice": "0x0"}
    response = fork.w3.provider.make_request("eth_sendTransaction", [request])
    if "error" in response:   # refused before it ran; a revert is a mined transaction, not an error here
        error = response["error"]
        raise _CallRejected(error.get("message", str(error)) if isinstance(error, dict) else str(error))
    tx_hash = response["result"]
    receipt = dict(fork.w3.eth.wait_for_transaction_receipt(tx_hash, timeout=30))
    trace = fork.trace(tx_hash)
    ok = int(receipt.get("status", 0)) == 1
    revert = None
    if not ok:
        revert = A.decode_error((trace or {}).get("output")) or {"name": "Revert", "signature": "", "args": {}}
    result = SimResult(ok=ok, tx_hash=tx_hash, block=int(receipt["blockNumber"]), gas_used=int(receipt["gasUsed"]),
                       receipt=receipt, trace=trace, revert=revert)
    result.alerts = fork.alerts(result.block, watched, thresholds)
    return result


def _hex(value: Any) -> str:
    return value.lower() if isinstance(value, str) else "0x" + bytes(value).hex()


def _guarded_assets(w3: Web3, address: str) -> int:
    try:
        raw = w3.eth.call({"to": address, "data": _GUARDED_ASSETS})
        if len(raw) == 32:
            return int.from_bytes(raw, "big")
    except Exception:
        pass
    return int(w3.eth.get_balance(address))


def _revert_json(revert: dict | None) -> dict | None:
    if revert is None:
        return None
    # Exactly these three keys: the decoder adds the raw bytes for an error it does not know.
    return {"name": revert.get("name", "Revert"), "signature": revert.get("signature", ""),
            "args": revert.get("args", {})}


def _address(value: Any, what: str) -> str:
    if not isinstance(value, str) or not Web3.is_address(value):
        raise ValueError(f"{what} is not a valid address: {value!r}")
    address = Web3.to_checksum_address(value)
    if int(address, 16) == 0:
        raise ValueError(f"{what} is the zero address")
    return address


def _calldata(data: Any) -> bytes:
    try:
        raw = to_bytes(data)
    except ValueError:
        raise ValueError("data must be the calldata of the guarded call, as bytes or a 0x hex string") from None
    if len(raw) < 4:
        raise ValueError("data must start with a 4-byte function selector")
    if len(raw) > MAX_CALLDATA_BYTES:
        raise ValueError(f"data is larger than {MAX_CALLDATA_BYTES} bytes")
    return raw


def _wei(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        raise ValueError("value must be an amount of wei: an integer, or a decimal or 0x hex string")
    try:
        amount = value if isinstance(value, int) else int(value, 16) if value.lower().startswith("0x") else int(value)
    except ValueError:
        raise ValueError(f"value is not a number: {value!r}") from None
    if not 0 <= amount < 2 ** 256:
        raise ValueError("value must be between 0 and 2**256 - 1")
    return amount
