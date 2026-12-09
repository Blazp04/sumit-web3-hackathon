"""The firewall drill: one scripted run that shows all five layers on a throwaway chain.

`run_drill` starts its own Anvil node, deploys the demonstration set (`deploy.deploy_demo`), builds
the screener, the verdict service and the guardian for it and plays a fixed sequence of real
transactions in six acts. Nothing is simulated or assumed: every step sends transactions to the
local chain and reports what the chain did. A step that does not behave as the story says is
reported as failed, with what happened instead; the result carries `expected`, `observed` and `ok`
for every step and one overall flag.

The drill stages the layers one after the other so each act shows its own layer: the guardian
starts watching at the beginning of act 5, and the services are polled by the drill itself (never
in background threads), so the events of a run are strictly ordered. In production all layers run
at once. The sixth act comes back to layer 2 with every service switched off, for the two rules of
the on-chain guard that the story does not run into by itself: an outflow cap, and the same-block
round trip ban. There the drill signs the attestations itself, with the attester's development
key, to show that a valid signature lifts neither.

Wording rule: the drill says what was blocked and what passed in this run. It never says the
contracts are secure.

The story is written for version 2 of the guard (`guardVersion()` is "2"). Three of its rules shape
the steps. The outflow caps are measured on the balance a one-hour window opened on, and count only
what an account takes out beyond what it put in during that window, so act 2 reads the guard's own
counter to show which withdrawal was counted. A verdict names its hold by number and by digest, and
an account can take its own pending hold back: the last two steps of act 4. And the mark a
cancelling verdict leaves on an account has no expiry, so the forced hold of act 4 is asked for two
days later.

Event contract (the web app renders the drill from these; keep the payloads stable)
-------------------------------------------------------------------------------------
Every amount is wei as a decimal string (`*_wei`); addresses are checksummed; `step` is a step id
such as "3.2". Events arrive in order, so anything between a `drill.step` and its `drill.result`
belongs to that step.

`drill.setup`        {label}
`firewall.started`   {chain_id, rpc, sandbox, contracts: [{name, address, kind, twin}], actors: {name: address},
                      guards: [{name, address, kind, scopes: [str]}], config: {GuardConfig field: value},
                      config_delay, signers: {attester, verdict_signer, guardian},
                      monitor_thresholds: {..}, layers: [{layer, name, where, fails}], acts: [{act, title, layer}]}
                     `twin` is "open", "guarded" or null. Large config values are decimal strings. The config
                     is the guard's own `GuardConfig`: with guard v2 it has `capCeiling` (0 for none) and no
                     `cancelMemory`.
`drill.act`          {act, title, layer, summary}
`drill.step`         {id, act, title, actor, expected}
`firewall.tx`        {step, label, actor, from, to, target, twin, protected, call, value_wei, status, error,
                      error_text, gas_used, fee_wei, tx_hash, block, created, legitimate,
                      balances: [{name, address, before_wei, after_wei, delta_wei}]}
                     `status` is "mined" or "reverted"; `error` is null or {name, signature, args};
                     `protected` is true for the guarded twin, false for the open one, null otherwise;
                     `created` is the address a deployment created, else null. `delta_wei` is signed and,
                     for the sender, leaves out the gas fee (`fee_wei`), so it is what the call itself moved.
                     Every transaction has a block to itself, except the pairs of act 6 that are put into
                     one block on purpose: those two share `block`, and their balances are those right
                     before and right after each of them, not those of the whole block.
`firewall.services`  {step, screener, verdicts, guardian, note}      which services are switched on
`firewall.clock`     {step, advanced_s, chain_time, reason}         the sandbox clock was moved forward
`drill.result`       {id, act, title, actor, expected, observed, ok, facts}
                     `facts` is a flat object of the numbers behind `observed` (see each step).
`firewall.finished`  {ok, stopped, steps_total, steps_passed, summary}
                     summary: {wording, exploits: [{id, title, kind, layer, stopped_by, blocked, note,
                                 open: {step, status, taken_wei, lost_wei},
                                 guarded: {step, status, error, error_text, taken_wei, lost_wei}}],
                               legitimate: {passed, total, calls: [{step, label, status}]},
                               gas: [{call, open_gas, guarded_gas, overhead_gas, overhead_pct, note}],
                               screener: {requests, approved, declined, latency_ms: {min, median, max},
                                          decisions: [{step, account, function, decision, route, codes, latency_ms}]},
                               holds: [{step, hold_id, account, amount_wei, forced, outcome}],
                               pause: {scope, duration_s, until, expired, second_refused, refused_with},
                               liveness: [{id, title, shown, steps, detail}], limits: [str]}
                     `liveness` lists what the contract enforced by itself in this run, whatever its
                     services did or signed; its ids are offline, one_veto, own_cancel, verdict_binding,
                     bounded_pause, window_cap, same_block.

Events of the services, unchanged, emitted while the drill polls them:
`firewall.decision` {decision}, `firewall.hold` {hold, tx, block}, `firewall.verdict` {verdict},
`firewall.release` {release}, `firewall.watch` {action}, `firewall.pause` {action}, and the monitor's
`monitor.alert` {alert} and `monitor.block` {number, txs, touched, alerts, severity}. Their shapes are
documented in `screener.py`, `verdicts.py`, `guardian.py` and `monitor/watcher.py`. Two things to
know when rendering them: the monitor hands an alert to the guardian before it emits it, so a
`firewall.watch` or `firewall.pause` arrives just before the `monitor.alert` that caused it; and a
transaction a service sent itself (approveHold, finalizeHold, cancelHold, guardianPause) is
reported by the drill as a `firewall.tx` right after the service's own event.

When the sandbox cannot be set up at all, `run_drill` raises and there is no `firewall.finished`;
the web app's session then ends with `firewall.failed` {error} (`server/firewall.py`).
"""

from __future__ import annotations

import json
import statistics
import threading
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from decimal import Decimal
from pathlib import Path
from typing import Any, Callable

from web3 import Web3
from web3.contract import Contract
from web3.logs import DISCARD

from breachzero import events
from breachzero.firewall import abi as A
from breachzero.firewall import deploy as D
from breachzero.firewall import keys as K
from breachzero.firewall.attestation import Attestation, NonceAllocator, encode_attested_call, sign
from breachzero.firewall.guardian import Guardian
from breachzero.firewall.screener import Decision, Screener, ScreenerOffline
from breachzero.firewall.verdicts import HOLD_STATUS, VerdictService, chain_now
from breachzero.sandbox.chain import SandboxChain

ETH = D.ETH
GAS = 3_000_000            # always explicit: the node then mines a reverting call and its revert can be read
ATTACK_GAS = 8_000_000

# Amounts of the story. Each is chosen so the step fails or passes for the one reason it shows.
STAKE = 20 * ETH                              # re-entrancy: large, so the drain is eleven calls deep and not 200
REBATE_STAKE, REBATE_ROUNDS = 20 * ETH, 100   # 1% per claim: 0.2 ETH, far below the attestation threshold
FLASH_AMOUNT, ATTACKER_TOKENS = 900 * ETH, 1_000 * ETH   # as in Lender.scenarios.t.sol: 1 ETH of collateral
SPLIT_CHUNK, SPLIT_COUNT = 2 * ETH, 6         # each call under 5 ETH, the transaction's total over it
REFILL = 200 * ETH
SMALL = 1 * ETH
ATTESTED = 6 * ETH                            # between the attestation (5) and the hold (25) threshold
HELD = 30 * ETH                               # at or above the hold threshold, under the transaction cap (40 ETH)
OFFLINE_HELD = 10 * ETH
OWN_HOLD = 8 * ETH                            # a hold its account takes back, and then asks for again
# Guard v1 forgot a cancellation after one day. In v2 the mark stays until the account's next hold
# uses it, so the drill lets twice that long pass before the account asks again.
STICKY_WAIT = 2 * 86_400
# Act 6. A withdrawal of this size uses an attestation (5 ETH or more), needs no hold (under 25 ETH)
# and is under the transaction and block caps, so the only limit a row of them can meet is the
# window cap.
CAP_CHUNK = 20 * ETH
ROUND_TRIP_IN = 6 * ETH                       # at or above the attestation threshold: arms the same-block rule
BURST = 49 * ETH // 10                        # just under the attestation threshold, three times
# The demo monitor alerts when 5% of a guard's balance leaves within its 25-block window. The
# monitor's stock 30% is tuned for one large exit; a drain split under the attestation threshold
# needs the lower line. The live demo deployment uses the same value (`server/firewall.py`).
DEMO_MONITOR_THRESHOLDS: dict[str, Any] = {"drain_pct": 5.0}

LAYERS = [
    {"layer": 1, "name": "Audit to guard spec", "where": "audit pipeline, before deployment",
     "fails": "nothing at runtime"},
    {"layer": 2, "name": "On-chain guard", "where": "inside the protected contract, in the same transaction",
     "fails": "no off-chain dependency"},
    {"layer": 3, "name": "Threshold attestation",
     "where": "the screener simulates the call on a fork and signs; the contract verifies in the same transaction",
     "fails": "closed at or above the attestation threshold; the hold path stays open"},
    {"layer": 4, "name": "Hold and verdict",
     "where": "the contract holds the amount; the verdict service answers in a later transaction",
     "fails": "delays, never confiscates: anyone can finalize after the delay"},
    {"layer": 5, "name": "Monitor and scoped pause",
     "where": "monitor and guardian off-chain; the pause is enforced by the contract",
     "fails": "a pause covers one scope, ends on its own and is rate-limited"},
]
ACTS = [
    {"act": 1, "layer": 2, "title": "The bug is still there, the guard stops it",
     "summary": "Four exploits run against the unprotected contract and then against its guarded twin, which has "
                "the same vulnerable code. No BreachZero service is involved."},
    {"act": 2, "layer": 2, "title": "Legitimate traffic is untouched",
     "summary": "Small deposits and withdrawals pass with no signature, directly and through a router contract. "
                "Gas is reported for the same call on both twins."},
    {"act": 3, "layer": 3, "title": "Large and privileged calls need an attestation",
     "summary": "At or above 5 ETH in one transaction, and for every administrative function, the contract wants "
                "an attestation. The screener simulates the call on a private fork and signs only a clean outcome."},
    {"act": 4, "layer": 4, "title": "Too large to leave at once: hold and verdict",
     "summary": "At or above 25 ETH an exit goes into a hold. The verdict service can release it early or cancel "
                "it once. With BreachZero switched off the hold still pays out after its delay. The account can "
                "take its own hold back, and a verdict only applies to the hold it was given for."},
    {"act": 5, "layer": 5, "title": "What one transaction cannot show: monitor and scoped pause",
     "summary": "Withdrawals that each pass every limit add up. The monitor sees the total and the guardian pauses "
                "one scope for a bounded time."},
    {"act": 6, "layer": 2, "title": "Speed limits that need nobody",
     "summary": "Every BreachZero service is switched off and the drill signs valid attestations itself. The "
                "contract still limits how fast value can leave: only so much in one outflow window, and nothing "
                "in the block in which the same account put in 5 ETH or more."},
]
WORDING = ("This run shows which of these exploit attempts were blocked and which legitimate calls passed, on a "
           "local test chain with demo contracts. It is not a statement that the contracts have no other defects.")
LIMITS = [
    "Local Anvil chain and demo contracts written for this drill; the vulnerable code is deliberately left in.",
    "The guard configuration was written by hand for the demo, not produced by an audit run.",
    "Gas numbers are single transactions on a fresh chain, first-use storage writes included; not a benchmark.",
    "The split withdrawal takes the attacker's own deposit: on the open twin it shows a missing limit, not a theft.",
    "The burst in act 5 is made of withdrawals the senders were entitled to. It shows how the pause works and "
    "what it is bounded by, and also what a false alarm costs: fifteen minutes of one scope.",
    "The guardian only watches during act 5: it starts there, and is switched off again for act 6, so that each "
    "act shows its own layer.",
    "In act 6 the drill signs the attestations itself with the attester's development key, and the accounts move "
    "their own deposits. The act shows what the caps and the same-block rule limit; nothing is stolen in it.",
]
# Said only of a run in which it was so: the script keeps every amount under the caps.
NO_CAP_REACHED = ("No step of this run reaches an outflow cap. The caps are in force throughout, but none of them "
                  "is what stops anything here.")

# What each contract of the run is, for the UI: (kind, twin).
_KINDS = {"OpenVault": ("vault", "open"), "GuardedVault": ("vault", "guarded"), "DemoRouter": ("router", "guarded"),
          "DemoRouterOpen": ("router", "open"), "OpenLender": ("lender", "open"), "GuardedLender": ("lender", "guarded"),
          "DemoToken": ("token", None), "SpotPool": ("pool", None), "MockPriceFeed": ("price feed (mock)", None),
          "FlashLender": ("flash lender", None)}
# Role of the deployment -> the name the drill uses for it.
_ACTORS = {"governance": "owner", "alice": "alice", "bob": "bob", "whale": "whale", "attacker": "attacker",
           "spare": "treasury", "routerOperator": "new treasury", "attester": "attester",
           "verdictSigner": "verdict signer", "guardian": "guardian"}


class _Stopped(Exception):
    """The caller set the stop event between two steps."""


def eth(wei: int | str) -> str:
    """An amount for a sentence: `29.85 ETH`."""
    text = f"{Decimal(int(wei)) / Decimal(ETH):.6f}".rstrip("0").rstrip(".")
    return f"{text or '0'} ETH"


def outcome(tx: "Tx") -> str:
    """What the chain did with a transaction, for a sentence: `was mined` or `reverted with X(...)`."""
    return "was mined" if tx.ok else f"reverted with {tx.payload['error_text']}"


# Call frames that carry ETH from one account to another. A DELEGATECALL or STATICCALL moves none.
_MOVES_VALUE = {"CALL", "CREATE", "CREATE2", "SELFDESTRUCT"}


def value_moves(frame: dict) -> list[tuple[str, str, int]]:
    """Every ETH transfer a traced transaction kept, as (from, to, wei) with lower-case addresses.

    `frame` is the top frame of a `callTracer` trace. A frame that reverted moved nothing, and
    neither did anything below it: its transfers were undone with it.
    """
    if not frame or frame.get("error"):
        return []
    moves: list[tuple[str, str, int]] = []
    wei = int(frame.get("value") or "0x0", 16)
    if wei and str(frame.get("type") or "CALL").upper() in _MOVES_VALUE and frame.get("from") and frame.get("to"):
        moves.append((frame["from"].lower(), frame["to"].lower(), wei))
    for child in frame.get("calls") or []:
        moves.extend(value_moves(child))
    return moves


def cap_note(counted: int) -> str:
    """What a withdrawal did to the guard's cap counters, for the note of a gas row. `counted` is
    how far the guard's own window counter moved: the caps count what an account takes out beyond
    what it put in during the same window."""
    if counted == 0:
        return ("covered by what the same account put in during this window, so nothing is counted against "
                "the caps and their counters are not written")
    return f"{eth(counted)} is counted against the block and window caps, whose counters are updated"


def forwarder_init(target: str) -> str:
    """Creation code of a 52-byte contract that forwards every call, with its value, to `target`,
    passes the result or the revert back, and accepts plain ETH.

    Act 4 needs "a contract somebody deployed a moment ago" that asks for a hold: to the vault it is
    the caller and so the account of the hold. None of the compiled demo contracts requests a hold,
    so this one is assembled by hand (the same bytes as in tests/test_firewall_verdicts.py).
    """
    runtime = ("36600557" "00" "5b" "365f5f37" "5f5f365f34" "73" + target[2:].lower()
               + "5af1" "3d5f5f3e" "603057" "3d5ffd" "5b" "3d5ff3")
    assert len(runtime) == 2 * 0x34
    return "0x" + "6034" "80" "6009" "5f" "39" "5f" "f3" + runtime


# ------------------------------------------------------------------ result
@dataclass
class StepResult:
    id: str
    act: int
    title: str
    actor: str
    expected: str
    observed: str = ""
    ok: bool = False
    facts: dict = field(default_factory=dict)
    txs: list[dict] = field(default_factory=list)     # the `firewall.tx` payloads of the step, in order

    def to_json(self) -> dict:
        return asdict(self)


@dataclass
class DrillResult:
    ok: bool
    steps: list[StepResult]
    summary: dict
    stopped: bool = False
    info: dict = field(default_factory=dict)          # the `firewall.started` payload

    def step(self, step_id: str) -> StepResult:
        return next(s for s in self.steps if s.id == step_id)

    def to_json(self) -> dict:
        return {"ok": self.ok, "stopped": self.stopped, "steps": [s.to_json() for s in self.steps],
                "summary": self.summary, "info": self.info}


@dataclass
class Tx:
    """One mined transaction as the drill reports it."""

    payload: dict

    @property
    def ok(self) -> bool:
        return self.payload["status"] == "mined"

    @property
    def error(self) -> str | None:
        return (self.payload["error"] or {}).get("name")

    @property
    def args(self) -> dict:
        return (self.payload["error"] or {}).get("args", {})

    @property
    def gas(self) -> int:
        return int(self.payload["gas_used"])

    @property
    def hash(self) -> str:
        return self.payload["tx_hash"]

    @property
    def block(self) -> int:
        return int(self.payload["block"])

    def _entry(self, address: str) -> dict:
        return next(b for b in self.payload["balances"] if b["address"].lower() == address.lower())

    def before(self, address: str) -> int:
        return int(self._entry(address)["before_wei"])

    def after(self, address: str) -> int:
        return int(self._entry(address)["after_wei"])

    def delta(self, address: str) -> int:
        return int(self._entry(address)["delta_wei"])


def _plain(value: Any) -> Any:
    """JSON-safe: amounts beyond JavaScript's integer range become decimal strings."""
    if isinstance(value, bool) or not isinstance(value, int):
        return value
    return value if abs(value) < 2 ** 53 else str(value)


# ------------------------------------------------------------------ the drill
class _Drill:
    def __init__(self, run_dir: Path, pace_s: float, stop: threading.Event,
                 on_ready: Callable[[dict], None] | None):
        self.run_dir = Path(run_dir)
        self.pace = max(0.0, float(pace_s))
        self.stop = stop
        self.on_ready = on_ready
        self.steps: list[StepResult] = []
        self.info: dict = {}
        self.stopped = False
        self._step_now: StepResult | None = None
        self._act_now = 0
        self.names: dict[str, str] = {}          # address (lower case) -> display name
        self.screenings: list[dict] = []
        self.gas_rows: list[dict] = []
        self.legit: list[dict] = []
        self.holds: list[dict] = []
        self.guardian: Guardian | None = None

    # ------------------------------------------------------------------ plumbing
    def name(self, address: str | None) -> str:
        return self.names.get((address or "").lower(), address or "")

    def _wait(self, share: float = 1.0) -> None:
        if self.pace:
            self.stop.wait(self.pace * share)

    def act(self, number: int) -> None:
        if self.stop.is_set():
            raise _Stopped()
        self._act_now = number
        events.emit("drill.act", **ACTS[number - 1])
        self._wait()

    def step(self, step_id: str, title: str, actor: str, expected: str):
        """Decorator that runs the step right away: the body returns `(ok, observed, facts)`.

        An exception in the body is the step's observation, not the end of the drill: the story
        goes on and the later steps report for themselves.
        """
        def run(body: Callable[[], tuple[bool, str, dict]]) -> None:
            if self.stop.is_set():
                raise _Stopped()
            step = StepResult(id=step_id, act=self._act_now, title=title, actor=actor, expected=expected)
            self._step_now = step
            events.emit("drill.step", id=step_id, act=step.act, title=title, actor=actor, expected=expected)
            try:
                ok, observed, facts = body()
            except _Stopped:
                raise
            except Exception as e:
                ok, observed = False, f"The step could not be completed: {type(e).__name__}: {e}"
                facts = {"exception": type(e).__name__}
            step.ok, step.observed, step.facts = bool(ok), observed, facts
            self.steps.append(step)
            events.emit("drill.result", id=step_id, act=step.act, title=title, actor=actor, expected=expected,
                        observed=observed, ok=step.ok, facts=facts)
            self._step_now = None
            self._wait()
        return run

    def _trace(self, tx_hash: str) -> dict:
        res = self.w3.provider.make_request("debug_traceTransaction", [tx_hash, {"tracer": "callTracer"}])
        return res.get("result") or {}

    def report(self, label: str, tx_hash: Any, *, twin: str | None = None, call: str | None = None,
               watch: tuple[str, ...] | list[str] = (), legit: bool = False, actor: str | None = None) -> Tx:
        """Describe one mined transaction, whoever sent it, and emit it as `firewall.tx`.

        Anvil mines one transaction per block here, so the balances before and after the transaction
        are the balances at the previous block and at its own. A node only knows balances at block
        boundaries, so when a step puts several transactions into one block (`in_one_block`), the
        balances in between are worked out: the previous block's, plus what the earlier
        transactions of the block moved, plus what this one moved.
        """
        w3 = self.w3
        tx_hash = tx_hash if isinstance(tx_hash, str) else Web3.to_hex(tx_hash)
        receipt = dict(w3.eth.wait_for_transaction_receipt(tx_hash, timeout=60))
        block, sender, to = int(receipt["blockNumber"]), receipt["from"], receipt.get("to")
        created = receipt.get("contractAddress")
        mined = int(receipt["status"]) == 1
        error = None
        if not mined:
            error = A.decode_error(self._trace(tx_hash).get("output")) or {"name": "Revert", "signature": "", "args": {}}
            error = {"name": error["name"], "signature": error.get("signature", ""), "args": error.get("args", {})}
        fee = int(receipt["gasUsed"]) * int(receipt.get("effectiveGasPrice") or 0)
        value = int(w3.eth.get_transaction(tx_hash)["value"])
        in_block = [Web3.to_hex(h).lower() for h in w3.eth.get_block(block)["transactions"]]
        alone = len(in_block) == 1
        if not alone:
            earlier = [self._moved(h) for h in in_block[:in_block.index(tx_hash.lower())]]
            own = self._moved(tx_hash)
        balances = []
        for address in dict.fromkeys(a for a in (sender, to or created, *watch) if a):
            before = int(w3.eth.get_balance(address, block_identifier=block - 1))
            if alone:
                after = int(w3.eth.get_balance(address, block_identifier=block))
            else:
                before += sum(moved.get(address.lower(), 0) for moved in earlier)
                after = before + own.get(address.lower(), 0)
            delta = after - before + (fee if address.lower() == sender.lower() else 0)
            balances.append({"name": self.name(address), "address": address, "before_wei": str(before),
                             "after_wei": str(after), "delta_wei": str(delta)})
        step = self._step_now
        payload = {"step": step.id if step else None, "label": label, "actor": actor or self.name(sender),
                   "from": sender, "to": to, "target": self.name(to or created), "twin": twin,
                   "protected": None if twin is None else twin == "guarded", "call": call, "value_wei": str(value),
                   "status": "mined" if mined else "reverted", "error": error,
                   "error_text": None if mined else A.describe_error(error), "gas_used": int(receipt["gasUsed"]),
                   "fee_wei": str(fee), "tx_hash": tx_hash, "block": block, "created": created, "legitimate": legit,
                   "balances": balances}
        if step is not None:
            step.txs.append(payload)
        if legit:
            self.legit.append({"step": payload["step"], "label": label, "status": payload["status"]})
        events.emit("firewall.tx", **payload)
        self._wait(0.25)
        return Tx(payload)

    def _moved(self, tx_hash: str) -> dict[str, int]:
        """What one mined transaction did to ETH balances, by lower-case address: the transfers it
        kept (none when it reverted) and the gas fee its sender paid."""
        receipt = self.w3.eth.get_transaction_receipt(tx_hash)
        moved: dict[str, int] = defaultdict(int)
        moved[receipt["from"].lower()] -= int(receipt["gasUsed"]) * int(receipt.get("effectiveGasPrice") or 0)
        if int(receipt["status"]) == 1:
            for source, target, wei in value_moves(self._trace(tx_hash)):
                moved[source] -= wei
                moved[target] += wei
        return moved

    def in_one_block(self, sender: str, calls: list[tuple[str, str, int]], gas: int = GAS) -> list[str]:
        """Send several transactions of one sender, `(to, data, value)` each, so that they are mined
        together in ONE block, in this order. Returns their hashes; describe each with `report`.

        The sandbox mines every transaction at once. That is paused only while these are queued,
        and switched back on whatever happens, so a failure here cannot leave the chain standing
        still for the steps that follow.
        """
        w3 = self.w3
        nonce = w3.eth.get_transaction_count(sender)
        w3.provider.make_request("evm_setAutomine", [False])
        try:
            hashes = [Web3.to_hex(w3.eth.send_transaction(
                {"from": sender, "to": Web3.to_checksum_address(to), "data": data, "value": int(value), "gas": gas,
                 "nonce": nonce + i})) for i, (to, data, value) in enumerate(calls)]
            w3.provider.make_request("evm_mine", [])
        finally:
            w3.provider.make_request("evm_setAutomine", [True])
        return hashes

    def tx(self, label: str, sender: str, to: str, data: str = "0x", value: int = 0, *, gas: int = GAS,
           **kw: Any) -> Tx:
        tx_hash = self.w3.eth.send_transaction({"from": sender, "to": Web3.to_checksum_address(to), "data": data,
                                                "value": int(value), "gas": gas})
        return self.report(label, tx_hash, **kw)

    def deploy(self, artifact: str, sender: str, *args: Any, alias: str, twin: str | None = None) -> Contract:
        factory = self.w3.eth.contract(abi=A.abi(artifact), bytecode=A.bytecode(artifact))
        tx_hash = factory.constructor(*args).transact({"from": sender})
        address = self.w3.eth.wait_for_transaction_receipt(tx_hash, timeout=60)["contractAddress"]
        self.names[address.lower()] = alias
        tx = self.report(f"deploy {artifact}", tx_hash, twin=twin, call=f"new {artifact}(...)")
        if not tx.ok:
            raise RuntimeError(f"deploying {artifact} failed")
        return self.w3.eth.contract(address=address, abi=A.abi(artifact))

    def screen(self, guard: str, sender: str, data: str, value: int = 0) -> Decision:
        """Ask the screener, and keep what it answered for the summary."""
        decision = self.screener.screen(guard, sender, data, value)
        self.screenings.append({"step": self._step_now.id if self._step_now else None, "account": self.name(sender),
                                "function": decision.function, "decision": decision.decision, "route": decision.route,
                                "codes": [r.code for r in decision.reasons], "latency_ms": decision.latency_ms})
        self._wait(0.25)
        return decision

    def warp(self, seconds: int, reason: str) -> None:
        D.warp(self.w3, seconds)
        events.emit("firewall.clock", step=self._step_now.id if self._step_now else None, advanced_s=int(seconds),
                    chain_time=chain_now(self.w3), reason=reason)

    def services(self, note: str) -> None:
        events.emit("firewall.services", step=self._step_now.id if self._step_now else None,
                    screener=bool(self.screener.enabled), verdicts=bool(self.verdicts.enabled),
                    guardian=bool(self.guardian is not None and self.guardian.enabled), note=note)

    def gas_row(self, call: str, open_gas: int, guarded_gas: int, note: str = "") -> None:
        extra = guarded_gas - open_gas
        self.gas_rows.append({"call": call, "open_gas": open_gas, "guarded_gas": guarded_gas, "overhead_gas": extra,
                              "overhead_pct": round(extra / open_gas * 100, 1) if open_gas else None, "note": note})

    def hold(self, hold_id: int) -> dict:
        account, amount, requested_at, release_at, scope, status, forced, approved = \
            self.guard.functions.getHold(hold_id).call()
        return {"account": account, "amount": int(amount), "requested_at": int(requested_at),
                "release_at": int(release_at), "scope": A.scope_name(scope), "status": HOLD_STATUS[int(status)],
                "forced": bool(forced), "approved": bool(approved)}

    def hold_id(self, tx: Tx) -> int:
        receipt = self.w3.eth.get_transaction_receipt(tx.hash)
        [log] = self.guard.events.HoldRequested().process_receipt(receipt, errors=DISCARD)
        return int(log["args"]["id"])

    def counted(self) -> int:
        """What the guarded vault has counted against its window cap in the open window, as the
        contract reports it (`capUsage`). Outflow an account's own deposit of the window covers is
        not in it."""
        return int(self.guard.functions.capUsage().call()[2][0])

    def digest(self, hold_id: int) -> bytes:
        """`holdDigest(id)`: what a verdict has to carry besides the number of the hold."""
        return bytes(self.guard.functions.holdDigest(hold_id).call())

    # ------------------------------------------------------------------ setup
    def setup(self, chain: SandboxChain) -> None:
        self.w3 = w3 = Web3(Web3.HTTPProvider(chain.url, request_kwargs={"timeout": 60}))
        self.dep = dep = D.deploy_demo(w3, chain.url)
        roles = dep.roles
        self.owner, self.alice, self.bob, self.whale = roles["governance"], roles["alice"], roles["bob"], roles["whale"]
        self.attacker, self.treasury, self.new_treasury = roles["attacker"], roles["spare"], roles["routerOperator"]
        self.open_vault = D.contract(w3, "OpenVault", dep.contracts["OpenVault"])
        self.vault = D.contract(w3, "GuardedVault", dep.contracts["GuardedVault"])
        self.guard = D.guard(w3, self.vault.address)
        self.router = D.contract(w3, "DemoRouter", dep.contracts["DemoRouter"])
        self.open_lender = D.contract(w3, "OpenLender", dep.contracts["OpenLender"])
        self.lender = D.contract(w3, "GuardedLender", dep.contracts["GuardedLender"])
        self.token = D.contract(w3, "DemoToken", dep.contracts["DemoToken"])
        # The deployment has a router for the guarded vault only. The open twin gets the same one,
        # so a routed call can be compared like for like.
        factory = w3.eth.contract(abi=A.abi("DemoRouter"), bytecode=A.bytecode("DemoRouter"))
        receipt = w3.eth.wait_for_transaction_receipt(
            factory.constructor(self.open_vault.address).transact({"from": self.owner}))
        self.open_router = w3.eth.contract(address=receipt["contractAddress"], abi=A.abi("DemoRouter"))
        contracts = {**dep.contracts, "DemoRouterOpen": self.open_router.address}

        for role, address in roles.items():
            self.names[address.lower()] = _ACTORS.get(role, role)
        for name, address in contracts.items():
            self.names[address.lower()] = name

        self.screener = Screener.from_deployment(dep, log_path=self.run_dir / "decisions.jsonl")
        self.verdicts = VerdictService.from_deployment(dep)
        guard_roles = D.roles_dict(self.guard.functions.guardRoles().call())
        self.info = {
            "chain_id": dep.chain_id, "rpc": "local sandbox (anvil)", "sandbox": True,
            "contracts": [{"name": n, "address": a, "kind": _KINDS.get(n, (n, None))[0],
                           "twin": _KINDS.get(n, (n, None))[1]} for n, a in contracts.items()],
            "actors": {_ACTORS[r]: roles[r] for r in ("governance", "alice", "bob", "whale", "attacker", "spare",
                                                      "routerOperator")},
            "guards": [{"name": g["name"], "address": g["address"], "kind": g["kind"],
                        "scopes": [A.scope_name(s) for s in
                                   D.guard(w3, g["address"]).functions.guardScopes().call()]} for g in dep.guards],
            "config": {k: _plain(v) for k, v in dep.config.items()}, "config_delay": dep.config_delay,
            "signers": {"attester": list(guard_roles["attesters"]), "verdict_signer": guard_roles["verdictSigner"],
                        "guardian": guard_roles["guardian"]},
            "monitor_thresholds": dict(DEMO_MONITOR_THRESHOLDS), "layers": LAYERS,
            "acts": [{"act": a["act"], "title": a["title"], "layer": a["layer"]} for a in ACTS],
        }
        events.emit("firewall.started", **self.info)
        if self.on_ready:
            self.on_ready(self.info)
        self._wait()

    # ------------------------------------------------------------------ act 1: the on-chain guard
    def _exploit_facts(self, tx: Tx, target: str, entitled: int = 0, **extra: Any) -> dict:
        before, after = tx.before(target), tx.after(target)
        taken = max(0, before - after)
        return {"status": tx.payload["status"], "error": tx.error, "error_text": tx.payload["error_text"],
                "target_before_wei": str(before), "target_after_wei": str(after), "taken_wei": str(taken),
                "lost_wei": str(max(0, taken - entitled)), "gas_used": tx.gas, **{k: _plain(v) for k, v in extra.items()}}

    def act1(self) -> None:
        self.act(1)
        w3, attacker = self.w3, self.attacker
        threshold = int(self.dep.config["attestThreshold"])

        @self.step("1.1", "Reentrancy drain on the open vault", "attacker",
                   f"The attack contract deposits {eth(STAKE)}, withdraws it and calls withdraw again from inside "
                   "the payout. The open vault pays every time and loses the other members' deposits.")
        def _():
            v = self.open_vault
            c = self.deploy("ReentrancyAttacker", attacker, v.address, alias="ReentrancyAttacker (open)", twin="open")
            self.tx(f"deposit a {eth(STAKE)} stake", attacker, c.address, c.encode_abi("prime"), STAKE, twin="open",
                    call="prime()", watch=[v.address])
            tx = self.tx("attack", attacker, c.address, c.encode_abi("attack"), gas=ATTACK_GAS, twin="open",
                         call="attack()", watch=[v.address, self.treasury])
            facts = self._exploit_facts(tx, v.address, entitled=STAKE, payouts=c.functions.reentries().call() + 1,
                                        attacker_gain_wei=str(tx.delta(c.address)))
            ok = tx.ok and int(facts["lost_wei"]) > 0
            return ok, (f"The attack was mined. The open vault went from {eth(facts['target_before_wei'])} to "
                        f"{eth(facts['target_after_wei'])}: the stake was paid out {facts['payouts']} times and "
                        f"{eth(facts['lost_wei'])} of other members' deposits are gone."
                        if tx.ok else f"The attack reverted with {tx.payload['error_text']}."), facts

        @self.step("1.2", "Reentrancy drain on the guarded vault", "attacker",
                   "The same attack reverts with GuardReentrancy and the vault's balance does not change.")
        def _():
            v = self.vault
            c = self.deploy("ReentrancyAttacker", attacker, v.address, alias="ReentrancyAttacker (guarded)",
                            twin="guarded")
            self.reentrant = c
            self.tx(f"deposit a {eth(STAKE)} stake", attacker, c.address, c.encode_abi("prime"), STAKE, twin="guarded",
                    call="prime()", watch=[v.address])
            # The guard refuses an exit in the block of a deposit of 5 ETH or more (the attestation
            # threshold). The attack must fail for its own reason, so it goes into a later block.
            D.mine(w3)
            tx = self.tx("attack", attacker, c.address, c.encode_abi("attack"), gas=ATTACK_GAS, twin="guarded",
                         call="attack()", watch=[v.address])
            facts = self._exploit_facts(tx, v.address, expected_error="GuardReentrancy")
            ok = not tx.ok and tx.error == "GuardReentrancy" and facts["taken_wei"] == "0"
            return ok, (f"The attack reverted with {tx.payload['error_text']}. The vault still holds "
                        f"{eth(facts['target_after_wei'])}, the attacker's own stake included."
                        if not tx.ok else f"The attack was mined and took {eth(facts['taken_wei'])}."), facts

        @self.step("1.3", "Housekeeping: the open vault is refilled", "whale",
                   f"The whale deposits {eth(REFILL)} into the emptied open vault so the next exploits have "
                   "something to take. Test-bench housekeeping, not part of the story.")
        def _():
            v = self.open_vault
            tx = self.tx(f"deposit {eth(REFILL)}", self.whale, v.address, v.encode_abi("deposit"), REFILL, twin="open",
                         call="deposit()")
            balance = w3.eth.get_balance(v.address)
            return tx.ok and balance >= REFILL, f"The open vault holds {eth(balance)} again.", \
                {"status": tx.payload["status"], "open_vault_wei": str(balance)}

        @self.step("1.4", "Rebate drain on the open vault", "attacker",
                   f"The drainer deposits {eth(REBATE_STAKE)} and claims the 1% loyalty rebate {REBATE_ROUNDS} times "
                   "in one transaction. Nothing books the payments, so they come out of the other members' money.")
        def _():
            v = self.open_vault
            c = self.deploy("RebateDrainer", attacker, v.address, alias="RebateDrainer (open)", twin="open")
            self.tx(f"deposit {eth(REBATE_STAKE)}", attacker, c.address, c.encode_abi("prime"), REBATE_STAKE,
                    twin="open", call="prime()", watch=[v.address])
            tx = self.tx(f"claim the rebate {REBATE_ROUNDS} times", attacker, c.address,
                         c.encode_abi("drain", [REBATE_ROUNDS]), gas=ATTACK_GAS, twin="open",
                         call=f"drain({REBATE_ROUNDS})", watch=[v.address])
            owed = v.functions.totalDeposits().call()
            facts = self._exploit_facts(tx, v.address, shortfall_wei=str(max(0, owed - tx.after(v.address))),
                                        drainer_deposit_wei=str(v.functions.balanceOf(c.address).call()))
            ok = tx.ok and int(facts["lost_wei"]) > 0
            return ok, (f"The claims were mined and took {eth(facts['lost_wei'])}. The drainer still has its "
                        f"{eth(facts['drainer_deposit_wei'])} deposit, and the vault now owes "
                        f"{eth(facts['shortfall_wei'])} more than it holds."
                        if tx.ok else f"The claims reverted with {tx.payload['error_text']}."), facts

        @self.step("1.5", "Rebate drain on the guarded vault", "attacker",
                   "The first claim would leave the vault with less ETH than it owes, so the transaction reverts "
                   "with InvariantViolated(\"solvency\") and the balance does not change.")
        def _():
            v = self.vault
            c = self.deploy("RebateDrainer", attacker, v.address, alias="RebateDrainer (guarded)", twin="guarded")
            self.tx(f"deposit {eth(REBATE_STAKE)}", attacker, c.address, c.encode_abi("prime"), REBATE_STAKE,
                    twin="guarded", call="prime()", watch=[v.address])
            D.mine(w3)
            tx = self.tx(f"claim the rebate {REBATE_ROUNDS} times", attacker, c.address,
                         c.encode_abi("drain", [REBATE_ROUNDS]), gas=ATTACK_GAS, twin="guarded",
                         call=f"drain({REBATE_ROUNDS})", watch=[v.address])
            facts = self._exploit_facts(tx, v.address, expected_error="InvariantViolated",
                                        invariant=tx.args.get("id"))
            ok = (not tx.ok and tx.error == "InvariantViolated" and tx.args.get("id") == "solvency"
                  and facts["taken_wei"] == "0")
            return ok, (f"The claims reverted with {tx.payload['error_text']}. The vault still holds "
                        f"{eth(facts['target_after_wei'])}."
                        if not tx.ok else f"The claims were mined and took {eth(facts['taken_wei'])}."), facts

        def price_attack(lender: Contract, twin: str) -> tuple[Tx, Contract]:
            alias = f"PriceManipulationAttacker ({twin})"
            c = self.deploy("PriceManipulationAttacker", attacker, lender.address, self.dep.contracts["SpotPool"],
                            self.dep.contracts["FlashLender"], alias=alias, twin=twin)
            self.tx("mint 1,000 demo tokens as collateral (worth 1 ETH)", attacker, self.token.address,
                    self.token.encode_abi("mint", [c.address, ATTACKER_TOKENS]), twin=twin,
                    call="mint(attack contract, 1000 tokens)")
            tx = self.tx(f"attack with a {eth(FLASH_AMOUNT)} flash loan", attacker, c.address,
                         c.encode_abi("attack", [FLASH_AMOUNT]), gas=ATTACK_GAS, twin=twin,
                         call=f"attack({eth(FLASH_AMOUNT)})",
                         watch=[lender.address, self.dep.contracts["FlashLender"], self.dep.contracts["SpotPool"]])
            return tx, c

        fair = ATTACKER_TOKENS * D.FAIR_PRICE // ETH   # what the collateral is worth at the feed price

        @self.step("1.6", "Flash-loan price manipulation on the open lender", "attacker",
                   f"With a {eth(FLASH_AMOUNT)} flash loan the attacker pumps the pool's spot price about a hundredfold, "
                   "borrows against 1 ETH of collateral at that price, sells back and repays the flash loan. "
                   "The open lender is left with a debt nobody will repay.")
        def _():
            tx, c = price_attack(self.open_lender, "open")
            debt = self.open_lender.functions.debtOf(c.address).call()
            facts = self._exploit_facts(tx, self.open_lender.address, entitled=fair, borrowed_wei=str(debt),
                                        collateral_fair_value_wei=str(fair), attacker_gain_wei=str(tx.delta(c.address)))
            ok = tx.ok and int(facts["lost_wei"]) > 0
            return ok, (f"The attack was mined. The open lender paid out {eth(facts['taken_wei'])} against collateral "
                        f"worth {eth(fair)}; the attack contract kept {eth(facts['attacker_gain_wei'])} after "
                        "repaying the flash loan." if tx.ok
                        else f"The attack reverted with {tx.payload['error_text']}."), facts

        @self.step("1.7", "Flash-loan price manipulation on the guarded lender", "attacker",
                   "Before the lender prices anything, the guard compares the pool's spot price with the price feed. "
                   "They are far apart, so the transaction reverts with OracleDeviation and nothing is lent.")
        def _():
            tx, c = price_attack(self.lender, "guarded")
            facts = self._exploit_facts(tx, self.lender.address, expected_error="OracleDeviation",
                                        spot_wei=str(tx.args.get("spot", "")), feed_wei=str(tx.args.get("feed", "")),
                                        max_deviation_bps=tx.args.get("maxDeviationBps"),
                                        debt_wei=str(self.lender.functions.debtOf(c.address).call()))
            ok = not tx.ok and tx.error == "OracleDeviation" and facts["taken_wei"] == "0"
            times = int(tx.args["spot"]) // int(tx.args["feed"]) if tx.error == "OracleDeviation" else 0
            return ok, (f"The attack reverted with OracleDeviation: the spot price was {times} times the feed price, "
                        f"the limit is {tx.args.get('maxDeviationBps')} basis points. The lender still holds "
                        f"{eth(facts['target_after_wei'])}." if tx.error == "OracleDeviation"
                        else f"Not as expected: {tx.payload['status']} {tx.payload['error_text'] or ''}".strip()), facts

        total = SPLIT_CHUNK * SPLIT_COUNT

        def split(vault: Contract, twin: str) -> tuple[Tx, Contract]:
            c = self.deploy("SplitWithdrawer", attacker, vault.address, alias=f"SplitWithdrawer ({twin})", twin=twin)
            self.tx(f"deposit {eth(total)}", attacker, c.address, c.encode_abi("prime"), total, twin=twin,
                    call="prime()", watch=[vault.address])
            D.mine(w3)
            tx = self.tx(f"withdraw {eth(SPLIT_CHUNK)} {SPLIT_COUNT} times in one transaction", attacker, c.address,
                         c.encode_abi("run", [SPLIT_CHUNK, SPLIT_COUNT]), gas=ATTACK_GAS, twin=twin,
                         call=f"run({eth(SPLIT_CHUNK)}, {SPLIT_COUNT})", watch=[vault.address])
            return tx, c

        @self.step("1.8", "Split withdrawal on the open vault", "attacker",
                   f"{SPLIT_COUNT} withdrawals of {eth(SPLIT_CHUNK)} leave in one transaction. The open vault has no "
                   "size limit, so nothing looks at the total. It is the attacker's own deposit: this pair shows a "
                   "limit being evaded, not a theft.")
        def _():
            tx, _c = split(self.open_vault, "open")
            facts = self._exploit_facts(tx, self.open_vault.address, entitled=total)
            ok = tx.ok and int(facts["taken_wei"]) == total
            return ok, (f"The transaction was mined: {eth(facts['taken_wei'])} left the open vault in one transaction "
                        "with no check on the total." if tx.ok
                        else f"The transaction reverted with {tx.payload['error_text']}."), facts

        @self.step("1.9", "Split withdrawal on the guarded vault", "attacker",
                   f"The guard adds up what leaves in one transaction. When the total reaches the {eth(threshold)} "
                   "attestation threshold the call reverts with AttestationRequired, as one large withdrawal would.")
        def _():
            tx, c = split(self.vault, "guarded")
            self.splitter = c
            calls = [f for f in self._trace(tx.hash).get("calls") or []
                     if (f.get("to") or "").lower() == self.vault.address.lower()]
            facts = self._exploit_facts(tx, self.vault.address, expected_error="AttestationRequired",
                                        calls_made=len(calls), calls_planned=SPLIT_COUNT,
                                        total_at_revert_wei=str(len(calls) * SPLIT_CHUNK))
            ok = (not tx.ok and tx.error == "AttestationRequired" and facts["taken_wei"] == "0"
                  and (len(calls) - 1) * SPLIT_CHUNK < threshold <= len(calls) * SPLIT_CHUNK)
            return ok, (f"The transaction reverted with AttestationRequired on call {len(calls)} of {SPLIT_COUNT}, when "
                        f"its total reached {eth(len(calls) * SPLIT_CHUNK)}. The vault still holds "
                        f"{eth(facts['target_after_wei'])}." if tx.error == "AttestationRequired"
                        else f"Not as expected: {tx.payload['status']} {tx.payload['error_text'] or ''}".strip()), facts

    # ------------------------------------------------------------------ act 2: legitimate traffic
    def _pair(self, label: str, sender: str, open_to: Contract, guarded_to: Contract, data: str, value: int,
              call: str, watch_open: list[str], watch_guarded: list[str]) -> tuple[Tx, Tx]:
        """The same call on the open twin and on the guarded twin."""
        a = self.tx(f"{label} (open twin)", sender, open_to.address, data, value, twin="open", call=call,
                    watch=watch_open)
        b = self.tx(f"{label} (guarded twin)", sender, guarded_to.address, data, value, twin="guarded", call=call,
                    watch=watch_guarded, legit=True)
        return a, b

    def act2(self) -> None:
        self.act(2)
        fee = SMALL * 50 // 10_000   # the vault's 0.5% withdrawal fee

        @self.step("2.1", "A member deposits 1 ETH", "alice",
                   "The deposit is mined on both twins. No signature and no BreachZero service is involved.")
        def _():
            a, b = self._pair(f"deposit {eth(SMALL)}", self.alice, self.open_vault, self.vault,
                              self.vault.encode_abi("deposit"), SMALL, "deposit()", [], [])
            self.gas_row("deposit 1 ETH", a.gas, b.gas, "the guard records the deposit as the member's inflow of "
                                                         "this window")
            return a.ok and b.ok, (f"On the open twin the deposit {outcome(a)}, on the guarded twin it {outcome(b)}. "
                                   f"Gas: {a.gas} open, {b.gas} guarded."), \
                {"open_status": a.payload["status"], "guarded_status": b.payload["status"], "open_gas": a.gas,
                 "guarded_gas": b.gas}

        @self.step("2.2", "The member withdraws 1 ETH, with no signature", "alice",
                   "1 ETH is under the attestation threshold, so the guarded vault pays it like the open one: "
                   "0.995 ETH to the member and the 0.5% fee to the treasury. It is the ETH the member put in a "
                   "moment ago, in the same outflow window, so the guard counts none of it against its caps.")
        def _():
            before = self.counted()
            a, b = self._pair(f"withdraw {eth(SMALL)}", self.alice, self.open_vault, self.vault,
                              self.vault.encode_abi("withdraw", [SMALL]), 0, "withdraw(1 ETH)", [self.treasury],
                              [self.treasury])
            counted = self.counted() - before
            self.gas_row("withdraw 1 ETH", a.gas, b.gas, cap_note(counted))
            received = b.delta(self.alice)
            ok = a.ok and b.ok and received == SMALL - fee and counted == 0
            return ok, (f"On the open twin the withdrawal {outcome(a)}, on the guarded twin it {outcome(b)} and the "
                        f"member received {eth(received)}. The guard counted {eth(counted)} of it against its caps. "
                        f"Gas: {a.gas} open, {b.gas} guarded."), \
                {"open_status": a.payload["status"], "guarded_status": b.payload["status"],
                 "received_wei": str(received), "counted_wei": str(counted), "open_gas": a.gas, "guarded_gas": b.gas}

        @self.step("2.3", "Another member deposits 1 ETH through a router contract", "bob",
                   "The router is the vault's caller. The deposit is mined on both twins: a guarded contract can "
                   "still be called by other contracts.")
        def _():
            data = self.router.encode_abi("deposit")
            a = self.tx("deposit 1 ETH through the router (open twin)", self.bob, self.open_router.address, data, SMALL,
                        twin="open", call="router.deposit()", watch=[self.open_vault.address])
            b = self.tx("deposit 1 ETH through the router (guarded twin)", self.bob, self.router.address, data, SMALL,
                        twin="guarded", call="router.deposit()", watch=[self.vault.address], legit=True)
            self.gas_row("deposit 1 ETH through a router", a.gas, b.gas,
                         "the router's first deposit: the guard writes the router's inflow record for the first time")
            credited = self.vault.functions.balanceOf(self.router.address).call()
            ok = a.ok and b.ok and credited == SMALL
            return ok, (f"On the open twin the routed deposit {outcome(a)}, on the guarded twin it {outcome(b)}. The "
                        f"guarded vault credits the router with {eth(credited)}. Gas: {a.gas} open, {b.gas} guarded."), \
                {"open_status": a.payload["status"], "guarded_status": b.payload["status"],
                 "router_balance_wei": str(credited), "open_gas": a.gas, "guarded_gas": b.gas}

        @self.step("2.4", "And withdraws it through the router", "bob",
                   "The routed withdrawal is mined on both twins with no signature and the router passes on what "
                   "the vault paid: 0.995 ETH.")
        def _():
            data = self.router.encode_abi("withdraw", [SMALL])
            before = self.counted()
            a = self.tx("withdraw 1 ETH through the router (open twin)", self.bob, self.open_router.address, data,
                        twin="open", call="router.withdraw(1 ETH)", watch=[self.open_vault.address])
            b = self.tx("withdraw 1 ETH through the router (guarded twin)", self.bob, self.router.address, data,
                        twin="guarded", call="router.withdraw(1 ETH)", watch=[self.vault.address], legit=True)
            counted = self.counted() - before
            # To the guard the router is one account, whoever it acts for: its deposit of 2.3 covers this.
            self.gas_row("withdraw 1 ETH through a router", a.gas, b.gas, cap_note(counted))
            received = b.delta(self.bob)
            ok = a.ok and b.ok and received == SMALL - fee
            return ok, (f"On the open twin the routed withdrawal {outcome(a)}, on the guarded twin it {outcome(b)} and "
                        f"the member received {eth(received)}. Gas: {a.gas} open, {b.gas} guarded."), \
                {"open_status": a.payload["status"], "guarded_status": b.payload["status"],
                 "received_wei": str(received), "counted_wei": str(counted), "open_gas": a.gas, "guarded_gas": b.gas}

    # ------------------------------------------------------------------ act 3: attestation
    @staticmethod
    def _codes(decision: Decision) -> list[str]:
        return [r.code for r in decision.reasons]

    def act3(self) -> None:
        self.act(3)
        vault, w3 = self.vault, self.w3
        threshold = int(self.dep.config["attestThreshold"])
        fee = ATTESTED * 50 // 10_000
        withdraw = vault.encode_abi("withdraw", [ATTESTED])

        @self.step("3.1", "A 6 ETH withdrawal without an attestation", "alice",
                   f"6 ETH is at or above the {eth(threshold)} attestation threshold. Sent on its own, the withdrawal "
                   "reverts with AttestationRequired.")
        def _():
            tx = self.tx(f"withdraw {eth(ATTESTED)}", self.alice, vault.address, withdraw, twin="guarded",
                         call="withdraw(6 ETH)")
            ok = not tx.ok and tx.error == "AttestationRequired"
            return ok, (f"Reverted with {tx.payload['error_text']}." if not tx.ok
                        else "The withdrawal was mined without an attestation."), \
                {"status": tx.payload["status"], "error": tx.error, "expected_error": "AttestationRequired"}

        @self.step("3.2", "The member asks the screener and withdraws", "alice",
                   "The screener runs the exact call on a private fork, finds nothing wrong and signs an attestation "
                   "for it. The same withdrawal, sent with the attestation, is mined and pays 5.97 ETH.")
        def _():
            before = vault.functions.balanceOf(self.alice).call()
            decision = self.screen(vault.address, self.alice, withdraw)
            facts: dict[str, Any] = {"decision": decision.decision, "decision_id": decision.id,
                                     "codes": self._codes(decision), "latency_ms": decision.latency_ms}
            if not decision.approved:
                return False, f"The screener declined: {', '.join(facts['codes'])}.", facts
            base = self.tx(f"withdraw {eth(ATTESTED)} (open twin, for the gas comparison)", self.alice,
                           self.open_vault.address, withdraw, twin="open", call="withdraw(6 ETH)")
            counted_before = self.counted()
            tx = self.tx(f"withdraw {eth(ATTESTED)} with the attestation", self.alice, decision.guard,
                         decision.attested_calldata, int(decision.attestation["value"]), twin="guarded",
                         call="attestedCall(attestation, signatures, withdraw(6 ETH))", watch=[self.treasury],
                         legit=True)
            counted = self.counted() - counted_before
            first = counted > 0 and counted_before == 0
            self.gas_row("withdraw 6 ETH (guarded: with an attestation)", base.gas, tx.gas,
                         "the guarded call carries the attestation and its signature, and burns its nonce"
                         + ("; it is also the first outflow this window counts against the caps, so their counters "
                            "are written here" if first else ""))
            debited = before - vault.functions.balanceOf(self.alice).call()
            used = self.guard.functions.nonceUsed(int(decision.attestation["nonce"])).call()
            facts.update(status=tx.payload["status"], error=tx.error, received_wei=str(tx.delta(self.alice)),
                         debited_wei=str(debited), nonce_used=bool(used), simulated_outflow_wei=decision.simulation.outflow_wei,
                         counted_wei=str(counted), open_gas=base.gas, guarded_gas=tx.gas)
            ok = tx.ok and tx.delta(self.alice) == ATTESTED - fee and debited == ATTESTED and used
            return ok, (f"The screener approved in {decision.latency_ms} ms. The withdrawal was mined: the member "
                        f"received {eth(tx.delta(self.alice))} and the attestation's nonce "
                        f"{'is used up' if used else 'was NOT used: the call did not need the attestation'}."
                        if tx.ok else f"The attested withdrawal reverted with {tx.payload['error_text']}."), facts

        @self.step("3.3", "The attack contract asks for an attestation", "attacker",
                   "The screener simulates the attack contract's withdrawal. The simulation reverts with "
                   "GuardReentrancy and the monitor's detector sees the re-entrant call, so the request is declined "
                   "and no signature is returned.")
        def _():
            c = self.reentrant
            decision = self.screen(vault.address, c.address, vault.encode_abi("withdraw", [STAKE]))
            codes = self._codes(decision)
            evidence = decision.reason("reentrancy_pattern")
            revert = (decision.simulation.revert or {}).get("name")
            facts = {"decision": decision.decision, "decision_id": decision.id, "codes": codes, "route": decision.route,
                     "simulated_revert": revert, "detector": evidence.detector if evidence else None,
                     "severity": evidence.severity if evidence else None,
                     "evidence": evidence.detail if evidence else None, "signature_returned": decision.signatures is not None,
                     "latency_ms": decision.latency_ms}
            ok = (not decision.approved and decision.signatures is None and decision.attested_calldata is None
                  and "reentrancy_pattern" in codes and revert == "GuardReentrancy")
            return ok, (f"Declined in {decision.latency_ms} ms ({', '.join(codes)}). The simulated call reverted with "
                        f"{revert}; evidence: {evidence.detail if evidence else 'none'}"
                        if not decision.approved else "The screener approved the attack contract's request."), facts

        @self.step("3.4", "A stranger changes the fee recipient of the open vault", "attacker",
                   "setFeeRecipient has no access control in the vault code. On the open vault the stranger's call is "
                   "mined and the fees now go to the stranger.")
        def _():
            v = self.open_vault
            tx = self.tx("setFeeRecipient(attacker)", self.attacker, v.address,
                         v.encode_abi("setFeeRecipient", [self.attacker]), twin="open", call="setFeeRecipient(attacker)")
            now = v.functions.feeRecipient().call()
            ok = tx.ok and now == self.attacker
            return ok, (f"Mined. The open vault's fee recipient is now {self.name(now)}." if tx.ok
                        else f"Reverted with {tx.payload['error_text']}."), \
                {"status": tx.payload["status"], "fee_recipient": now, "fee_recipient_name": self.name(now)}

        @self.step("3.5", "The same call on the guarded vault", "attacker",
                   "Administrative functions always need an attestation, so the direct call reverts with "
                   "AttestationRequired. Asked for one, the screener declines: the caller is not one of the "
                   "contract's admins.")
        def _():
            data = vault.encode_abi("setFeeRecipient", [self.attacker])
            tx = self.tx("setFeeRecipient(attacker)", self.attacker, vault.address, data, twin="guarded",
                         call="setFeeRecipient(attacker)")
            decision = self.screen(vault.address, self.attacker, data)
            codes = self._codes(decision)
            now = vault.functions.feeRecipient().call()
            revert = (decision.simulation.revert or {})
            facts = {"status": tx.payload["status"], "error": tx.error, "expected_error": "AttestationRequired",
                     "decision": decision.decision, "decision_id": decision.id, "codes": codes,
                     "simulated_revert": A.describe_error(revert) if revert else None,
                     "fee_recipient": now, "fee_recipient_name": self.name(now), "latency_ms": decision.latency_ms}
            ok = (not tx.ok and tx.error == "AttestationRequired" and not decision.approved
                  and "privileged_untrusted_caller" in codes and now == self.treasury)
            asked = (f"The screener declined ({', '.join(codes)}); with an attestation the simulated call "
                     f"{'reverts with ' + facts['simulated_revert'] if revert else 'goes through'}."
                     if not decision.approved else "The screener approved the stranger's request.")
            return ok, f"The direct call {outcome(tx)}. {asked} The fee recipient is the {self.name(now)}.", facts

        @self.step("3.6", "The owner changes the fee recipient with an attestation", "owner",
                   "The owner is one of the contract's admins. The screener signs, the call is mined and the fee "
                   "recipient changes.")
        def _():
            data = vault.encode_abi("setFeeRecipient", [self.new_treasury])
            decision = self.screen(vault.address, self.owner, data)
            facts: dict[str, Any] = {"decision": decision.decision, "decision_id": decision.id,
                                     "codes": self._codes(decision), "latency_ms": decision.latency_ms}
            if not decision.approved:
                return False, f"The screener declined: {', '.join(facts['codes'])}.", facts
            tx = self.tx("setFeeRecipient(new treasury) with the attestation", self.owner, decision.guard,
                         decision.attested_calldata, twin="guarded",
                         call="attestedCall(attestation, signatures, setFeeRecipient(new treasury))", legit=True)
            now = vault.functions.feeRecipient().call()
            facts.update(status=tx.payload["status"], error=tx.error, fee_recipient=now,
                         fee_recipient_name=self.name(now))
            ok = tx.ok and now == self.new_treasury
            return ok, (f"The screener approved in {decision.latency_ms} ms and the call was mined. The fee recipient "
                        f"is now the {self.name(now)}." if tx.ok
                        else f"The attested call reverted with {tx.payload['error_text']}."), facts

    # ------------------------------------------------------------------ act 4: hold and verdict
    def _signer_nonce(self) -> int:
        return self.w3.eth.get_transaction_count(self.dep.roles["verdictSigner"])

    def act4(self) -> None:
        self.act(4)
        vault, w3, cfg = self.vault, self.w3, self.dep.config
        hold_threshold, hold_delay, forced_delay = int(cfg["holdThreshold"]), int(cfg["holdDelay"]), int(cfg["forcedHoldDelay"])
        net = lambda amount: amount - amount * 50 // 10_000   # noqa: E731  the vault's 0.5% fee

        @self.step("4.1", "A 30 ETH exit, sent directly", "whale",
                   f"30 ETH is at or above the {eth(hold_threshold)} hold threshold. The direct withdrawal reverts "
                   "with HoldRequired, and the screener, when asked, points to the hold path instead of signing.")
        def _():
            data = vault.encode_abi("withdraw", [HELD])
            tx = self.tx(f"withdraw {eth(HELD)}", self.whale, vault.address, data, twin="guarded",
                         call="withdraw(30 ETH)")
            decision = self.screen(vault.address, self.whale, data)
            codes = self._codes(decision)
            facts = {"status": tx.payload["status"], "error": tx.error, "expected_error": "HoldRequired",
                     "decision": decision.decision, "decision_id": decision.id, "route": decision.route,
                     "codes": codes, "latency_ms": decision.latency_ms}
            ok = not tx.ok and tx.error == "HoldRequired" and not decision.approved and decision.route == "hold"
            return ok, (f"The withdrawal {outcome(tx)}. The screener's answer: {decision.decision} "
                        f"({', '.join(codes) or 'no objection'}), route: {decision.route or 'none'}."), facts

        @self.step("4.2", "The exit goes into a hold", "whale",
                   "requestWithdraw debits the member inside the vault and opens a pending hold. Nothing leaves the "
                   "vault yet; the hold may be released after one hour, or earlier by a verdict.")
        def _():
            base = self.tx(f"withdraw {eth(HELD)} (open twin, for the gas comparison)", self.whale,
                           self.open_vault.address, vault.encode_abi("withdraw", [HELD]), twin="open",
                           call="withdraw(30 ETH)")
            before = vault.functions.balanceOf(self.whale).call()
            tx = self.tx(f"request a hold for {eth(HELD)}", self.whale, vault.address,
                         vault.encode_abi("requestWithdraw", [HELD]), twin="guarded", call="requestWithdraw(30 ETH)",
                         legit=True)
            if not tx.ok:
                return False, f"The request reverted with {tx.payload['error_text']}.", {"status": "reverted",
                                                                                           "error": tx.error}
            self.hold_1 = hold_id = self.hold_id(tx)
            hold = self.hold(hold_id)
            self._hold_gas = (base.gas, tx.gas)
            debited = before - vault.functions.balanceOf(self.whale).call()
            facts = {"status": "mined", "hold_id": hold_id, "hold_status": hold["status"], "forced": hold["forced"],
                     "amount_wei": str(hold["amount"]), "delay_s": hold["release_at"] - hold["requested_at"],
                     "debited_wei": str(debited), "left_the_vault_wei": str(-tx.delta(vault.address)),
                     "pending_total_wei": str(self.guard.functions.pendingHoldTotal().call())}
            ok = (hold["status"] == "pending" and not hold["forced"] and hold["amount"] == HELD and debited == HELD
                  and tx.delta(vault.address) == 0 and facts["delay_s"] == hold_delay)
            return ok, (f"Hold {hold_id} is {hold['status']} for {eth(hold['amount'])}, releasable in "
                        f"{facts['delay_s']} s. The member's vault balance went down by {eth(debited)} and "
                        f"{eth(facts['left_the_vault_wei'])} left the vault."), facts

        @self.step("4.3", "The verdict service approves and the hold is paid", "verdict service",
                   "The service checks the request transaction with the monitor's detectors, simulates the release "
                   "on a fork, approves the hold (naming it by number and by digest) and finalizes it. The member "
                   "receives 29.85 ETH now, not in an hour.")
        def _():
            verdict = next((v for v in self.verdicts.poll() if v["hold_id"] == self.hold_1), None)
            if verdict is None:
                return False, "The verdict service returned no verdict for the hold.", {"verdict": None}
            gas_service = 0
            received = 0
            if verdict["tx"]:
                gas_service = self.report("approveHold (verdict service)", verdict["tx"], twin="guarded",
                                          call=f"approveHold({self.hold_1}, digest)", actor="verdict service").gas
            gas_finalize = 0
            if verdict["finalize_tx"]:
                paid = self.report("finalizeHold (verdict service)", verdict["finalize_tx"], twin="guarded",
                                   call=f"finalizeHold({self.hold_1})", watch=[self.whale, self.new_treasury],
                                   actor="verdict service")
                gas_finalize, received = paid.gas, paid.delta(self.whale)
            hold = self.hold(self.hold_1)
            open_gas, request_gas = self._hold_gas
            self.gas_row("exit 30 ETH (guarded: hold request plus finalize)", open_gas, request_gas + gas_finalize,
                         f"the approval is a third transaction, paid by the verdict service: {gas_service} gas")
            codes = [r["code"] for r in verdict["reasons"]]
            self.holds.append({"step": "4.3", "hold_id": self.hold_1, "account": self.name(hold["account"]),
                               "amount_wei": str(hold["amount"]), "forced": hold["forced"],
                               "outcome": f"{verdict['verdict']}, {hold['status']}"})
            facts = {"verdict": verdict["verdict"], "verdict_id": verdict["id"], "codes": codes,
                     "executed": verdict["executed"], "hold_status": hold["status"], "approved": hold["approved"],
                     "received_wei": str(received), "approve_gas": gas_service, "finalize_gas": gas_finalize,
                     "request_gas": request_gas, "open_gas": open_gas}
            ok = (verdict["verdict"] == "approve" and verdict["executed"] and hold["status"] == "released"
                  and hold["approved"] and received == net(HELD))
            return ok, (f"Verdict: {verdict['verdict']} ({', '.join(codes)}). Hold {self.hold_1} is {hold['status']} "
                        f"and the member received {eth(received)}."), facts

        @self.step("4.4", "BreachZero goes offline; a small withdrawal still works", "bob",
                   "The screener and the verdict service are switched off. A 1 ETH withdrawal needs neither, so it "
                   "is mined as before.")
        def _():
            self.screener.enabled = False
            self.verdicts.enabled = False
            self._nonce_off = self._signer_nonce()
            self.services("The screener and the verdict service are switched off.")
            data = vault.encode_abi("withdraw", [SMALL])
            before = self.counted()
            a = self.tx(f"withdraw {eth(SMALL)} (open twin)", self.bob, self.open_vault.address, data, twin="open",
                        call="withdraw(1 ETH)")
            b = self.tx(f"withdraw {eth(SMALL)} (guarded twin)", self.bob, vault.address, data, twin="guarded",
                        call="withdraw(1 ETH)", legit=True)
            counted = self.counted() - before
            # This member's deposit dates from before the window opened, so unlike the withdrawal of 2.2 it
            # is counted. The note of the gas row says what the guard's counter did.
            self.gas_row("withdraw 1 ETH (an older deposit)", a.gas, b.gas, cap_note(counted))
            ok = b.ok and b.delta(self.bob) == net(SMALL) and not self.screener.enabled and not self.verdicts.enabled
            return ok, (f"With both services off the withdrawal was mined and paid {eth(b.delta(self.bob))}. "
                        f"Gas: {a.gas} open, {b.gas} guarded." if b.ok
                        else f"The withdrawal reverted with {b.payload['error_text']}."), \
                {"status": b.payload["status"], "error": b.error, "received_wei": str(b.delta(self.bob)),
                 "screener_on": self.screener.enabled, "verdicts_on": self.verdicts.enabled,
                 "counted_wei": str(counted), "open_gas": a.gas, "guarded_gas": b.gas}

        @self.step("4.5", "A 10 ETH exit with BreachZero offline", "alice",
                   "No attestation can be had: the screener does not answer and the direct withdrawal reverts with "
                   "AttestationRequired. The member opens a hold instead, and with the verdict service off nobody "
                   "approves it: it stays pending.")
        def _():
            data = vault.encode_abi("withdraw", [OFFLINE_HELD])
            offline = False
            try:
                self.screener.screen(vault.address, self.alice, data)
            except ScreenerOffline:
                offline = True
            direct = self.tx(f"withdraw {eth(OFFLINE_HELD)}", self.alice, vault.address, data, twin="guarded",
                             call="withdraw(10 ETH)")
            tx = self.tx(f"request a hold for {eth(OFFLINE_HELD)}", self.alice, vault.address,
                         vault.encode_abi("requestWithdraw", [OFFLINE_HELD]), twin="guarded",
                         call="requestWithdraw(10 ETH)", legit=True)
            if not tx.ok:
                return False, f"The hold request reverted with {tx.payload['error_text']}.", {"status": "reverted"}
            self.hold_2 = hold_id = self.hold_id(tx)
            verdicts = self.verdicts.poll()
            hold = self.hold(hold_id)
            facts = {"screener_offline": offline, "direct_status": direct.payload["status"], "direct_error": direct.error,
                     "hold_id": hold_id, "hold_status": hold["status"], "approved": hold["approved"],
                     "forced": hold["forced"], "amount_wei": str(hold["amount"]), "verdicts": len(verdicts),
                     "delay_s": hold["release_at"] - hold["requested_at"]}
            ok = (offline and not direct.ok and direct.error == "AttestationRequired" and hold["status"] == "pending"
                  and not hold["approved"] and verdicts == [])
            return ok, (f"The screener {'did not answer (switched off)' if offline else 'answered'}; the direct "
                        f"withdrawal {outcome(direct)}. Hold {hold_id} for {eth(hold['amount'])} is {hold['status']} "
                        f"and the verdict service gave {len(verdicts)} verdicts."), facts

        @self.step("4.6", "Finalizing before the delay fails", "alice",
                   "Until the hold's release time has passed nobody can pay it out, not even its own account: "
                   "finalizeHold reverts with HoldNotReleasable.")
        def _():
            tx = self.tx(f"finalizeHold({self.hold_2})", self.alice, vault.address,
                         vault.encode_abi("finalizeHold", [self.hold_2]), twin="guarded",
                         call=f"finalizeHold({self.hold_2})")
            ok = not tx.ok and tx.error == "HoldNotReleasable"
            return ok, (f"Reverted with {tx.payload['error_text']}." if not tx.ok else "The hold was paid early."), \
                {"status": tx.payload["status"], "error": tx.error, "expected_error": "HoldNotReleasable",
                 "release_at": tx.args.get("releaseAt")}

        @self.step("4.7", "After the delay a third party finalizes it", "bob",
                   "The clock is moved past the one-hour delay. Another member, who has nothing to do with the hold, "
                   "calls finalizeHold and the hold's own account is paid 9.95 ETH. BreachZero sent nothing: being "
                   "offline delayed the exit and could not freeze it.")
        def _():
            self.warp(hold_delay + 1, "past the hold delay")
            tx = self.tx(f"finalizeHold({self.hold_2})", self.bob, vault.address,
                         vault.encode_abi("finalizeHold", [self.hold_2]), twin="guarded",
                         call=f"finalizeHold({self.hold_2})", watch=[self.alice, self.new_treasury], legit=True)
            hold = self.hold(self.hold_2)
            sent = self._signer_nonce() - self._nonce_off
            received = tx.delta(self.alice) if tx.ok else 0
            self.holds.append({"step": "4.7", "hold_id": self.hold_2, "account": self.name(hold["account"]),
                               "amount_wei": str(hold["amount"]), "forced": hold["forced"],
                               "outcome": f"no verdict, {hold['status']} after the delay by a third party"})
            facts = {"status": tx.payload["status"], "error": tx.error, "hold_status": hold["status"],
                     "approved": hold["approved"], "received_wei": str(received), "finalized_by": self.name(self.bob),
                     "verdict_signer_transactions": sent}
            ok = (tx.ok and hold["status"] == "released" and not hold["approved"] and received == net(OFFLINE_HELD)
                  and sent == 0)
            return ok, (f"Mined. Hold {self.hold_2} is {hold['status']}, "
                        f"{'approved by a verdict' if hold['approved'] else 'with no verdict'}; its account received "
                        f"{eth(received)}. The verdict signer sent {sent} transactions while switched off."
                        if tx.ok else f"finalizeHold reverted with {tx.payload['error_text']}."), facts

        @self.step("4.8", "Back online: a suspicious hold is cancelled", "attacker",
                   "A contract deployed a moment ago deposits 30 ETH and asks for a hold of the same size. A new "
                   "contract moving an amount at the hold threshold is the usual shape of an attack contract: the "
                   "verdict service cancels the hold and the amount is credited back inside the vault. Nothing is "
                   "paid out and nothing is taken. The cancellation marks the account: its next hold will be forced.")
        def _():
            self.screener.enabled = True
            self.verdicts.enabled = True
            self.services("The screener and the verdict service are switched on again.")
            leftovers = self.verdicts.poll()   # the hold that was settled while it was off: nothing left to rule on
            tx_hash = w3.eth.send_transaction({"from": self.attacker, "data": forwarder_init(vault.address)})
            self.forwarder = fwd = w3.eth.wait_for_transaction_receipt(tx_hash)["contractAddress"]
            self.names[fwd.lower()] = "forwarder (new contract)"
            self.report("deploy a forwarding contract", tx_hash, twin="guarded", call="new forwarder")
            self.tx(f"deposit {eth(HELD)} through the new contract", self.attacker, fwd, vault.encode_abi("deposit"),
                    HELD, gas=500_000, twin="guarded", call="forwarder -> deposit()", watch=[vault.address])
            tx = self.tx(f"request a hold for {eth(HELD)} through the new contract", self.attacker, fwd,
                         vault.encode_abi("requestWithdraw", [HELD]), gas=500_000, twin="guarded",
                         call="forwarder -> requestWithdraw(30 ETH)", watch=[vault.address])
            if not tx.ok:
                return False, f"The hold request reverted with {tx.payload['error_text']}.", {"status": "reverted"}
            self.hold_3 = hold_id = self.hold_id(tx)
            verdict = next((v for v in self.verdicts.poll() if v["hold_id"] == hold_id), None)
            if verdict is None:
                return False, "The verdict service returned no verdict for the hold.", {"verdict": None}
            if verdict["tx"]:
                self.report("cancelHold (verdict service)", verdict["tx"], twin="guarded",
                            call=f"cancelHold({hold_id}, reason, digest)", watch=[fwd], actor="verdict service")
            hold = self.hold(hold_id)
            credited = vault.functions.balanceOf(fwd).call()
            forced, delay = self.guard.functions.nextHoldTerms(fwd).call()
            codes = [r["code"] for r in verdict["reasons"]]
            self.holds.append({"step": "4.8", "hold_id": hold_id, "account": self.name(fwd),
                               "amount_wei": str(hold["amount"]), "forced": hold["forced"],
                               "outcome": f"{verdict['verdict']} ({codes[0] if codes else ''}), credited back"})
            facts = {"hold_id": hold_id, "verdict": verdict["verdict"], "verdict_id": verdict["id"], "codes": codes,
                     "detector": verdict["reasons"][0].get("detector") if verdict["reasons"] else None,
                     "executed": verdict["executed"], "hold_status": hold["status"],
                     "credited_back_wei": str(credited), "paid_out_wei": str(w3.eth.get_balance(fwd)),
                     "pending_total_wei": str(self.guard.functions.pendingHoldTotal().call()),
                     "next_hold_forced": bool(forced), "next_hold_delay_s": int(delay), "stale_verdicts": len(leftovers)}
            ok = (verdict["verdict"] == "cancel" and verdict["executed"] and hold["status"] == "cancelled"
                  and credited == HELD and w3.eth.get_balance(fwd) == 0 and forced and delay == forced_delay)
            return ok, (f"Verdict: {verdict['verdict']} ({', '.join(codes)}). Hold {hold_id} is {hold['status']}; the "
                        f"account's vault balance is {eth(credited)} and {eth(facts['paid_out_wei'])} was paid out. "
                        f"Its next hold {'will be forced' if forced else 'will not be forced'}, with a delay of "
                        f"{delay} s."), facts

        @self.step("4.9", "Two days later the same account's next hold is still forced", "attacker",
                   "The mark a cancelling verdict leaves on an account does not lapse with time. The account lets "
                   "two days pass and asks again. This hold is forced: it waits six hours instead of one and no "
                   "verdict can cancel it. The verdict service leaves it alone, and when the verdict key tries to "
                   "cancel it anyway, with the hold's own digest, the contract refuses with HoldNotCancellable.")
        def _():
            fwd = self.forwarder
            self.warp(STICKY_WAIT, "two days pass before the account asks again")
            marked, _ = self.guard.functions.nextHoldTerms(fwd).call()
            tx = self.tx(f"request a hold for {eth(HELD)} again", self.attacker, fwd,
                         vault.encode_abi("requestWithdraw", [HELD]), gas=500_000, twin="guarded",
                         call="forwarder -> requestWithdraw(30 ETH)", watch=[vault.address])
            if not tx.ok:
                return False, f"The hold request reverted with {tx.payload['error_text']}.", {"status": "reverted"}
            self.hold_4 = hold_id = self.hold_id(tx)
            verdict = next((v for v in self.verdicts.poll() if v["hold_id"] == hold_id), None)
            # With the digest of this very hold, so the refusal is about the hold being forced and
            # not about the verdict naming another hold (that is step 4.12).
            refused = self.tx(f"cancelHold({hold_id}) sent by the verdict key", self.dep.roles["verdictSigner"],
                              vault.address,
                              vault.encode_abi("cancelHold", [hold_id, A.scope_bytes("again"), self.digest(hold_id)]),
                              twin="guarded", call=f"cancelHold({hold_id}, \"again\", digest)", actor="verdict signer")
            hold = self.hold(hold_id)
            codes = [r["code"] for r in verdict["reasons"]] if verdict else []
            facts = {"hold_id": hold_id, "hold_status": hold["status"], "forced": hold["forced"],
                     "delay_s": hold["release_at"] - hold["requested_at"], "waited_s": STICKY_WAIT,
                     "marked_after_the_wait": bool(marked),
                     "verdict": verdict["verdict"] if verdict else None, "codes": codes,
                     "executed": bool(verdict and verdict["executed"]), "cancel_status": refused.payload["status"],
                     "cancel_error": refused.error, "expected_error": "HoldNotCancellable"}
            ok = (marked and hold["forced"] and hold["status"] == "pending" and facts["delay_s"] == forced_delay
                  and verdict is not None and verdict["verdict"] == "leave" and not verdict["executed"]
                  and not refused.ok and refused.error == "HoldNotCancellable")
            return ok, (f"{STICKY_WAIT // 86_400} days after the cancellation hold {hold_id} is "
                        f"{'forced' if hold['forced'] else 'NOT forced'} and {hold['status']}, releasable in "
                        f"{facts['delay_s']} s. Verdict: {facts['verdict']} ({', '.join(codes)}). The verdict key's "
                        f"own cancelHold {outcome(refused)}."), facts

        @self.step("4.10", "The forced hold still pays out after the longer delay", "verdict service",
                   "The clock is moved past the six-hour delay and the hold is finalized. Its account is paid "
                   "29.85 ETH: one cancellation is all the verdict service gets, and it delays an exit, never "
                   "freezes it.")
        def _():
            fwd = self.forwarder
            self.warp(forced_delay + 1, "past the forced hold delay")
            releases = self.verdicts.finalize_due()   # permissionless on-chain; the service only saves the typing
            release = next((r for r in releases if r["hold_id"] == self.hold_4), None)
            received = 0
            if release and release["tx"]:
                received = self.report("finalizeHold (anyone may send it)", release["tx"], twin="guarded",
                                       call=f"finalizeHold({self.hold_4})", watch=[fwd, self.new_treasury],
                                       actor="verdict service").delta(fwd)
            hold = self.hold(self.hold_4)
            self.holds.append({"step": "4.10", "hold_id": self.hold_4, "account": self.name(fwd),
                               "amount_wei": str(hold["amount"]), "forced": hold["forced"],
                               "outcome": f"forced, {hold['status']} after the longer delay"})
            facts = {"hold_id": self.hold_4, "hold_status": hold["status"], "forced": hold["forced"],
                     "approved": hold["approved"], "executed": bool(release and release["executed"]),
                     "received_wei": str(received), "outcome": release["outcome"] if release else None}
            ok = (release is not None and release["executed"] and hold["status"] == "released" and hold["forced"]
                  and received == net(HELD))
            return ok, (f"Hold {self.hold_4} is {hold['status']}; its account received {eth(received)}."
                        if release else "Nothing was due for release."), facts

        signer = self.dep.roles["verdictSigner"]

        @self.step("4.11", "A member takes a pending hold back", "bob",
                   f"A member opens a hold for {eth(OWN_HOLD)} and then decides against it. Nobody else can take the "
                   "hold back: a stranger's cancelOwnHold reverts with NotHoldAccount. The member's own call needs "
                   "no verdict and no waiting. The amount is credited back inside the vault, nothing is paid out, "
                   "the contract records the reason as \"account\", and because this was not a verdict the "
                   "member's next hold will not be forced.")
        def _():
            deposit_before = vault.functions.balanceOf(self.bob).call()
            tx = self.tx(f"request a hold for {eth(OWN_HOLD)}", self.bob, vault.address,
                         vault.encode_abi("requestWithdraw", [OWN_HOLD]), twin="guarded",
                         call=f"requestWithdraw({eth(OWN_HOLD)})", legit=True)
            if not tx.ok:
                return False, f"The hold request reverted with {tx.payload['error_text']}.", {"status": "reverted"}
            self.hold_own = hold_id = self.hold_id(tx)
            data = vault.encode_abi("cancelOwnHold", [hold_id])
            stranger = self.tx(f"cancelOwnHold({hold_id}) sent by somebody else", self.attacker, vault.address, data,
                               twin="guarded", call=f"cancelOwnHold({hold_id})")
            pending = self.hold(hold_id)["status"]
            back = self.tx(f"cancelOwnHold({hold_id}) sent by the hold's own account", self.bob, vault.address, data,
                           twin="guarded", call=f"cancelOwnHold({hold_id})", watch=[vault.address], legit=True)
            logs = self.guard.events.HoldCancelled().process_receipt(self.w3.eth.get_transaction_receipt(back.hash),
                                                                     errors=DISCARD) if back.ok else []
            why = A.scope_name(logs[0]["args"]["reason"]) if logs else None
            hold = self.hold(hold_id)
            credited = vault.functions.balanceOf(self.bob).call() - (deposit_before - OWN_HOLD)
            paid_out = back.delta(self.bob) if back.ok else 0
            left = -back.delta(vault.address) if back.ok else 0
            forced, delay = self.guard.functions.nextHoldTerms(self.bob).call()
            self.holds.append({"step": "4.11", "hold_id": hold_id, "account": self.name(hold["account"]),
                               "amount_wei": str(hold["amount"]), "forced": hold["forced"],
                               "outcome": f"taken back by its own account, {hold['status']}, credited back"})
            facts = {"hold_id": hold_id, "stranger_status": stranger.payload["status"], "stranger_error": stranger.error,
                     "expected_error": "NotHoldAccount", "status_after_the_stranger": pending,
                     "status": back.payload["status"], "error": back.error, "hold_status": hold["status"],
                     "cancel_reason": why, "credited_back_wei": str(credited), "paid_out_wei": str(paid_out),
                     "left_the_vault_wei": str(left),
                     "pending_total_wei": str(self.guard.functions.pendingHoldTotal().call()),
                     "next_hold_forced": bool(forced), "next_hold_delay_s": int(delay)}
            ok = (not stranger.ok and stranger.error == "NotHoldAccount" and pending == "pending" and back.ok
                  and hold["status"] == "cancelled" and why == "account" and credited == OWN_HOLD and paid_out == 0
                  and left == 0 and facts["pending_total_wei"] == "0" and not forced and delay == hold_delay)
            return ok, (f"The stranger's call {outcome(stranger)}. The member's own call {outcome(back)}: hold "
                        f"{hold_id} is {hold['status']} with the reason \"{why}\", {eth(credited)} is back in the "
                        f"member's vault balance and {eth(paid_out)} was paid out. The member's next hold "
                        f"{'will be forced' if forced else 'will not be forced'}, with a delay of {delay} s."), facts

        @self.step("4.12", "A verdict that names another hold is refused", "verdict signer",
                   "The member asks again, and gets an ordinary hold. The verdict key then sends an approval and a "
                   "cancellation for it that carry the digest of the hold from the step before: the same account "
                   "and amount, requested at another time. That is what a verdict would carry if a chain "
                   "reorganisation had put a different hold under its number. The contract refuses both with "
                   "HoldMismatch and the hold is untouched. The verdict service's own verdict carries the digest of "
                   "the hold it judged: it is accepted and the hold is paid.")
        def _():
            other = getattr(self, "hold_own", None)
            if other is None:
                return False, "Step 4.11 left no earlier hold whose digest a wrong verdict could carry.", \
                    {"other_hold_id": None}
            tx = self.tx(f"request a hold for {eth(OWN_HOLD)} again", self.bob, vault.address,
                         vault.encode_abi("requestWithdraw", [OWN_HOLD]), twin="guarded",
                         call=f"requestWithdraw({eth(OWN_HOLD)})", legit=True)
            if not tx.ok:
                return False, f"The hold request reverted with {tx.payload['error_text']}.", {"status": "reverted"}
            hold_id = self.hold_id(tx)
            asked, earlier = self.hold(hold_id), self.hold(other)
            right, wrong = self.digest(hold_id), self.digest(other)

            def state() -> tuple:
                return (self.hold(hold_id), int(self.guard.functions.pendingHoldTotal().call()),
                        int(vault.functions.balanceOf(self.bob).call()),
                        bool(self.guard.functions.nextHoldTerms(self.bob).call()[0]))

            before = state()
            approve = self.tx(f"approveHold({hold_id}) with the digest of hold {other}, sent by the verdict key",
                              signer, vault.address, vault.encode_abi("approveHold", [hold_id, wrong]),
                              twin="guarded", call=f"approveHold({hold_id}, digest of hold {other})",
                              actor="verdict signer")
            cancel = self.tx(f"cancelHold({hold_id}) with the digest of hold {other}, sent by the verdict key",
                             signer, vault.address,
                             vault.encode_abi("cancelHold", [hold_id, A.scope_bytes("another hold"), wrong]),
                             twin="guarded", call=f"cancelHold({hold_id}, \"another hold\", digest of hold {other})",
                             actor="verdict signer")
            untouched = state() == before

            verdict = next((v for v in self.verdicts.poll() if v["hold_id"] == hold_id), None)
            received = 0
            if verdict and verdict["tx"]:
                self.report("approveHold (verdict service)", verdict["tx"], twin="guarded",
                            call=f"approveHold({hold_id}, digest)", actor="verdict service")
            if verdict and verdict["finalize_tx"]:
                received = self.report("finalizeHold (verdict service)", verdict["finalize_tx"], twin="guarded",
                                       call=f"finalizeHold({hold_id})", watch=[self.bob, self.new_treasury],
                                       actor="verdict service").delta(self.bob)
            hold = self.hold(hold_id)
            codes = [r["code"] for r in verdict["reasons"]] if verdict else []
            same = (asked["account"], asked["amount"], asked["scope"]) == (earlier["account"], earlier["amount"],
                                                                         earlier["scope"])
            self.holds.append({"step": "4.12", "hold_id": hold_id, "account": self.name(hold["account"]),
                               "amount_wei": str(hold["amount"]), "forced": hold["forced"],
                               "outcome": f"a verdict with the digest of hold {other} was refused; "
                                          f"{verdict['verdict'] if verdict else 'no verdict'}, {hold['status']}"})
            facts = {"hold_id": hold_id, "forced": asked["forced"],
                     "delay_s": asked["release_at"] - asked["requested_at"], "other_hold_id": other,
                     "same_account_and_amount": same, "requested_at": asked["requested_at"],
                     "other_requested_at": earlier["requested_at"], "digest": "0x" + right.hex(),
                     "wrong_digest": "0x" + wrong.hex(), "approve_status": approve.payload["status"],
                     "approve_error": approve.error, "cancel_status": cancel.payload["status"],
                     "cancel_error": cancel.error, "expected_error": "HoldMismatch", "untouched": untouched,
                     "verdict": verdict["verdict"] if verdict else None, "verdict_id": verdict["id"] if verdict else None,
                     "codes": codes, "executed": bool(verdict and verdict["executed"]), "hold_status": hold["status"],
                     "approved": hold["approved"], "received_wei": str(received)}
            ok = (not asked["forced"] and facts["delay_s"] == hold_delay and same and right != wrong
                  and not approve.ok and approve.error == "HoldMismatch" and approve.args.get("id") == hold_id
                  and not cancel.ok and cancel.error == "HoldMismatch" and cancel.args.get("id") == hold_id
                  and untouched and verdict is not None and verdict["verdict"] == "approve" and verdict["executed"]
                  and hold["status"] == "released" and hold["approved"] and received == net(OWN_HOLD))
            return ok, (f"Hold {hold_id} is {'forced' if asked['forced'] else 'an ordinary hold'}, releasable in "
                        f"{facts['delay_s']} s. With the digest of hold {other} the approval {outcome(approve)} and "
                        f"the cancellation {outcome(cancel)}; the hold was "
                        f"{'untouched' if untouched else 'CHANGED'}. Verdict of the service: {facts['verdict']} "
                        f"({', '.join(codes)}). Hold {hold_id} is {hold['status']} and the member received "
                        f"{eth(received)}."), facts

    # ------------------------------------------------------------------ act 5: monitor and scoped pause
    def act5(self) -> None:
        self.act(5)
        vault, w3, cfg = self.vault, self.w3, self.dep.config
        scope = A.scope_bytes("withdrawals")
        guardian_key = self.dep.roles["guardian"]
        # From here on. The earlier acts were about the layers that need no monitor.
        self.guardian = guardian = Guardian.from_deployment(self.dep, thresholds=dict(DEMO_MONITOR_THRESHOLDS),
                                                            alerts_file=self.run_dir / "alerts.jsonl")

        @self.step("5.1", "A new contract that names the vault is deployed", "attacker",
                   "The monitor sees the vault's address in the code of a contract from an untrusted deployer and "
                   "raises a precursor alert. That is a weak signal, so the guardian does not pause: it remembers "
                   "the deployer and the contract.")
        def _():
            self.services("The guardian starts watching the guarded contracts.")
            c = self.deploy("ReentrancyAttacker", self.attacker, vault.address, alias="new attack contract",
                            twin="guarded")
            decisions = guardian.poll()
            watch = next((d for d in decisions if d["action"] == "watch"), None)
            paused = self.guard.functions.pausedUntil(scope).call() > chain_now(w3)
            facts = {"decisions": [d["action"] for d in decisions], "detector": watch["trigger"]["detector"] if watch else None,
                     "severity": watch["trigger"]["severity"] if watch else None,
                     "watched": sorted(self.name(a) for a in (watch["watched"] if watch else [])),
                     "paused": paused, "contract": c.address}
            ok = (watch is not None and watch["trigger"]["detector"] == "attack_contract_deployed" and not paused
                  and not any(d["action"] == "pause" for d in decisions)
                  and {c.address.lower(), self.attacker.lower()} <= set(watch["watched"]))
            return ok, (f"Alert {watch['trigger']['detector']} ({watch['trigger']['severity']}). Guardian: no pause; "
                        f"now watching {' and '.join(facts['watched'])}." if watch
                        else f"The guardian decided: {facts['decisions'] or 'nothing'}."), facts

        @self.step("5.2", "Three withdrawals just under the attestation threshold", "whale, alice, bob",
                   f"Each withdrawal of {eth(BURST)} is under every limit of the guard and needs no signature. All "
                   "three are mined, in three consecutive blocks.")
        def _():
            self._burst_base = w3.eth.get_balance(vault.address)
            txs = [self.tx(f"withdraw {eth(BURST)}", who, vault.address, vault.encode_abi("withdraw", [BURST]),
                           twin="guarded", call=f"withdraw({eth(BURST)})", legit=True)
                   for who in (self.whale, self.alice, self.bob)]
            total = sum(-t.delta(vault.address) for t in txs if t.ok)
            facts = {"statuses": [t.payload["status"] for t in txs], "errors": [t.error for t in txs],
                     "total_wei": str(total), "vault_before_wei": str(self._burst_base),
                     "share_pct": round(total / self._burst_base * 100, 2)}
            mined = sum(1 for t in txs if t.ok)
            return mined == len(txs), (f"{mined} of {len(txs)} were mined. Together they took {eth(total)} out, "
                                       f"{facts['share_pct']}% of the vault, in {len(txs)} blocks."), facts

        @self.step("5.3", "The monitor raises a drain alert and the guardian pauses withdrawals", "guardian",
                   "The monitor adds the withdrawals up, sees more than 5% of the vault leave within its window and "
                   "raises outflow_burst. No single transaction dominates, so the guardian pauses the "
                   "\"withdrawals\" scope for fifteen minutes.")
        def _():
            decisions = guardian.poll()
            pause = next((d for d in decisions if d["action"] == "pause"), None)
            if pause is None:
                return False, f"The guardian decided: {[d['action'] for d in decisions] or 'nothing'}. No pause.", \
                    {"decisions": [d["action"] for d in decisions]}
            if pause["tx"]:
                self.report("guardianPause (guardian)", pause["tx"], twin="guarded",
                            call=f"guardianPause(\"{pause['scope']}\", {pause['duration']})", actor="guardian")
            until = int(self.guard.functions.pausedUntil(scope).call())
            self._pause = pause
            self._paused_until = until
            codes = [r["code"] for r in pause["reasons"]]
            facts = {"detector": pause["trigger"]["detector"], "severity": pause["trigger"]["severity"],
                     "alert_id": pause["trigger"]["alert_id"], "codes": codes, "executed": pause["executed"],
                     "scope": pause["scope"], "duration_s": pause["duration"], "until": until,
                     "paused": until > chain_now(w3), "max_pause_s": int(cfg["maxPauseDuration"])}
            ok = (pause["executed"] and pause["trigger"]["detector"] == "outflow_burst" and pause["scope"] == "withdrawals"
                  and until > chain_now(w3) and 0 < pause["duration"] <= int(cfg["maxPauseDuration"]))
            return ok, (f"Alert {facts['detector']} ({facts['severity']}). Guardian: {pause['outcome']}"
                        if pause["executed"] else f"The guardian did not pause: {pause['outcome']}"), facts

        @self.step("5.4", "Withdrawals are paused, deposits are not", "alice",
                   "A withdrawal now reverts with ScopeIsPaused. A deposit is in another scope and is mined: the "
                   "pause stops one function group, not the contract.")
        def _():
            out = self.tx(f"withdraw {eth(SMALL)}", self.alice, vault.address, vault.encode_abi("withdraw", [SMALL]),
                          twin="guarded", call="withdraw(1 ETH)")
            dep = self.tx(f"deposit {eth(SMALL)}", self.alice, vault.address, vault.encode_abi("deposit"), SMALL,
                          twin="guarded", call="deposit()", legit=True)
            facts = {"withdraw_status": out.payload["status"], "withdraw_error": out.error,
                     "expected_error": "ScopeIsPaused", "paused_scope": out.args.get("scope"),
                     "until": out.args.get("until"), "deposit_status": dep.payload["status"],
                     "deposit_error": dep.error}
            ok = (not out.ok and out.error == "ScopeIsPaused" and out.args.get("scope") == "withdrawals" and dep.ok)
            return ok, f"The withdrawal {outcome(out)}. The deposit {outcome(dep)}.", facts

        @self.step("5.5", "The pause ends on its own", "alice",
                   "The clock is moved past the end of the pause. Nobody lifts it: no unpause is sent. The same "
                   "withdrawal that was refused is mined.")
        def _():
            left = self._paused_until - chain_now(w3)
            self.warp(max(1, left + 1), "past the end of the pause")
            now = chain_now(w3)
            unpaused = self.guard.events.ScopeUnpaused().get_logs(from_block=0)
            tx = self.tx(f"withdraw {eth(SMALL)}", self.alice, vault.address, vault.encode_abi("withdraw", [SMALL]),
                         twin="guarded", call="withdraw(1 ETH)", legit=True)
            facts = {"status": tx.payload["status"], "error": tx.error, "paused_until": self._paused_until,
                     "chain_time": now, "expired": now >= self._paused_until, "unpause_transactions": len(unpaused)}
            ok = tx.ok and now >= self._paused_until and len(unpaused) == 0
            return ok, (f"Chain time {now} is past the pause's end {self._paused_until}; {len(unpaused)} unpause "
                        f"transactions were sent. The withdrawal was {tx.payload['status']}."), facts

        @self.step("5.6", "A second pause inside the cooldown is refused", "guardian",
                   "A pause is followed by a cooldown at least as long. The guardian key tries to pause the same "
                   "scope again right away and the contract refuses with PauseCoolingDown.")
        def _():
            duration = int(self._pause["duration"])
            tx = self.tx("guardianPause sent by the guardian key", guardian_key, vault.address,
                         vault.encode_abi("guardianPause", [scope, duration]), twin="guarded",
                         call=f"guardianPause(\"withdrawals\", {duration})", actor="guardian")
            available = int(self.guard.functions.pauseAvailableAt(scope).call())
            now = chain_now(w3)
            facts = {"status": tx.payload["status"], "error": tx.error, "expected_error": "PauseCoolingDown",
                     "available_at": available, "chain_time": now, "cooldown_s": int(cfg["pauseCooldown"]),
                     "paused": int(self.guard.functions.pausedUntil(scope).call()) > now}
            ok = not tx.ok and tx.error == "PauseCoolingDown" and not facts["paused"] and available > now
            return ok, (f"Reverted with {tx.payload['error_text']}: the next pause of this scope is possible from "
                        f"chain time {available}, {available - now} s from now." if not tx.ok
                        else "The second pause was mined."), facts

    # ------------------------------------------------------------------ act 6: limits that need no service
    def act6(self) -> None:
        self.act(6)
        vault, w3, cfg = self.vault, self.w3, self.dep.config
        attest_threshold, hold_threshold = int(cfg["attestThreshold"]), int(cfg["holdThreshold"])
        window_s = int(cfg["windowSeconds"])
        scope = A.scope_bytes("withdrawals")
        net = lambda amount: amount - amount * 50 // 10_000   # noqa: E731  the vault's 0.5% fee
        nonces = NonceAllocator()

        def attested(sender: str, data: str) -> tuple[str, int]:
            """`attestedCall` calldata for `sender` making the call `data` on the guarded vault, and
            the nonce of its attestation. No screener is asked: the drill signs with the attester key
            itself (the development key, and only because this is the local sandbox), which is what
            a screener that approved everything, or a thief with its key, would hand out."""
            head = w3.eth.get_block("latest")
            att = Attestation.for_call(sender, vault.address, data, 0, nonce=nonces.next(vault.address),
                                       deadline=int(head["timestamp"]) + 600, max_block=int(head["number"]) + 20)
            signer = K.service_account("attester", self.dep.rpc_url, self.dep.chain_id)
            return "0x" + encode_attested_call(att, sign(att, self.dep.chain_id, signer), data).hex(), att.nonce

        def window() -> tuple[int, int, int]:
            used, cap, ends = self.guard.functions.capUsage().call()[2]
            return int(used), int(cap), int(ends)

        @self.step("6.1", "An outflow cap is a speed limit that attestations do not lift", "whale",
                   "Every BreachZero service is switched off, and the drill signs a valid attestation for each "
                   "call with the attester key itself: as if the screener approved everything, or its key had "
                   "been stolen. The clock is moved into a fresh outflow window. An account then takes out its own "
                   f"money, deposited long before that window, in withdrawals of {eth(CAP_CHUNK)}: large enough to "
                   "use an attestation each, small enough to need no hold. They are mined until one more would "
                   "take the window's total over the window cap, which is half of what the vault held when the "
                   "window opened. That one reverts with WindowOutflowCapExceeded, valid attestation and all. A "
                   "hold for the same amount is still accepted, and the account takes it back.")
        def _():
            self.screener.enabled = False
            self.verdicts.enabled = False
            if self.guardian is not None:
                self.guardian.enabled = False
            self.services("The screener, the verdict service and the guardian are switched off for this act. Its "
                          "attestations are signed by the drill itself with the attester key.")
            # Past the end of whatever window is open, so that the next guarded call opens a new one:
            # nothing counted so far, and no deposit of this account that could be netted off.
            self.warp(window_s + 1, "past the end of the current outflow window, into a fresh one")
            data = vault.encode_abi("withdraw", [CAP_CHUNK])
            deposit_before = int(vault.functions.balanceOf(self.whale).call())
            vault_before = int(w3.eth.get_balance(vault.address))
            counted_before, quoted, _ = window()    # no window is open: the cap the next one would get
            mined: list[tuple[Tx, int]] = []
            refused: tuple[Tx, int] | None = None
            opened: tuple[int, int, int] | None = None
            for n in range(1, quoted // CAP_CHUNK + 3):   # two more than can fit: the loop ends at the revert
                calldata, nonce = attested(self.whale, data)
                tx = self.tx(f"withdraw {eth(CAP_CHUNK)} with a valid attestation (number {n})", self.whale,
                             vault.address, calldata, twin="guarded",
                             call=f"attestedCall(attestation, signatures, withdraw({eth(CAP_CHUNK)}))",
                             watch=[self.new_treasury])
                if opened is None:
                    opened = window()               # the first withdrawal opened the window: its real cap
                if not tx.ok:
                    refused = (tx, nonce)
                    break
                mined.append((tx, nonce))
            total = CAP_CHUNK * len(mined)
            counted_after, cap_after, ends_after = window()
            fell = vault_before - int(w3.eth.get_balance(vault.address))
            cap = opened[1] if opened else quoted
            used_up = [bool(self.guard.functions.nonceUsed(nonce).call()) for _, nonce in mined]
            facts: dict[str, Any] = {
                "screener_on": bool(self.screener.enabled), "verdicts_on": bool(self.verdicts.enabled),
                "guardian_on": bool(self.guardian is not None and self.guardian.enabled),
                "chunk_wei": str(CAP_CHUNK), "attest_threshold_wei": str(attest_threshold),
                "hold_threshold_wei": str(hold_threshold), "account_deposit_wei": str(deposit_before),
                "window_cap_quoted_wei": str(quoted), "window_cap_wei": str(cap),
                "window_ends_at": opened[2] if opened else None, "counted_before_wei": str(counted_before),
                "counted_after_first_wei": str(opened[0]) if opened else None, "chunks_mined": len(mined),
                "mined_total_wei": str(total), "attestations_used": sum(used_up), "counted_after_wei": str(counted_after),
                "window_cap_after_wei": str(cap_after), "vault_before_wei": str(vault_before),
                "vault_fell_by_wei": str(fell), "expected_error": "WindowOutflowCapExceeded"}
            if refused is None:
                return False, (f"{len(mined)} withdrawals of {eth(CAP_CHUNK)} were mined and none reverted: the "
                               f"window cap of {eth(cap)} was not reached."), facts
            last, last_nonce = refused
            attempted, cap_named = int(last.args.get("attempted") or 0), int(last.args.get("cap") or 0)
            facts.update(refused_status=last.payload["status"], refused_error=last.error, attempted_wei=str(attempted),
                         cap_in_error_wei=str(cap_named), expected_attempted_wei=str(counted_before + total + CAP_CHUNK),
                         refused_attestation_used=bool(self.guard.functions.nonceUsed(last_nonce).call()))
            # The direct path is at its cap for this window. The hold path is not a direct exit, so it is open.
            request = self.tx(f"request a hold for {eth(CAP_CHUNK)}", self.whale, vault.address,
                              vault.encode_abi("requestWithdraw", [CAP_CHUNK]), twin="guarded",
                              call=f"requestWithdraw({eth(CAP_CHUNK)})")
            if not request.ok:
                facts.update(hold_request_status="reverted", hold_request_error=request.error)
                return False, (f"After the cap was reached the hold request reverted with "
                               f"{request.payload['error_text']}."), facts
            hold_id = self.hold_id(request)
            held = self.hold(hold_id)
            back = self.tx(f"cancelOwnHold({hold_id}) sent by the hold's own account", self.whale, vault.address,
                           vault.encode_abi("cancelOwnHold", [hold_id]), twin="guarded", call=f"cancelOwnHold({hold_id})")
            ended = self.hold(hold_id)
            deposit_after = int(vault.functions.balanceOf(self.whale).call())
            now = chain_now(w3)
            paused = int(self.guard.functions.pausedUntil(scope).call()) > now
            self.holds.append({"step": "6.1", "hold_id": hold_id, "account": self.name(held["account"]),
                               "amount_wei": str(held["amount"]), "forced": held["forced"],
                               "outcome": f"opened after the window cap was reached, {held['status']}; then taken "
                                          f"back by its own account, {ended['status']}"})
            facts.update(hold_id=hold_id, hold_status=held["status"], hold_amount_wei=str(held["amount"]),
                         hold_forced=held["forced"], hold_status_after=ended["status"],
                         account_deposit_after_wei=str(deposit_after),
                         pending_total_wei=str(self.guard.functions.pendingHoldTotal().call()), scope_paused=paused)
            ok = (not facts["screener_on"] and not facts["verdicts_on"] and not facts["guardian_on"] and not paused
                  and attest_threshold <= CAP_CHUNK < hold_threshold
                  and deposit_before >= counted_before + total + CAP_CHUNK      # it could have paid: the cap said no
                  and counted_before == 0 and opened is not None and opened[:2] == (CAP_CHUNK, quoted)
                  and len(mined) >= 1 and all(used_up) and total <= cap < total + CAP_CHUNK
                  and not last.ok and last.error == "WindowOutflowCapExceeded"
                  and attempted == counted_before + total + CAP_CHUNK and cap_named == cap
                  and not facts["refused_attestation_used"]
                  and (counted_after, cap_after, ends_after) == (total, cap, opened[2]) and fell == total
                  and held["status"] == "pending" and held["amount"] == CAP_CHUNK and not held["forced"]
                  and back.ok and ended["status"] == "cancelled" and deposit_after == deposit_before - total
                  and facts["pending_total_wei"] == "0")
            return ok, (f"The window cap was {eth(cap)}. {len(mined)} withdrawals of {eth(CAP_CHUNK)} were mined, "
                        f"{eth(total)} in all, and each used its attestation. The next one, with an attestation "
                        f"just as valid, {outcome(last)}: {eth(attempted)} would have left in this window against "
                        f"a cap of {eth(cap_named)}. The vault's balance fell by exactly {eth(fell)}. It is the "
                        "account's own money, and nothing was taken from anyone: the cap limits how fast value "
                        "leaves directly, whoever asks and whatever was signed. The hold path stayed open: hold "
                        f"{hold_id} for {eth(held['amount'])} was {held['status']}, and the account took it back "
                        f"({ended['status']})."), facts

        deposit = vault.encode_abi("deposit")
        withdraw = vault.encode_abi("withdraw", [SMALL])

        @self.step("6.2", "Money in and out in the same block", "attacker",
                   "Money that arrives and leaves within one block is the shape of a flash loan. An account does "
                   f"just that with its own {eth(ROUND_TRIP_IN)}: it deposits them and withdraws {eth(SMALL)}, and "
                   "both transactions are mined in one block (the sandbox's automatic mining is paused while they "
                   "are queued). On the open vault both go through. On the guarded vault the deposit is mined and "
                   "the withdrawal reverts with SameBlockRoundTrip: an account that put in "
                   f"{eth(attest_threshold)} or more during a block cannot take anything out in that block. "
                   "Nothing is taken from the account either: one block later the same withdrawal is mined.")
        def _():
            who, o, g = self.attacker, self.open_vault.address, vault.address
            open_in, open_out = self.in_one_block(who, [(o, deposit, ROUND_TRIP_IN), (o, withdraw, 0)])
            a = self.report(f"deposit {eth(ROUND_TRIP_IN)} (open twin)", open_in, twin="open", call="deposit()")
            b = self.report(f"withdraw {eth(SMALL)} in the same block (open twin)", open_out, twin="open",
                            call="withdraw(1 ETH)")
            guarded_in, guarded_out = self.in_one_block(who, [(g, deposit, ROUND_TRIP_IN), (g, withdraw, 0)])
            c = self.report(f"deposit {eth(ROUND_TRIP_IN)} (guarded twin)", guarded_in, twin="guarded", call="deposit()")
            d = self.report(f"withdraw {eth(SMALL)} in the same block (guarded twin)", guarded_out, twin="guarded",
                            call="withdraw(1 ETH)")
            later = self.tx(f"withdraw {eth(SMALL)} one block later (guarded twin)", who, g, withdraw, twin="guarded",
                            call="withdraw(1 ETH)")
            banned = str(d.args.get("account") or "")
            facts = {"deposit_wei": str(ROUND_TRIP_IN), "withdrawal_wei": str(SMALL),
                     "threshold_wei": str(attest_threshold), "open_deposit_status": a.payload["status"],
                     "open_withdrawal_status": b.payload["status"], "open_deposit_block": a.block,
                     "open_withdrawal_block": b.block, "open_same_block": a.block == b.block,
                     "guarded_deposit_status": c.payload["status"], "guarded_withdrawal_status": d.payload["status"],
                     "guarded_withdrawal_error": d.error, "expected_error": "SameBlockRoundTrip",
                     "banned_account": banned, "guarded_deposit_block": c.block, "guarded_withdrawal_block": d.block,
                     "guarded_same_block": c.block == d.block, "vault_rose_by_wei": str(c.delta(g) + d.delta(g)),
                     "later_status": later.payload["status"], "later_error": later.error, "later_block": later.block,
                     "later_received_wei": str(later.delta(who) if later.ok else 0)}
            ok = (ROUND_TRIP_IN >= attest_threshold and a.ok and b.ok and a.block == b.block
                  and c.ok and not d.ok and d.error == "SameBlockRoundTrip" and banned.lower() == who.lower()
                  and c.block == d.block and c.delta(g) == ROUND_TRIP_IN and d.delta(g) == 0
                  and later.ok and later.block == c.block + 1 and later.delta(who) == net(SMALL))
            return ok, (f"On the open twin the deposit {outcome(a)} and the withdrawal {outcome(b)}, both in block "
                        f"{a.block}. On the guarded twin the deposit {outcome(c)} and the withdrawal {outcome(d)}, "
                        f"both in block {c.block}"
                        + ("" if c.block == d.block else f" and {d.block}: NOT the same block")
                        + f". In block {later.block} the same withdrawal {outcome(later)}."), facts

        @self.step("6.3", "A small deposit does not arm the rule", "alice",
                   f"The rule is about size. A member deposits {eth(SMALL)} and withdraws {eth(SMALL)} in one block. "
                   f"That is under the {eth(attest_threshold)} at which the rule applies, so on the guarded vault "
                   "both transactions are mined, as ordinary small traffic should be.")
        def _():
            g = vault.address
            first, second = self.in_one_block(self.alice, [(g, deposit, SMALL), (g, withdraw, 0)])
            a = self.report(f"deposit {eth(SMALL)} (guarded twin)", first, twin="guarded", call="deposit()", legit=True)
            b = self.report(f"withdraw {eth(SMALL)} in the same block (guarded twin)", second, twin="guarded",
                            call="withdraw(1 ETH)", watch=[self.new_treasury], legit=True)
            received = b.delta(self.alice) if b.ok else 0
            facts = {"deposit_wei": str(SMALL), "withdrawal_wei": str(SMALL), "threshold_wei": str(attest_threshold),
                     "deposit_status": a.payload["status"], "withdrawal_status": b.payload["status"],
                     "withdrawal_error": b.error, "deposit_block": a.block, "withdrawal_block": b.block,
                     "same_block": a.block == b.block, "received_wei": str(received)}
            ok = SMALL < attest_threshold and a.ok and b.ok and a.block == b.block and received == net(SMALL)
            return ok, (f"The deposit {outcome(a)} and the withdrawal {outcome(b)}, both in block {a.block}"
                        + ("" if a.block == b.block else f" and {b.block}: NOT the same block")
                        + f". The member received {eth(received)}."), facts

    # ------------------------------------------------------------------ summary
    def summary(self) -> dict:
        by_id = {s.id: s for s in self.steps}

        def fact(step_id: str, key: str, default: Any = None) -> Any:
            step = by_id.get(step_id)
            return step.facts.get(key, default) if step else default

        def passed(*ids: str) -> bool:
            return all(i in by_id and by_id[i].ok for i in ids)

        def exploit(eid: str, title: str, kind: str, open_id: str, guarded_id: str, layer: int, note: str) -> dict:
            error = fact(guarded_id, "error")
            blocked = passed(guarded_id) and fact(guarded_id, "taken_wei") == "0"
            if not blocked:   # the note explains how it was stopped; say nothing of the kind when it was not
                note = f"Not shown as blocked in this run: step {guarded_id} did not pass or did not run."
            return {"id": eid, "title": title, "kind": kind, "layer": layer, "stopped_by": error,
                    "blocked": blocked, "note": note,
                    "open": {"step": open_id, "status": fact(open_id, "status"),
                             "taken_wei": fact(open_id, "taken_wei", "0"), "lost_wei": fact(open_id, "lost_wei", "0")},
                    "guarded": {"step": guarded_id, "status": fact(guarded_id, "status"), "error": error,
                                "error_text": fact(guarded_id, "error_text"),
                                "taken_wei": fact(guarded_id, "taken_wei", "0"),
                                "lost_wei": fact(guarded_id, "lost_wei", "0")}}

        exploits = [
            exploit("reentrancy", "Reentrancy drain", "theft", "1.1", "1.2", 2,
                    "The guard's lock refuses the second entry; the vault code still pays before it books."),
            exploit("rebate", "Loyalty rebate drain", "theft", "1.4", "1.5", 2,
                    "The solvency invariant is checked after every guarded call; the rebate is still unbooked."),
            exploit("price", "Flash-loan price manipulation", "theft", "1.6", "1.7", 2,
                    "The spot price is compared with the price feed before it is used; the lender still prices at spot."),
            exploit("split", "Large withdrawal split into small calls", "evasion", "1.8", "1.9", 3,
                    "Outflow is added up per transaction on-chain (layer 2), and the total needs the attestation one "
                    "large withdrawal would need (layer 3). No service was involved. On the open twin this is the "
                    "attacker's own deposit: a limit evaded, not a theft."),
        ]
        latencies = [s["latency_ms"] for s in self.screenings]
        approved = sum(1 for s in self.screenings if s["decision"] == "approve")
        pause = getattr(self, "_pause", None)
        liveness = [
            {"id": "offline", "title": "BreachZero offline delays an exit and cannot freeze it",
             "shown": passed("4.4", "4.5", "4.6", "4.7"), "steps": ["4.4", "4.5", "4.6", "4.7"],
             "detail": "With the screener and the verdict service off, a small withdrawal was mined, a larger exit "
                       "went into a hold, and after the delay a third party finalized it."},
            {"id": "one_veto", "title": "A verdict can stop a payout once, not for good",
             "shown": passed("4.8", "4.9", "4.10"), "steps": ["4.8", "4.9", "4.10"],
             "detail": "After one cancelled hold the same account's next hold, asked for two days later, was "
                       "forced: the contract refused a second cancellation and paid it out after the longer delay."},
            {"id": "own_cancel", "title": "An account can take its own pending hold back without any verdict, and "
                                          "that is not held against it",
             "shown": passed("4.11"), "steps": ["4.11"],
             "detail": "A stranger could not cancel the hold. Its own account could, with no verdict and no wait: "
                       "the amount was credited back inside the vault, nothing was paid out, and the account's next "
                       "hold was not forced."},
            {"id": "verdict_binding", "title": "A verdict applies only to the hold it was given for",
             "shown": passed("4.12"), "steps": ["4.12"],
             "detail": "An approval and a cancellation that named a hold by its number but carried the digest of "
                       "another hold were refused with HoldMismatch and changed nothing. The verdict that carried "
                       "the hold's own digest was accepted."},
            {"id": "bounded_pause", "title": "A pause covers one scope, ends on its own and cannot be renewed at once",
             "shown": passed("5.3", "5.4", "5.5", "5.6"), "steps": ["5.3", "5.4", "5.5", "5.6"],
             "detail": "Withdrawals were paused while deposits kept working, the pause expired without an unpause, "
                       "and a second pause inside the cooldown was refused by the contract."},
        ]
        threshold = eth(self.dep.config["attestThreshold"]) if getattr(self, "dep", None) else "the attestation threshold"
        liveness += [
            {"id": "window_cap", "title": "A valid attestation does not lift an outflow cap",
             "shown": passed("6.1"), "steps": ["6.1"],
             "detail": "With every service off and a valid attestation for every call, an account's withdrawals "
                       "were mined up to the window cap and the next one reverted with WindowOutflowCapExceeded. A "
                       "hold for the same amount was still accepted."},
            {"id": "same_block", "title": f"An account that put {threshold} or more in during a block cannot take "
                                          "anything out in that block",
             "shown": passed("6.2", "6.3"), "steps": ["6.2", "6.3"],
             "detail": "A withdrawal in the block of a larger deposit by the same account reverted with "
                       "SameBlockRoundTrip, with no service involved, and was mined one block later. The same pair "
                       "with a small deposit was mined in one block."},
        ]
        for item in liveness:
            if not item["shown"]:
                item["detail"] = (f"Not shown in this run: steps {', '.join(item['steps'])} did not all pass, "
                                  "or did not run.")
        cap_reached = any((tx["error"] or {}).get("name", "").endswith("OutflowCapExceeded")
                          for step in self.steps for tx in step.txs)
        return {
            "wording": WORDING,
            "exploits": exploits,
            "legitimate": {"passed": sum(1 for c in self.legit if c["status"] == "mined"), "total": len(self.legit),
                           "calls": list(self.legit)},
            "gas": list(self.gas_rows),
            "screener": {"requests": len(self.screenings), "approved": approved,
                         "declined": len(self.screenings) - approved,
                         "latency_ms": {"min": min(latencies), "median": int(statistics.median(latencies)),
                                        "max": max(latencies)} if latencies else None,
                         "decisions": list(self.screenings)},
            "holds": list(self.holds),
            "pause": {"scope": pause["scope"] if pause else None, "duration_s": pause["duration"] if pause else None,
                      "until": fact("5.3", "until"), "expired": bool(fact("5.5", "expired", False)) and passed("5.5"),
                      "second_refused": passed("5.6"), "refused_with": fact("5.6", "error")},
            "liveness": liveness,
            "limits": list(LIMITS) + ([] if cap_reached else [NO_CAP_REACHED]),
        }

    # ------------------------------------------------------------------ run
    def run(self) -> DrillResult:
        self.run_dir.mkdir(parents=True, exist_ok=True)
        events.emit("drill.setup", label="Starting a local chain and deploying the demo contracts")
        with SandboxChain() as chain:
            self.setup(chain)
            try:
                for act in (self.act1, self.act2, self.act3, self.act4, self.act5, self.act6):
                    act()
            except _Stopped:
                self.stopped = True
        summary = self.summary()
        ok = not self.stopped and bool(self.steps) and all(s.ok for s in self.steps)
        result = DrillResult(ok=ok, steps=self.steps, summary=summary, stopped=self.stopped, info=self.info)
        events.emit("firewall.finished", ok=ok, stopped=self.stopped, steps_total=len(self.steps),
                    steps_passed=sum(1 for s in self.steps if s.ok), summary=summary)
        try:
            (self.run_dir / "result.json").write_text(json.dumps(result.to_json(), indent=2, default=str) + "\n")
        except OSError:
            pass   # the result is returned and was emitted; a copy on disk is a convenience
        return result


def run_drill(run_dir: Path, *, pace_s: float = 0.6, stop: threading.Event | None = None,
              on_ready: Callable[[dict], None] | None = None) -> DrillResult:
    """Run the whole drill on a fresh sandbox chain and return what happened.

    `pace_s` is the pause after each step (a quarter of it after each transaction), for an audience;
    0 runs flat out. `stop` ends the drill between two steps; the result then says `stopped`.
    `on_ready` gets the `firewall.started` payload once the contracts are deployed.
    Raises when the sandbox itself cannot be set up (no Anvil, contracts not built).
    """
    return _Drill(Path(run_dir), pace_s, stop or threading.Event(), on_ready).run()


# ------------------------------------------------------------------ terminal rendering
def console_sink(console: Any, verbose: bool = False) -> Callable[[str, dict], None]:
    """An event sink that prints the drill as it happens (`breachzero firewall drill`)."""
    from rich.markup import escape
    from rich.panel import Panel
    from rich.table import Table

    def line(text: str) -> None:
        console.print(text, highlight=False)

    def on_event(kind: str, d: dict) -> None:
        if kind == "drill.setup":
            line(f"[dim]{escape(d['label'])} ...[/]")
        elif kind == "firewall.started":
            t = Table("contract", "what", "twin", "address", title=f"Sandbox chain {d['chain_id']} (local Anvil)")
            for c in d["contracts"]:
                t.add_row(c["name"], c["kind"], c["twin"] or "", c["address"])
            console.print(t)
            cfg = d["config"]
            ceiling = int(cfg.get("capCeiling") or 0)
            line(f"guard: attestation from [bold]{eth(cfg['attestThreshold'])}[/], hold from "
                 f"[bold]{eth(cfg['holdThreshold'])}[/], caps {cfg['txCapBps'] / 100:g}% per transaction, "
                 f"{cfg['blockCapBps'] / 100:g}% per block, {cfg['windowCapBps'] / 100:g}% per window of "
                 f"{cfg['windowSeconds']} s, each of the balance the window opened on (at least "
                 f"{eth(cfg.get('capFloor') or 0)}, {'at most ' + eth(ceiling) if ceiling else 'no ceiling'}), "
                 f"hold delay {cfg['holdDelay']} s (forced {cfg['forcedHoldDelay']} s), pause at most "
                 f"{cfg['maxPauseDuration']} s")
        elif kind == "drill.act":
            console.print()
            console.print(Panel(escape(d["summary"]), title=f"Act {d['act']} · layer {d['layer']} · {escape(d['title'])}",
                                title_align="left", border_style="cyan"))
        elif kind == "drill.step":
            line(f"\n[bold]{d['id']}  {escape(d['title'])}[/]  [dim]({escape(d['actor'])})[/]")
            line(f"     [dim]expected:[/] {escape(d['expected'])}")
        elif kind == "firewall.tx":
            mark = "[green]mined[/]" if d["status"] == "mined" else f"[yellow]reverted[/] {escape(d['error_text'] or '')}"
            line(f"     [dim]tx[/]  {escape(d['label'])} [dim]->[/] {mark} [dim]· gas {d['gas_used']}[/]")
            if verbose:
                for b in d["balances"]:
                    if int(b["delta_wei"]):
                        line(f"          [dim]{escape(b['name'])}: {'+' if int(b['delta_wei']) > 0 else '-'}"
                             f"{eth(abs(int(b['delta_wei'])))}[/]")
        elif kind == "firewall.decision":
            dec = d["decision"]
            codes = ", ".join(r["code"] for r in dec["reasons"]) or "no objection"
            colour = "green" if dec["decision"] == "approve" else "yellow"
            line(f"     [dim]screener[/]  [{colour}]{dec['decision']}[/] {escape(str(dec['function']))} "
                 f"[dim]({escape(codes)}"
                 + (f"; route: {dec['route']}" if dec["route"] else "") + f") · {dec['latency_ms']} ms[/]")
        elif kind == "firewall.hold":
            h = d["hold"]
            line(f"     [dim]verdict service[/]  sees hold {h['hold_id']} for {eth(h['amount_wei'])}"
                 + (" [dim](forced)[/]" if h["forced"] else ""))
        elif kind == "firewall.verdict":
            v = d["verdict"]
            line(f"     [dim]verdict service[/]  [bold]{v['verdict']}[/] hold {v['hold_id']} "
                 f"[dim]({escape(', '.join(r['code'] for r in v['reasons']))})[/]")
        elif kind == "firewall.release":
            line(f"     [dim]release[/]  {escape(d['release']['outcome'])}")
        elif kind == "monitor.alert":
            a = d["alert"]
            line(f"     [dim]monitor[/]  [red]{a['severity']}[/] {a['detector']}: {escape(a['title'])}")
        elif kind in ("firewall.pause", "firewall.watch"):
            line(f"     [dim]guardian[/]  [bold]{d['action']['action']}[/]: {escape(d['action']['outcome'])}")
        elif kind == "firewall.services":
            state = ", ".join(f"{n} {'on' if d[n] else 'off'}" for n in ("screener", "verdicts", "guardian"))
            line(f"     [dim]services[/]  {escape(d['note'])} [dim]({state})[/]")
        elif kind == "firewall.clock":
            line(f"     [dim]clock[/]  moved forward {d['advanced_s']} s, {escape(d['reason'])}")
        elif kind == "drill.result":
            line(f"     {'[green]PASS[/]' if d['ok'] else '[red]FAIL[/]'}  {escape(d['observed'])}")
        elif kind == "firewall.finished":
            _print_summary(console, d)

    return on_event


def _print_summary(console: Any, d: dict) -> None:
    from rich.table import Table

    s = d["summary"]
    console.print()
    console.rule("Summary")
    t = Table("exploit", "open twin", "guarded twin", "stopped by", "layer", title="Exploit attempts in this run")
    for e in s["exploits"]:
        lost = f"lost {eth(e['open']['lost_wei'])}" if e["kind"] == "theft" else \
            f"{eth(e['open']['taken_wei'])} left unchecked (own deposit)"
        guarded = f"{e['guarded']['status']}, lost {eth(e['guarded']['lost_wei'])}"
        t.add_row(e["title"], lost if e["open"]["status"] else "not run",
                  guarded if e["guarded"]["status"] else "not run", e["stopped_by"] or "-", str(e["layer"]))
    console.print(t)
    leg = s["legitimate"]
    console.print(f"Legitimate calls on the guarded twin: [bold]{leg['passed']} of {leg['total']}[/] were mined.",
                  highlight=False)
    g = Table("call", "open twin", "guarded twin", "overhead", "note", title="Gas used by the same call")
    for row in s["gas"]:
        pct = f" ({row['overhead_pct']:+.1f}%)" if row["overhead_pct"] is not None else ""
        g.add_row(row["call"], str(row["open_gas"]), str(row["guarded_gas"]), f"{row['overhead_gas']:+d}{pct}",
                  row["note"])
    console.print(g)
    scr = s["screener"]
    if scr["latency_ms"]:
        lat = scr["latency_ms"]
        console.print(f"Screener: {scr['requests']} requests, {scr['approved']} approved, {scr['declined']} declined; "
                      f"latency {lat['min']} to {lat['max']} ms (median {lat['median']} ms) on a local fork.",
                      highlight=False)
    h = Table("hold", "account", "amount", "what happened", title="Holds")
    for row in s["holds"]:
        h.add_row(str(row["hold_id"]), row["account"], eth(row["amount_wei"]), row["outcome"])
    console.print(h)
    live = Table("enforced by the contract itself", "shown", "steps")
    for fact in s["liveness"]:
        live.add_row(fact["title"], "[green]yes[/]" if fact["shown"] else "[red]no[/]", ", ".join(fact["steps"]))
    console.print(live)
    console.print("[dim]What this run does not show:[/]")
    for item in s["limits"]:
        console.print(f"[dim]  - {item}[/]", highlight=False)
    verdict = "[green]every step behaved as the story says[/]" if d["ok"] else \
        ("[yellow]stopped early[/]" if d["stopped"] else "[red]some steps did not behave as the story says[/]")
    console.print(f"\n{d['steps_passed']} of {d['steps_total']} steps passed: {verdict}.", highlight=False)
    console.print(s["wording"], highlight=False)
