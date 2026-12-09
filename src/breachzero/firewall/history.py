"""Replays a contract's real transaction history against its guarded twin.

Every firewall vendor quotes a false-positive rate and none says how it was measured. Layer 1
already replays the audit's own tests against the guard; this module replays what users really
did. It takes an unprotected contract that is live on a chain, collects every transaction that
touched it, deploys the guarded twin on a private fork taken just before the contract was created
and sends the same transactions again, in the same blocks and at the same timestamps. The result
is one measured number per protocol: of the transactions that went through historically, how many
would the guard have blocked, and next to it how many would have needed an attestation or the hold
path and how many passed untouched.

How it stays honest:

- The original grouping into blocks and the original timestamps are kept. The guard has a
  same-block rule and time windows, so flattening history into one transaction per block would
  hide exactly the cases it exists for.
- The twin's outflow windows fall where the replayed calls put them. All three caps of the guard
  are measured against what the contract held when the current window opened, a window opens
  with the first guarded call after the previous one ended, and what an account put in during a
  window is not counted against the caps when it takes it out again. With the original timestamps
  kept, each window opens at the call that would have opened it, on the balance the twin has at
  that moment. The first window opens with the twin's first guarded call, as a rule on an empty
  contract: until it ends every cap is the configured floor. That is what a guard deployed at the
  same moment would have done, so it is replayed and not corrected, and a transaction that met a
  cap which was the floor is marked (`cap_was_floor`) and counted in the report's notes.
- A guard that asks for an attestation or a hold has not refused the call, so those are their own
  classes and are never counted as blocked.
- Once one transaction is blocked or diverted the twin's state is no longer the state history had.
  A later transaction that then fails for a reason that is not a guard error is `diverged`, not
  `blocked`, and the report names the first transaction that caused the divergence. Every row after
  that point is marked, whatever its result.
- A transaction that fails for a reason that is not a guard error although nothing before it was
  blocked is `not_reproduced`: the replay could not rebuild its surroundings (a contract on its
  way is missing, a call never reached the twin). It is counted on its own, never as a pass and
  never as a block.
- Where the twin sits decides how a call that arrived through another contract is replayed. When
  the original was created by an ordinary transaction, the twin is deployed by the same sender with
  the same nonce, so it lands at the SAME address: every transaction is then re-sent unchanged from
  its original sender, routed ones included, and the contracts on the way are re-created from
  their own creation transactions. When the address cannot be reproduced (or `placement` is
  "relocated"), the twin sits elsewhere: direct calls are pointed at it and a routed call is
  replayed as the inner call, sent from the intermediate contract's address by impersonation. That
  second method does not run the intermediate contract's code, so callbacks, re-entrancy and
  several calls made in one transaction are not reproduced. Routed transactions are counted
  separately either way.
- Legitimate history says nothing about how many attacks the guard would stop. That is what the
  exploit replay of the audit measures. Whether a blocked transaction was a false positive depends
  on whether the traffic was legitimate, which this tool cannot know.

Nothing is ever sent to the chain the history is read from: it is read through its RPC, and every
transaction of the replay goes to a throwaway local fork.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Literal, Sequence

import rlp
from eth_abi import decode as abi_decode
from eth_account.signers.local import LocalAccount
from eth_utils.abi import abi_to_signature
from pydantic import BaseModel, Field
from web3 import Web3

from breachzero import events
from breachzero.firewall import abi as A
from breachzero.firewall import deploy as DEP
from breachzero.firewall.fork import Fork, ForkError
from breachzero.firewall.screener import DEMO_PRIVILEGED, DEMO_PROBES, HOLD_ERRORS, GuardedContract, Screener
from breachzero.models import utcnow
from breachzero.monitor import detectors as D

REPORT_VERSION = 1
# Empty blocks between two transactions are mined so that block numbers match the original ones
# (the screener judges a calling contract by its age in blocks). About 0.1 ms each on Anvil, so a
# long quiet stretch is shortened to this many and the report says so.
MAX_GAP_BLOCKS = 5_000
# A replayed block has to hold every transaction the original block held, each with more gas than
# it originally had: the guard's checks cost gas the original transaction never budgeted for.
BLOCK_GAS_LIMIT = 2_000_000_000
GAS_FACTOR, GAS_HEADROOM, CREATE_GAS = 3, 1_000_000, 12_000_000

Result = Literal["passes", "needs_attestation", "needs_hold", "blocked", "diverged", "not_reproduced",
                 "failed_originally"]
# The classes of a transaction that succeeded originally, mildest first. A transaction replayed as
# several calls takes the gravest class among them.
CLASSES: tuple[str, ...] = ("passes", "not_reproduced", "diverged", "needs_attestation", "needs_hold", "blocked")


class HistoryError(RuntimeError):
    """The history could not be collected or the replay could not be set up."""


# ------------------------------------------------------------------ the collected history
class Call(BaseModel):
    """One call into the protected contract. For a direct transaction it is the transaction."""

    caller: str = Field(description="msg.sender of the call: the user, or the contract in between")
    input: str
    value: str = Field("0", description="wei, decimal")
    ok: bool = Field(description="the call itself returned without reverting")
    nested: int = Field(0, description="further calls into the contract made while this one ran")


class HistoricTx(BaseModel):
    hash: str
    block: int
    index: int
    timestamp: int
    sender: str
    to: str | None
    nonce: int
    input: str
    value: str = "0"
    gas: int
    ok: bool
    # direct: sent to the contract. routed: reached it through another contract (seen in the trace).
    # supporting: never touched it, but created a contract that later calls it.
    kind: Literal["direct", "routed", "supporting"]
    calls: list[Call] = Field(default_factory=list, description="top-most calls into the contract")
    path: list[str] = Field(default_factory=list, description="routed: the contracts between sender and contract")
    created: str | None = Field(None, description="the contract this transaction itself created")


class Creation(BaseModel):
    tx: str
    block: int
    index: int
    timestamp: int
    creator: str = Field(description="msg.sender of the constructor")
    nonce: int | None = Field(None, description="nonce of the creating transaction; none when a contract created it")
    top_level: bool = Field(description="created by the transaction itself, not by a contract it called")
    input: str = Field(description="creation code followed by the constructor arguments")
    value: str = "0"


class History(BaseModel):
    """Everything that touched one contract from its creation to `to_block`, in chain order."""

    chain_id: int
    address: str
    creation: Creation
    to_block: int
    transactions: list[HistoricTx] = Field(default_factory=list)
    scanned: dict[str, int] = Field(default_factory=dict)


def _connect(rpc_url: str) -> Web3:
    return Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": 60}))


def _hex(value: Any) -> str:
    return value if isinstance(value, str) else Web3.to_hex(value)


def _trace(w3: Web3, tx_hash: str) -> dict:
    res = w3.provider.make_request("debug_traceTransaction", [tx_hash, {"tracer": "callTracer"}])
    if "error" in res or not isinstance(res.get("result"), dict):
        raise HistoryError(f"the node does not serve a call trace for {tx_hash} ({res.get('error')}); calls that "
                           "reach the contract through another contract are only visible in traces")
    return res["result"]


def _matches(frame: dict, target: str) -> bool:
    # A STATICCALL reads and a DELEGATECALL runs the contract's code on someone else's state:
    # neither is a call the contract's own guard would see as a state-changing entry.
    return (frame.get("to") or "").lower() == target and (frame.get("type") or "").upper() in ("CALL", "CALLCODE")


def _count(frame: dict, target: str) -> int:
    return sum(int(_matches(c, target)) + _count(c, target) for c in frame.get("calls") or [])


def calls_into(trace: dict, target: str) -> tuple[list[Call], list[str]]:
    """The top-most calls into `target` in one call tree, and every contract on the way to them.

    A call made while another call into the contract is still running (a re-entry) is part of that
    outer call and is counted in its `nested`, not listed on its own.
    """
    target = target.lower()
    calls: list[Call] = []
    path: list[str] = []

    def walk(frame: dict, above: list[str], alive: bool) -> None:
        for child in frame.get("calls") or []:
            ok = alive and not child.get("error")
            if _matches(child, target):
                calls.append(Call(caller=Web3.to_checksum_address(child["from"]), input=child.get("input") or "0x",
                                  value=str(int(child.get("value") or "0x0", 16)), ok=ok, nested=_count(child, target)))
                path.extend(a for a in above if a not in path)
            else:
                to = child.get("to")
                walk(child, above + [Web3.to_checksum_address(to)] if to else above, ok)

    root_to = trace.get("to")
    walk(trace, [Web3.to_checksum_address(root_to)] if root_to else [], not trace.get("error"))
    return calls, path


def _block_receipts(w3: Web3, number: int, txs: Sequence[Any]) -> dict[int, dict]:
    res = w3.provider.make_request("eth_getBlockReceipts", [hex(number)])
    if isinstance(res.get("result"), list):
        return {int(r["transactionIndex"], 16): {
            "status": int(r.get("status") or "0x0", 16),
            "contractAddress": Web3.to_checksum_address(r["contractAddress"]) if r.get("contractAddress") else None}
            for r in res["result"]}
    out = {}
    for tx in txs:   # a node without the batch method
        r = w3.eth.get_transaction_receipt(tx["hash"])
        out[int(r["transactionIndex"])] = {"status": int(r["status"]), "contractAddress": r.get("contractAddress")}
    return out


def _find_creation(w3: Web3, target: str, first: int, last: int, creation_tx: str | None) -> Creation:
    if creation_tx is not None:
        number = int(w3.eth.get_transaction(creation_tx)["blockNumber"])
    else:
        if not w3.eth.get_code(target, block_identifier=last):
            raise HistoryError(f"{target} has no code at block {last}")
        lo, hi = first, last          # the first block at whose end the contract has code
        while lo < hi:
            mid = (lo + hi) // 2
            if w3.eth.get_code(target, block_identifier=mid):
                hi = mid
            else:
                lo = mid + 1
        number = lo
    block = w3.eth.get_block(number, full_transactions=True)
    receipts = _block_receipts(w3, number, block["transactions"])
    for tx in block["transactions"]:
        index = int(tx["transactionIndex"])
        if creation_tx is not None and _hex(tx["hash"]).lower() != creation_tx.lower():
            continue
        common = dict(tx=_hex(tx["hash"]), block=number, index=index, timestamp=int(block["timestamp"]))
        created = receipts[index]["contractAddress"]
        if created and created.lower() == target.lower():
            return Creation(**common, creator=tx["from"], nonce=int(tx["nonce"]), top_level=True,
                            input=_hex(tx["input"]), value=str(int(tx["value"])))
        if receipts[index]["status"] != 1:
            continue
        stack = [_trace(w3, _hex(tx["hash"]))]
        while stack:          # a factory: the creation is a frame inside the transaction
            frame = stack.pop()
            if (frame.get("type") or "").upper() in ("CREATE", "CREATE2") and (frame.get("to") or "").lower() == target.lower():
                return Creation(**common, creator=Web3.to_checksum_address(frame["from"]), nonce=None, top_level=False,
                                input=frame.get("input") or "0x", value=str(int(frame.get("value") or "0x0", 16)))
            stack.extend(frame.get("calls") or [])
    raise HistoryError(f"no transaction in block {number} created {target}. The history has to start at the "
                       "contract's creation: the twin starts empty, as the original did.")


def collect_history(rpc_url: str, address: str, *, from_block: int | None = None, to_block: int | None = None,
                    creation_tx: str | None = None, tx_hashes: Sequence[str] | None = None) -> History:
    """Collect every transaction that touched `address`, from its creation to `to_block` (default: latest).

    Read-only. Without `tx_hashes` every transaction of every block in the range is looked at, and
    every one that was not sent to the contract itself is traced, because a call that arrives
    through another contract shows nowhere else. That is cheap on a development chain and far too
    slow on a public one: there, pass `tx_hashes` (from an indexer: every transaction that touched
    the contract, plus the creation transactions of the contracts that call it) and only those are
    read. `from_block` is only a lower bound for the search for the creation block.
    """
    w3 = _connect(rpc_url)
    target = Web3.to_checksum_address(address)
    last = int(w3.eth.block_number) if to_block is None else int(to_block)
    creation = _find_creation(w3, target, int(from_block or 0), last, creation_tx)
    scanned = {"blocks": 0, "transactions": 0, "traced": 0}
    found: list[HistoricTx] = []

    def look(tx: Any, receipt: dict, stamp: int) -> None:
        number, index = int(tx["blockNumber"]), int(tx["transactionIndex"])
        if (number, index) <= (creation.block, creation.index) or number > last:
            return
        scanned["transactions"] += 1
        tx_hash, to = _hex(tx["hash"]), tx.get("to")
        item = dict(hash=tx_hash, block=number, index=index, timestamp=stamp, sender=tx["from"], to=to,
                    nonce=int(tx["nonce"]), input=_hex(tx["input"]), value=str(int(tx["value"])), gas=int(tx["gas"]),
                    ok=receipt["status"] == 1, created=receipt.get("contractAddress"))
        if to and to.lower() == target.lower():
            found.append(HistoricTx(**item, kind="direct", calls=[Call(caller=tx["from"], input=item["input"],
                                                                         value=item["value"], ok=item["ok"])]))
            return
        scanned["traced"] += 1
        calls, path = calls_into(_trace(w3, tx_hash), target)
        if calls:
            found.append(HistoricTx(**item, kind="routed", calls=calls, path=path))
        elif item["created"] and item["ok"]:
            found.append(HistoricTx(**item, kind="supporting"))     # kept below only if something routes through it

    if tx_hashes is None:
        for number in range(creation.block, last + 1):
            block = w3.eth.get_block(number, full_transactions=True)
            scanned["blocks"] += 1
            if not block["transactions"]:
                continue
            receipts = _block_receipts(w3, number, block["transactions"])
            for tx in block["transactions"]:
                look(tx, receipts[int(tx["transactionIndex"])], int(block["timestamp"]))
    else:
        stamps: dict[int, int] = {}
        for tx_hash in tx_hashes:
            tx = w3.eth.get_transaction(tx_hash)
            receipt = w3.eth.get_transaction_receipt(tx_hash)
            number = int(tx["blockNumber"])
            if number not in stamps:
                stamps[number] = int(w3.eth.get_block(number)["timestamp"])
                scanned["blocks"] += 1
            look(tx, {"status": int(receipt["status"]), "contractAddress": receipt.get("contractAddress")}, stamps[number])
        found.sort(key=lambda t: (t.block, t.index))

    on_the_way = {a.lower() for t in found if t.kind == "routed" for a in t.path}
    kept = [t for t in found if t.kind != "supporting" or (t.created or "").lower() in on_the_way]
    return History(chain_id=int(w3.eth.chain_id), address=target, creation=creation, to_block=last, transactions=kept,
                   scanned=scanned)


# ------------------------------------------------------------------ the twin
@dataclass
class Twin:
    """The guarded contract to replay against: what to deploy, and what the screener has to know about it."""

    name: str
    abi: list[dict]
    bytecode: str                                   # creation code, without constructor arguments
    constructor_args: tuple = ()                    # structs as positional tuples (see deploy.config_tuple)
    privileged: list[str] = field(default_factory=list)   # signatures behind `guardedPrivileged`, for the screener
    view_probes: list[str] | None = None

    @classmethod
    def from_artifact(cls, name: str, constructor_args: Sequence[Any] = (), *, source: str | None = None,
                      privileged: Sequence[str] = (), view_probes: list[str] | None = None) -> "Twin":
        """A twin built by Foundry in `contracts/out` (the demo twins, or a layer 1 twin compiled there)."""
        return cls(name=name, abi=A.abi(name, source), bytecode=A.bytecode(name, source),
                   constructor_args=tuple(constructor_args), privileged=list(privileged), view_probes=view_probes)

    def creation_code(self) -> str:
        return Web3().eth.contract(abi=self.abi, bytecode=self.bytecode).constructor(*self.constructor_args).data_in_transaction


def original_constructor_args(history: History, abi: list[dict], bytecode: str) -> tuple:
    """The constructor arguments the original was deployed with, read from its creation transaction."""
    code = bytecode.removeprefix("0x").lower()
    sent = history.creation.input.removeprefix("0x").lower()
    if not sent.startswith(code):
        raise HistoryError(f"{history.address} was not created from the given creation code")
    inputs = next((i.get("inputs", []) for i in abi if i.get("type") == "constructor"), [])
    return tuple(abi_decode([A._canonical(i) for i in inputs], bytes.fromhex(sent[len(code):]))) if inputs else ()


def demo_vault_twin(history: History, roles: dict[str, str], *, config: dict | None = None,
                    attesters: Sequence[str] | None = None, quorum: int = 1,
                    config_delay: int = DEP.CONFIG_DELAY) -> Twin:
    """`GuardedVault` with the constructor arguments the `OpenVault` in `history` was created with.

    `roles` names governance, verdictSigner, guardian and attester (the sandbox roles of
    `deploy.sandbox_roles`); `config` overrides fields of `deploy.DEMO_CONFIG`.
    """
    fee_recipient, = original_constructor_args(history, A.abi("OpenVault"), A.bytecode("OpenVault"))
    cfg = {**DEP.DEMO_CONFIG, **(config or {})}
    args = (Web3.to_checksum_address(fee_recipient),
            DEP.roles_tuple(DEP.roles_struct(roles, list(attesters) if attesters else None, quorum)),
            DEP.config_tuple(cfg), int(config_delay))
    return Twin.from_artifact("GuardedVault", args, privileged=DEMO_PRIVILEGED["GuardedVault"],
                              view_probes=DEMO_PROBES["GuardedVault"])


# ------------------------------------------------------------------ the report
class TxRow(BaseModel):
    hash: str
    block: int
    index: int
    timestamp: int
    sender: str
    to: str | None
    route: Literal["direct", "routed"]
    function: str = Field(description="the function called on the protected contract")
    entry: str | None = Field(None, description="routed: what the sender called instead")
    value_wei: str = "0"
    original: Literal["success", "failed"]
    twin: Literal["success", "reverted", "not_sent"]
    result: Result
    guard_error: str | None = Field(None, description="name of the guard error, e.g. SameBlockRoundTrip")
    guard_error_detail: str | None = None
    cap_was_floor: bool = Field(False, description="a cap error whose cap was the configured floor, not a percentage")
    twin_error: str | None = Field(None, description="why it failed on the twin when that was not a guard error")
    caught: bool = Field(False, description="the guard reverted a call inside a transaction that itself went through")
    after_divergence: bool = Field(False, description="replayed on a state that no longer matches history")
    diverged_after: str | None = Field(None, description="for a diverged row: the first transaction that changed the state")
    screener: dict | None = None
    replay: list[dict] = Field(default_factory=list, description="the transactions sent on the fork for this row")
    notes: list[str] = Field(default_factory=list)


class ReplayReport(BaseModel):
    version: int = REPORT_VERSION
    kind: str = "history_replay"
    generated_at: str
    source: dict[str, Any]
    twin: dict[str, Any]
    guard: dict[str, Any]
    options: dict[str, Any]
    counts: dict[str, int]
    headline: dict[str, Any]
    by_route: dict[str, dict[str, int]]
    guard_errors: dict[str, int]
    screener: dict[str, Any] | None = None
    divergence: dict[str, Any]
    transactions: list[TxRow]
    supporting: list[dict[str, Any]] = Field(default_factory=list)
    caveats: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)

    def to_json(self) -> dict:
        return self.model_dump(mode="json")

    def text(self) -> str:
        return render_text(self)


def guard_error_names() -> set[str]:
    """The custom errors of `IBreachZeroGuard`: a revert with one of these is the guard speaking."""
    return {i["name"] for i in A.guard_abi() if i.get("type") == "error"}


def class_of(guard_error: str) -> str:
    """Which class a guard error puts a historically successful transaction in."""
    if guard_error == "AttestationRequired":
        return "needs_attestation"     # not refused: the guard asks for a screener signature
    if guard_error in HOLD_ERRORS:
        return "needs_hold"            # not refused: the exit is delayed through the hold path
    return "blocked"


# ------------------------------------------------------------------ the replay
@dataclass
class _Unit:
    """One transaction to send on the fork."""

    sender: str
    to: str | None
    data: str
    value: int
    gas: int
    pin_nonce: int | None = None      # a creation that has to land at its original address
    expect_created: str | None = None


@dataclass
class _Sent:
    unit: _Unit
    tx_hash: str | None = None
    refused: str | None = None        # the node did not accept it (it was never mined)
    ok: bool = False
    block: int = 0
    timestamp: int = 0
    created: str | None = None
    revert: dict | None = None        # decoded revert data of the transaction
    guard: dict | None = None         # the guard error that reverted in it, with the call it reverted
    missed: bool = False              # a routed transaction that went through without ever calling the twin
    attested: bool = False            # sent as attestedCall with a screener approval
    notes: list[str] = field(default_factory=list)


def _create_address(sender: str, nonce: int) -> str:
    return Web3.to_checksum_address(Web3.keccak(rlp.encode([bytes.fromhex(sender[2:]), nonce]))[12:])


def guard_revert(trace: dict | None, names: set[str]) -> dict | None:
    """The guard error that reverted somewhere in a transaction, read from its call trace.

    Returns the error, the call it reverted and whether that revert took the whole transaction
    down (`to_root`) or was caught on the way up. A revert that takes the transaction down is
    preferred over one that was caught. A contract that replaces the revert data on the way up
    does not hide it: what counts is the unbroken chain of reverted calls, not the data at the top.
    """
    if not trace:
        return None
    found: list[dict] = []

    def walk(frame: dict, to_root: bool) -> None:
        failed = bool(frame.get("error"))
        to_root = to_root and failed
        children = frame.get("calls") or []
        err = A.decode_error(frame.get("output")) if failed else None
        if err and err["name"] in names:
            # The same data on a child means this frame only passed it on.
            if not any(c.get("error") and c.get("output") == frame.get("output") for c in children):
                found.append({"name": err["name"], "args": err.get("args", {}), "text": A.describe_error(err),
                              "to_root": to_root, "caller": frame.get("from"), "input": frame.get("input") or "0x",
                              "value": int(frame.get("value") or "0x0", 16)})
        for child in children:
            walk(child, to_root)

    walk(trace, True)
    return next((f for f in found if f["to_root"]), found[0] if found else None)


class _Replay:
    def __init__(self, rpc_url: str, history: History, twin: Twin, *, screen: bool, attesters: Sequence[LocalAccount] | None,
                 placement: str, max_gap_blocks: int, labels: dict[str, str] | None, thresholds: dict | None):
        if placement not in ("auto", "relocated"):
            raise ValueError("placement is 'auto' or 'relocated'")
        self.rpc_url, self.history, self.twin = rpc_url, history, twin
        self.screen, self.attesters, self.placement = screen, attesters, placement
        self.max_gap, self.thresholds = int(max_gap_blocks), thresholds
        self.labels = {a.lower(): n for n, a in (labels or {}).items()}
        self.source = _connect(rpc_url)
        self.names = guard_error_names()
        self.functions = {D.selector(sig): sig for sig in
                          (abi_to_signature(i) for i in twin.abi if i.get("type") == "function")}
        self.fork: Fork | None = None
        self.same_address = False
        self.twin_address = ""
        self.twin_unit: _Unit | None = None
        self.guard: dict[str, Any] = {}
        self.offset = 0                     # original block number minus fork block number
        self.shortened: list[dict] = []     # gaps that were not mined in full
        self.skewed = 0                     # blocks whose original timestamp could not be kept
        self.funded: dict[str, int] = {}
        self.rows: list[TxRow] = []
        self.supporting: list[dict] = []
        self.first_cause: TxRow | None = None
        self.notes: list[str] = []
        self.end_balance = 0
        self._screener: Screener | None = None

    # ------------------------------------------------------------------ fork plumbing
    def _rpc(self, method: str, params: list | None = None) -> Any:
        assert self.fork is not None
        return self.fork.rpc(method, params)

    def _start(self) -> None:
        last: Exception | None = None
        for _ in range(2):      # a fork can lose the race for its port; one more try is cheap
            fork = Fork(self.rpc_url, block=self.history.creation.block - 1)
            try:
                self.fork = fork.start()
                break
            except ForkError as e:
                last = e
                fork.stop()
        else:
            raise HistoryError(f"the private fork did not start: {last}")
        self._rpc("evm_setAutomine", [False])       # blocks are mined by hand, one per original block
        self._rpc("evm_setBlockGasLimit", [hex(BLOCK_GAS_LIMIT)])
        self._place_twin()

    def _place_twin(self) -> None:
        """Decide where the twin will sit and build its creation transaction."""
        c, w3 = self.history.creation, self.fork.w3
        if w3.eth.get_code(Web3.to_checksum_address(self.history.address)):
            raise HistoryError("the original contract already exists at the fork point")
        on_fork = int(w3.eth.get_transaction_count(Web3.to_checksum_address(c.creator)))
        if c.top_level and c.nonce is not None:
            # Same sender, same nonce: CREATE gives the same address whatever the code is.
            nonce = c.nonce if self.placement == "auto" else c.nonce + 1
        else:
            nonce = on_fork       # created by a contract: its nonce at that moment is not on record
        self.twin_address = _create_address(c.creator, nonce)
        self.same_address = self.twin_address.lower() == self.history.address.lower()
        self.twin_unit = _Unit(sender=c.creator, to=None, data=self.twin.creation_code(), value=int(c.value),
                               gas=CREATE_GAS, pin_nonce=nonce, expect_created=self.twin_address)

    def _set_time(self, stamp: int) -> int:
        """Give the next block the original timestamp. A chain never runs backwards, so when the
        fork is already past it (it should not be) the block keeps the fork's time and is counted."""
        now = self.fork.now()
        if stamp < now:
            self.skewed += 1
        self._rpc("evm_setNextBlockTimestamp", [hex(max(stamp, now))])
        return max(stamp, now)

    def _advance(self, number: int) -> None:
        """Mine empty blocks until the next block of the fork stands for original block `number`."""
        latest = int(self.fork.w3.eth.block_number)
        gap = (number - self.offset) - 1 - latest
        if gap < 0:
            raise HistoryError(f"the fork is at block {latest}, past original block {number}")
        if gap > self.max_gap:
            self.shortened.append({"before_block": number, "blocks": gap, "mined": self.max_gap})
            self.offset += gap - self.max_gap
            gap = self.max_gap
        if gap == 0:
            return
        if gap > 1:
            # Start the run of empty blocks at the time of the last block, not at wherever this
            # machine's clock has moved the fork's clock to since then.
            self._rpc("evm_setNextBlockTimestamp", [hex(self.fork.now())])
            self._rpc("anvil_mine", [hex(gap - 1), "0x0"])
        # The block right before gets its own original timestamp: it is the block the screener
        # looks at when it is asked about a call of block `number`.
        self._set_time(int(self.source.eth.get_block(number - 1)["timestamp"]))
        self._rpc("evm_mine")

    # ------------------------------------------------------------------ what to send
    def _gas(self, original: int) -> int:
        return min(BLOCK_GAS_LIMIT // 4, original * GAS_FACTOR + GAS_HEADROOM)

    def _units(self, item: HistoricTx | None) -> list[_Unit]:
        if item is None:
            return [self.twin_unit]
        value = int(item.value)
        if self.same_address:
            pinned = item.to is None      # a creation must land where it did, or what routes through it breaks
            return [_Unit(sender=item.sender, to=item.to, data=item.input, value=value, gas=self._gas(item.gas),
                          pin_nonce=item.nonce if pinned else None, expect_created=item.created if pinned else None)]
        if item.kind == "supporting":
            return []                     # it would point at the original address, where nothing is
        if item.kind == "direct":
            return [_Unit(sender=item.sender, to=self.twin_address, data=item.input, value=value, gas=self._gas(item.gas))]
        return [_Unit(sender=c.caller, to=self.twin_address, data=c.input, value=int(c.value), gas=self._gas(item.gas))
                for c in item.calls]

    # ------------------------------------------------------------------ one block
    def _mine(self, stamp: int, plan: list[tuple[HistoricTx | None, list[_Unit]]],
              approvals: dict[tuple[str, int], Any]) -> list[tuple[HistoricTx | None, list[_Sent]]]:
        """Send every transaction of one original block and mine them as one block."""
        w3 = self.fork.w3
        self._set_time(stamp)
        queued: dict[str, int] = {}      # sender -> transactions of this block already in the pool
        spent: dict[str, int] = {}
        out: list[tuple[HistoricTx | None, list[_Sent]]] = []
        for item, units in plan:
            sent: list[_Sent] = []
            for n, unit in enumerate(units):
                s = _Sent(unit=unit)
                sender = Web3.to_checksum_address(unit.sender)
                to, data = unit.to, unit.data
                approval = approvals.get((item.hash, n)) if item is not None else None
                if approval is not None:
                    to, data, s.attested = self.twin_address, approval.attested_calldata, True
                if unit.pin_nonce is not None:
                    have = int(w3.eth.get_transaction_count(sender)) + queued.get(sender.lower(), 0)
                    if have != unit.pin_nonce and not queued.get(sender.lower()):
                        self._rpc("anvil_setNonce", [sender, hex(unit.pin_nonce)])
                    elif have != unit.pin_nonce:
                        s.notes.append("the sender has an earlier transaction in this block, so the original nonce "
                                       "could not be restored and the contract may land at another address")
                short = spent.get(sender.lower(), 0) + unit.value - int(w3.eth.get_balance(sender))
                if short > 0 and self.first_cause is None:
                    # Before anything diverged a shortfall can only mean the sender was funded by a
                    # transaction that is not part of this history. Give it exactly what is missing.
                    self._rpc("anvil_setBalance", [sender, hex(int(w3.eth.get_balance(sender)) + short)])
                    self.funded[sender] = self.funded.get(sender, 0) + short
                    s.notes.append(f"the sender was {short} wei short on the fork and was topped up: its funding is "
                                   "not part of the replayed history")
                request = {"from": sender, "data": data, "value": hex(unit.value), "gas": hex(unit.gas), "gasPrice": "0x0"}
                if to:
                    request["to"] = Web3.to_checksum_address(to)
                res = w3.provider.make_request("eth_sendTransaction", [request])
                if "error" in res:
                    err = res["error"]
                    s.refused = err.get("message", str(err)) if isinstance(err, dict) else str(err)
                else:
                    s.tx_hash = res["result"]
                    queued[sender.lower()] = queued.get(sender.lower(), 0) + 1
                    spent[sender.lower()] = spent.get(sender.lower(), 0) + unit.value
                sent.append(s)
            out.append((item, sent))
        self._rpc("evm_mine")
        mined = int(w3.eth.block_number)
        accepted = sum(1 for _, sent in out for s in sent if s.tx_hash)
        block = w3.eth.get_block(mined)
        if len(block["transactions"]) != accepted:
            raise HistoryError(f"block {mined} of the fork does not hold exactly the {accepted} transactions sent for it")
        for item, sent in out:
            for s in sent:
                if s.tx_hash is None:
                    continue
                receipt = w3.eth.get_transaction_receipt(s.tx_hash)
                if int(receipt["blockNumber"]) != mined:
                    raise HistoryError(f"{s.tx_hash} was not mined with the rest of its block")
                s.ok, s.block, s.created = int(receipt["status"]) == 1, mined, receipt.get("contractAddress")
                s.timestamp = int(block["timestamp"])
                routed = item is not None and item.kind == "routed" and self.same_address
                if not s.ok or routed:
                    trace = self.fork.trace(s.tx_hash)
                    s.guard = guard_revert(trace, self.names)
                    if not s.ok:
                        s.revert = A.decode_error((trace or {}).get("output")) or {"name": "Revert", "signature": "", "args": {}}
                    elif item.calls and not (trace and calls_into(trace, self.twin_address)[0]):
                        # A call to an address without code succeeds and does nothing. Counting that
                        # as a pass would be a lie: the transaction never got to the guard.
                        s.missed = True
        return out

    def _play_block(self, number: int, items: list[HistoricTx | None]) -> None:
        stamp = items[0].timestamp if items[0] is not None else self.history.creation.timestamp
        self._advance(number)
        plan = [(item, self._units(item)) for item in items]
        approvals: dict[tuple[str, int], Any] = {}
        verdicts: dict[tuple[str, int], dict] = {}
        snapshot = self._rpc("evm_snapshot") if self.screen else None
        while True:
            mined = self._mine(stamp, plan, approvals)
            want = self._needs_screening(mined, verdicts) if self.screen else None
            if want is None:
                break
            # Go back to before the block, ask the screener about the call as a user would have
            # (on the block before), and build the block again with the answer.
            self._rpc("evm_revert", [snapshot])
            self._rpc("anvil_dropAllTransactions")
            self._rpc("evm_setBlockGasLimit", [hex(BLOCK_GAS_LIMIT)])     # a revert puts the node's default back
            snapshot = self._rpc("evm_snapshot")
            self._set_time(stamp)
            item, n, s = want
            verdict, approval = self._ask(item, s)
            verdicts[(item.hash, n)] = verdict
            if approval is not None:
                approvals[(item.hash, n)] = approval
        for item, sent in mined:
            if item is None:
                self._twin_deployed(sent[0])
            elif item.kind == "supporting":
                self._supporting(item, sent)
            else:
                self._row(item, sent, {n: v for (h, n), v in verdicts.items() if h == item.hash})

    # ------------------------------------------------------------------ the screener
    def _needs_screening(self, mined: list, verdicts: dict) -> tuple[HistoricTx, int, _Sent] | None:
        for item, sent in mined:
            if item is None or item.kind == "supporting" or not item.ok:
                continue
            for n, s in enumerate(sent):
                if s.guard and s.guard["name"] == "AttestationRequired" and (item.hash, n) not in verdicts:
                    return item, n, s
        return None

    def _ask(self, item: HistoricTx, s: _Sent) -> tuple[dict, Any]:
        """Put the call that needs an attestation to the real screener. Returns (verdict, approval to deliver)."""
        direct = (s.unit.to or "").lower() == self.twin_address.lower()
        account, data, value = ((s.unit.sender, s.unit.data, s.unit.value) if direct
                                else (s.guard["caller"], s.guard["input"], s.guard["value"]))
        verdict: dict[str, Any] = {"account": Web3.to_checksum_address(account), "function": self._function(data),
                                   "delivered": False}
        try:
            guard = GuardedContract.read(self.fork.w3, self.twin_address, self.twin.name, privileged=self.twin.privileged,
                                         abi=self.twin.abi, view_probes=self.twin.view_probes)
            if self._screener is None:
                # The screener's rate limits protect a public endpoint; a replay asks on behalf of
                # everyone who ever called, so they are off. Its policy is untouched.
                self._screener = Screener(self.fork.url, [guard], self.attesters, requests_per_minute=None,
                                          decline_streak=None, thresholds=self.thresholds)
            else:
                self._screener.guards = {guard.address.lower(): guard}    # admins as they are at this block
            with events.capture(lambda *_: None):     # a replayed decision is not a live one
                decision = self._screener.screen(self.twin_address, account, data, value)
        except Exception as e:
            verdict.update(decision="unavailable", detail=f"{type(e).__name__}: {e}"[:300])
            return verdict, None
        verdict.update(decision=decision.decision, route=decision.route, latency_ms=decision.latency_ms,
                       reasons=[{"code": r.code, "detail": r.detail} for r in decision.reasons])
        if decision.approved and not direct:
            verdict["note"] = ("approved, but not delivered: the call arrives through another contract, which would "
                               "have to stage the attestation itself. The transaction stays reverted in the replay.")
        return verdict, decision if decision.approved and direct else None

    # ------------------------------------------------------------------ results
    def _function(self, data: str) -> str:
        raw = data.removeprefix("0x")
        if len(raw) < 8:
            return "receive()" if not raw else "fallback()"
        return self.functions.get("0x" + raw[:8].lower(), "0x" + raw[:8].lower())

    def _label(self, address: str | None) -> str:
        return self.labels.get((address or "").lower()) or (address or "")

    def _cap_was_floor(self, guard: dict | None) -> bool:
        """Whether a cap error quotes the configured floor as the cap that was in force.

        Then the percentage of the window's base was no larger than the floor, which is the case
        for the whole first window after the twin's creation (its base is an empty contract).
        """
        if not guard or not guard["name"].endswith("OutflowCapExceeded"):
            return False
        try:
            return int(guard["args"]["cap"]) <= int(self.guard["config"]["capFloor"])
        except (KeyError, TypeError, ValueError):
            return False

    def _twin_deployed(self, s: _Sent) -> None:
        if not s.ok or not s.created:
            why = s.refused or A.describe_error(s.revert)
            raise HistoryError(f"the twin {self.twin.name} could not be deployed on the fork: {why}")
        if s.created.lower() != self.twin_address.lower():
            raise HistoryError(f"the twin landed at {s.created}, not at {self.twin_address}")
        try:
            g = DEP.guard(self.fork.w3, self.twin_address)
            config, roles = DEP.config_dict(g.functions.guardConfig().call()), DEP.roles_dict(g.functions.guardRoles().call())
            self.guard = {"config": {k: A._jsonable(v) for k, v in config.items()},
                          "roles": {k: A._jsonable(v) for k, v in roles.items()},
                          "config_delay": int(g.functions.configDelay().call()),
                          "version": g.functions.guardVersion().call(),
                          "scopes": [A.scope_name(x) for x in g.functions.guardScopes().call()],
                          "read_from": "the deployed twin on the fork, right after its creation"}
        except Exception as e:
            raise HistoryError(f"{self.twin.name} does not answer as a BreachZero guard ({type(e).__name__}: {e})") from e

    def _supporting(self, item: HistoricTx, sent: list[_Sent]) -> None:
        row = {"hash": item.hash, "block": item.block, "sender": item.sender, "created": item.created,
               "replayed": bool(sent), "ok": bool(sent) and sent[0].ok,
               "same_address": bool(sent) and (sent[0].created or "").lower() == (item.created or "").lower()}
        if not sent:
            row["note"] = "not replayed: the twin is not at the original address, so this contract would call nothing"
        elif not row["ok"] or not row["same_address"]:
            row["note"] = "; ".join(sent[0].notes) or sent[0].refused or "did not reproduce on the fork"
        self.supporting.append(row)

    def _row(self, item: HistoricTx, sent: list[_Sent], verdicts: dict[int, dict]) -> None:
        after = self.first_cause is not None
        classes: list[str] = []
        guard: dict | None = None
        for n, s in enumerate(sent):
            if s.guard is not None:
                classes.append(class_of(s.guard["name"]))
                guard = guard or s.guard
            elif s.ok and s.attested:
                classes.append("needs_attestation")     # the guard asked, the screener signed, the call went through
            elif s.ok and not s.missed:
                classes.append("passes")
            else:
                classes.append("diverged" if after else "not_reproduced")
        went_through = all(s.ok and not s.missed for s in sent)
        twin = "not_sent" if any(s.refused for s in sent) else "success" if all(s.ok for s in sent) else "reverted"
        failure = next((s for s in sent if (not s.ok or s.missed) and s.guard is None), None)
        notes = [n for s in sent for n in s.notes]
        missed = "the transaction never reached the contract on the fork: a contract on its way is missing or not in the state it had"
        screener = None
        if verdicts:
            n, screener = sorted(verdicts.items())[0]
            screener = dict(screener)
            if sent[n].attested:
                screener["delivered"] = True
                screener["with_attestation"] = ("passes" if sent[n].ok else
                                                "reverted: " + (sent[n].guard["text"] if sent[n].guard
                                                                else A.describe_error(sent[n].revert)))
        if item.ok:
            result = max(classes, key=CLASSES.index) if classes else "not_reproduced"
        else:
            result = "failed_originally"
        row = TxRow(
            hash=item.hash, block=item.block, index=item.index, timestamp=item.timestamp, sender=item.sender, to=item.to,
            route="direct" if item.kind == "direct" else "routed",
            function=self._function(item.calls[0].input if item.calls else item.input),
            entry=None if item.kind == "direct" else f"{self._label(item.to) or 'contract creation'} {item.input[:10]}",
            value_wei=item.value, original="success" if item.ok else "failed", twin=twin, result=result,
            guard_error=guard["name"] if guard else None, guard_error_detail=guard["text"] if guard else None,
            cap_was_floor=self._cap_was_floor(guard),
            twin_error=(failure.refused or (missed if failure.missed else A.describe_error(failure.revert))) if failure else None,
            caught=bool(guard) and went_through, after_divergence=after,
            diverged_after=self.first_cause.hash if result == "diverged" else None, screener=screener,
            replay=[{"tx": s.tx_hash, "block": s.block, "timestamp": s.timestamp, "sender": s.unit.sender,
                     "to": s.unit.to or self.twin_address,
                     "function": self._function(s.unit.data), "ok": s.ok, "attested": s.attested,
                     "error": s.refused or (s.guard["text"] if s.guard else None)
                     or (A.describe_error(s.revert) if not s.ok else None)} for s in sent],
            notes=notes)
        nested = sum(c.nested for c in item.calls)
        if nested and not self.same_address:
            row.notes.append(f"the original call re-entered the contract {nested} time(s); that is not reproduced, "
                             "because the intermediate contract's code does not run in this replay")
        if item.kind == "routed" and not self.same_address and len(sent) > 1:
            row.notes.append(f"the original transaction made {len(sent)} calls into the contract; each was replayed as "
                             "its own transaction, so the guard's per-transaction totals did not add up across them")
        self.rows.append(row)
        # The twin's state has left history when a transaction that went through originally did not
        # go through here in full, or when one that failed originally went through here.
        changed = (item.ok and (not went_through or row.caught)) or (not item.ok and went_through)
        if changed and self.first_cause is None:
            self.first_cause = row

    # ------------------------------------------------------------------ the run
    def run(self) -> "ReplayReport":
        started = time.monotonic()
        try:
            self._start()
            c = self.history.creation
            blocks: dict[int, list[HistoricTx | None]] = {c.block: [None]}
            for item in self.history.transactions:
                blocks.setdefault(item.block, []).append(item)
            for number in sorted(blocks):
                self._play_block(number, blocks[number])
            self.end_balance = int(self.fork.w3.eth.get_balance(Web3.to_checksum_address(self.twin_address)))
        except ForkError as e:
            raise HistoryError(f"the fork failed during the replay: {e}") from e
        finally:
            if self.fork is not None:
                self.fork.stop()
        return self._report(round(time.monotonic() - started, 2))

    def _report(self, seconds: float) -> "ReplayReport":
        h, rows = self.history, self.rows
        good = [r for r in rows if r.original == "success"]

        def tally(subset: list[TxRow]) -> dict[str, int]:
            ok = [r for r in subset if r.original == "success"]
            out = {"transactions": len(subset), "succeeded_originally": len(ok),
                   "failed_originally": len(subset) - len(ok)}
            out.update({cls: sum(1 for r in ok if r.result == cls) for cls in CLASSES})
            return out

        counts = tally(rows)
        counts["supporting"] = len(self.supporting)
        blocked, total = counts["blocked"], len(good)
        rate = blocked / total if total else None
        text = (f"{blocked} of {total} transactions that succeeded historically were blocked by the guard "
                f"({rate:.2%})." if total else "No transaction that succeeded historically was replayed, so there is no rate.")
        errors: dict[str, int] = {}
        for r in good:      # what the guard said to transactions history let through
            if r.guard_error:
                errors[r.guard_error] = errors.get(r.guard_error, 0) + 1
        asked = [r for r in rows if r.screener]
        screener = None
        if self.screen:
            reasons: dict[str, int] = {}
            for r in asked:
                if r.screener["decision"] == "decline":
                    for reason in r.screener.get("reasons", []):
                        reasons[reason["code"]] = reasons.get(reason["code"], 0) + 1
            n = lambda decision: sum(1 for r in asked if r.screener["decision"] == decision)
            screener = {"asked": len(asked), "approved": n("approve"), "declined": n("decline"),
                        "unavailable": n("unavailable"),
                        "delivered": sum(1 for r in asked if r.screener.get("delivered")),
                        "passed_with_attestation": sum(1 for r in asked if r.screener.get("with_attestation") == "passes"),
                        "decline_reasons": reasons,
                        "text": (f"The screener was asked about {len(asked)} call(s) that succeeded historically and "
                                 f"needed an attestation: it approved {n('approve')} and declined {n('decline')}.")}
        cause = self.first_cause
        divergence = {"first_cause": None if cause is None else {
                          "hash": cause.hash, "block": cause.block, "result": cause.result, "guard_error": cause.guard_error},
                      "after_it": sum(1 for r in rows if r.after_divergence), "diverged": counts["diverged"]}
        relocated = not self.same_address
        caveats = [
            "The twin starts empty at the contract's creation, so the history has to be complete. A transaction "
            "missing from it leaves the twin in a state the real contract never had.",
            "Contracts the protocol calls (oracles, pools, tokens) are at the state of the fork point and change only "
            "through the replayed transactions. They did not evolve as they really did.",
            "A blocked or diverted transaction changes everything after it. Every row after the first such "
            "transaction is marked; one that then fails for a reason that is not a guard error is counted as "
            "diverged, not as blocked.",
            "Legitimate history says nothing about how many attacks the guard would stop. That is what the exploit "
            "replay of the audit measures. A blocked transaction here is a false positive only if the traffic was "
            "legitimate, and this tool cannot know whether it was.",
            "The guard's caps are measured against what the twin held when the current outflow window opened, and "
            "the windows fall where the replayed calls put them. The first window opens with the twin's first "
            "guarded call, as a rule on an empty contract, so until it ends every cap is the floor, as it would have "
            "been for a guard deployed at that moment. What an account put in during a window is not counted "
            "against the caps when it takes it out again in the same window.",
            "The same-block round trip rule only applies to an account that added the attestation threshold or more "
            "in that block. A smaller deposit and withdrawal in one block passes.",
            ("Calls that reached the contract through another contract were replayed as the inner call, sent from "
             "that contract's address by impersonation. Its code did not run: callbacks, re-entrancy and several "
             "calls made in one transaction are not reproduced, and each inner call was its own transaction."
             if relocated else
             "The twin sits at the original address (same deployer, same nonce), so every transaction was re-sent "
             "unchanged from its original sender, including those that reach the contract through another contract. "
             "Contracts on the way were re-created from their own creation transactions when those fall in the "
             "range. A transaction that changed such a contract without touching the protected one was not replayed."),
            "Transactions were re-sent with more gas than they had (the guard's checks cost gas the original never "
            "budgeted for) and at a gas price of zero.",
        ]
        if self.screen:
            caveats.append("Each call that needed an attestation was put to the screener as a user would have asked: "
                           "on the state of the block before, without the transactions earlier in the same block. "
                           "The screener's rate limits were off for the replay.")
        notes = list(self.notes)
        floored = [r for r in rows if r.cap_was_floor]
        if floored:
            floor = A._jsonable(self.guard.get("config", {}).get("capFloor"))
            notes.append(f"{len(floored)} transaction(s) met a cap that was the floor ({floor} wei), not a percentage: "
                         "the outflow window they fell in opened on a twin that held little or nothing. That is the "
                         "case for the whole first window after the twin's creation.")
        if self.shortened:
            notes.append(f"{len(self.shortened)} quiet stretch(es) longer than {self.max_gap} blocks were shortened to "
                         f"{self.max_gap} empty blocks, so block numbers on the fork are lower than the original ones "
                         "after that point. Grouping into blocks and timestamps are unaffected, but the screener "
                         "judges a calling contract by its age in blocks, so contracts look newer to it than they were.")
        if self.skewed:
            notes.append(f"{self.skewed} block(s) could not be given their original timestamp.")
        if self.funded:
            notes.append(f"{len(self.funded)} sender(s) were topped up on the fork for the value they sent: their "
                         "funding is not part of the replayed history.")
        return ReplayReport(
            generated_at=utcnow(),
            source={"chain_id": h.chain_id, "address": h.address, "name": self.labels.get(h.address.lower()),
                    "from_block": h.creation.block, "to_block": h.to_block, "creation_tx": h.creation.tx,
                    "creator": h.creation.creator, "scanned": h.scanned,
                    "balance_wei": str(self.source.eth.get_balance(Web3.to_checksum_address(h.address),
                                                                   block_identifier=h.to_block))},
            twin={"name": self.twin.name, "address": self.twin_address,
                  "placement": "same_address" if self.same_address else "relocated",
                  "constructor_args": A._jsonable(list(self.twin.constructor_args)), "fork_block": h.creation.block - 1,
                  "balance_wei": str(self.end_balance)},
            guard=self.guard,
            options={"screen": self.screen, "placement": self.placement, "max_gap_blocks": self.max_gap,
                     "seconds": seconds},
            counts=counts, headline={"blocked": blocked, "of": total, "rate": rate, "text": text},
            by_route={"direct": tally([r for r in rows if r.route == "direct"]),
                      "routed": tally([r for r in rows if r.route == "routed"])},
            guard_errors=dict(sorted(errors.items())), screener=screener, divergence=divergence, transactions=rows,
            supporting=self.supporting, caveats=caveats, notes=notes)


# ------------------------------------------------------------------ entry points
def replay(rpc_url: str, history: History, twin: Twin, *, screen: bool = False,
           attesters: Sequence[LocalAccount] | None = None, placement: str = "auto",
           max_gap_blocks: int = MAX_GAP_BLOCKS, labels: dict[str, str] | None = None,
           thresholds: dict | None = None) -> ReplayReport:
    """Replay a collected history against `twin` on a private fork of `rpc_url` and classify every transaction.

    `screen` puts every call the guard wants an attestation for to the real screener (signing with
    `attesters`, by default the sandbox attester key) and re-sends it with the attestation when the
    screener approves. `placement` is "auto" (the twin at the original address when that can be
    reproduced) or "relocated" (always elsewhere, routed calls by impersonation). `labels` maps
    names to addresses for a readable report; `thresholds` are the screener's detector thresholds.
    Raises HistoryError when the replay cannot be set up; everything else is in the report.
    """
    return _Replay(rpc_url, history, twin, screen=screen, attesters=attesters, placement=placement,
                   max_gap_blocks=max_gap_blocks, labels=labels, thresholds=thresholds).run()


def replay_history(rpc_url: str, address: str, twin: Twin, *, from_block: int | None = None, to_block: int | None = None,
                   creation_tx: str | None = None, tx_hashes: Sequence[str] | None = None, **options: Any) -> ReplayReport:
    """Collect the history of `address` and replay it against `twin`: `collect_history` then `replay`."""
    history = collect_history(rpc_url, address, from_block=from_block, to_block=to_block, creation_tx=creation_tx,
                              tx_hashes=tx_hashes)
    return replay(rpc_url, history, twin, **options)


def replay_demo_vault(rpc_url: str, open_vault: str, *, config: dict | None = None, to_block: int | None = None,
                      screen: bool = False, placement: str = "auto", labels: dict[str, str] | None = None,
                      thresholds: dict | None = None) -> ReplayReport:
    """The demo: everything that happened to an `OpenVault` on a sandbox chain, replayed against `GuardedVault`.

    The twin gets the fee recipient the open vault was created with, the sandbox roles of the
    node and `deploy.DEMO_CONFIG` with `config` on top.
    """
    history = collect_history(rpc_url, open_vault, to_block=to_block)
    roles = DEP.sandbox_roles(_connect(rpc_url))
    names = {**{name: address for name, address in roles.items()}, **(labels or {})}
    names.setdefault("OpenVault", history.address)
    return replay(rpc_url, history, demo_vault_twin(history, roles, config=config), screen=screen, placement=placement,
                  labels=names, thresholds=thresholds)


# ------------------------------------------------------------------ text
def _short(value: str | None, keep: int = 10) -> str:
    return (value or "")[:keep]


def render_text(report: ReplayReport) -> str:
    """The report for a terminal: the headline, the counts, one line per transaction, the caveats."""
    c, src, twin = report.counts, report.source, report.twin
    lines = [f"History replay: {src.get('name') or src['address']} (blocks {src['from_block']} to {src['to_block']}) "
             f"against {twin['name']}, {twin['placement'].replace('_', ' ')}",
             "", report.headline["text"],
             f"  passes {c['passes']}, needs attestation {c['needs_attestation']}, needs hold {c['needs_hold']}, "
             f"blocked {c['blocked']}, diverged {c['diverged']}, not reproduced {c['not_reproduced']}; "
             f"failed originally {c['failed_originally']}",
             f"  routed through another contract: {report.by_route['routed']['transactions']} of {c['transactions']} "
             f"(blocked {report.by_route['routed']['blocked']})"]
    if report.screener:
        lines.append("  " + report.screener["text"])
    cause = report.divergence["first_cause"]
    if cause:
        lines.append(f"  The twin's state left history at {cause['hash']} (block {cause['block']}, {cause['result']}); "
                     f"{report.divergence['after_it']} later transaction(s) ran on a state history never had.")
    cfg = report.guard.get("config", {})
    lines += ["", "Guard configuration (read from the twin): " + ", ".join(f"{k}={v}" for k, v in cfg.items()), "",
              f"{'hash':<12}{'block':>7}  {'sender':<12}{'function':<28}{'original':<10}{'twin':<10}{'result':<19}guard error"]
    for r in report.transactions:
        mark = "*" if r.after_divergence else " "
        function = r.function + (" (routed)" if r.route == "routed" else "")
        detail = r.guard_error_detail or r.twin_error or ""
        if r.screener:
            detail = (detail + " " if detail else "") + f"[screener: {r.screener['decision']}]"
        lines.append(f"{_short(r.hash):<12}{r.block:>7} {mark}{_short(r.sender):<12}{function[:27]:<28}{r.original:<10}"
                     f"{r.twin:<10}{r.result:<19}{detail}")
    if cause:
        lines.append("* replayed after the twin's state left history")
    lines += ["", "Caveats:"] + [f"- {text}" for text in report.caveats]
    if report.notes:
        lines += ["", "Notes:"] + [f"- {text}" for text in report.notes]
    return "\n".join(lines) + "\n"
