"""Attestations signed by a set of independent screener nodes.

With one attester key, whoever holds that key can approve anything, and while it is down every
call above the attestation threshold falls back to the hold path. The guard already accepts a set
of attesters with a quorum on-chain. This module is the off-chain side of that: one process that
holds all the keys is replaced by nodes that hold one key each and decide for themselves.

`ScreenerNode` holds exactly one attester key and has its own view of the chain. It is asked to
co-sign one attestation for one call. It first checks that the attestation it was handed really is
for that call (account, target, selector, calldata hash, value), that its deadline and last block
are no further out than the node's own limits, and that its nonce is unused on-chain. Then it runs
its OWN simulation and its own decision, with the screener's logic unchanged (`Screener.screen`
and `judge`), and returns either its signature over that exact attestation or a refusal with the
reasons.

`QuorumCoordinator` takes a request, builds one attestation, asks every node at once with a
timeout per node, and returns a decision in the shape of `Screener.screen`: `approve`, with the
signatures combined in the order the contract wants, when at least the on-chain quorum of nodes
signed, otherwise `decline` with what each refusing or unreachable node said. A node that is down,
slow or broken is a missing signature, not a failed request.

What a coordinator can and cannot do. It holds no key. A signature is over the EIP-712 digest of
every field of the attestation (account, target, selector, calldata hash, value, nonce, deadline,
last block) under a domain that names the chain and the contract, and the contract checks a
quorum of them itself. So a malicious or compromised coordinator

- cannot produce an approval the nodes did not sign, and cannot turn signatures for one call into
  an approval of another call, account, contract, chain or validity period;
- cannot make a node sign for longer than that node's own limits, or for a nonce that is used;
- cannot count one node twice or pass off a key outside the attester set: the contract would
  reject both, and so does the coordinator before it answers.

What it can do is all on the side of availability and privacy: refuse or delay service, drop
signatures it received, choose the nonce and (within every node's limits) the deadline, ask the
nodes about any call it likes, which is what any caller can do, and see which calls users ask
about. If it withholds an approval the caller still has the hold path. The trust that remains is
in the nodes: a quorum of them colluding can approve anything a single screener could.

How a node simulates with one key. The call only runs to the end on a fork if the guard accepts
the attestation, and one node's signature is not a quorum. So on its private, throwaway fork, and
nowhere else, the node sets the quorum recorded for its own key to one. Everything else the
simulated call meets is the contract as it is: the body, the caps, the thresholds, the invariants.
On the real chain that one signature is worth exactly one of the quorum.

Transport. Nodes are in-process objects here. The interface between coordinator and node is plain
JSON in and plain JSON out (`cosign(request) -> answer`, `info() -> dict`), so an HTTP client with
those two methods can stand in for a node without touching the coordinator. What that step needs:
an endpoint per node (`POST /cosign`, `GET /info`) in a process that has its own RPC endpoint, its
own key (ideally in an HSM or KMS, since signing is one call) and the `anvil` binary for its
simulations; TLS; some authentication of the coordinator, not for trust (a node treats every
request as hostile and checks it) but so that a node's rate limits are not anyone's to burn; and
request size limits. Timeouts, a node that errors, and checking that an answer's signature really
is a member's are already handled on the coordinator's side.
"""

from __future__ import annotations

import json
import logging
import threading
import time
import uuid
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from itertools import islice
from pathlib import Path
from typing import Any, Protocol, Sequence

from eth_abi import encode as abi_encode
from eth_account.signers.local import LocalAccount
from pydantic import Field
from web3 import Web3

from breachzero import events
from breachzero.firewall import abi as A
from breachzero.firewall import deploy as DEP
from breachzero.firewall.attestation import (Attestation, NonceAllocator, combine_signatures, encode_attested_call,
                                             recover_signer, to_bytes)
from breachzero.firewall.fork import Fork, ForkError
from breachzero.firewall.screener import (DEMO_PRIVILEGED, DEMO_PROBES, NOTE_CODES, Decision, GuardedContract, Reason,
                                          Screener, ScreenerOffline, Simulation, _address, _calldata, _ChainState, _wei)

log = logging.getLogger("breachzero.firewall.quorum")

GUARD_NAMESPACE = "breachzero.guard.storage.v2"
_SLOTS_TO_SEARCH = 32      # the guard's storage struct is far smaller than this
# Codes the coordinator adds to the screener's. On an approval they are notes: a node that refused
# or did not answer while enough others signed.
NODE_NOTE_CODES = {"node_refused", "node_unreachable", "node_invalid_answer"}
QUORUM_NOTE_CODES = NOTE_CODES | NODE_NOTE_CODES
# Refusals a node makes before it simulates anything, because of what it was handed.
REQUEST_CODES = {"bad_request", "not_an_attester", "attestation_mismatch", "attestation_expired",
                 "attestation_out_of_bounds", "nonce_used"}


class NodeOffline(RuntimeError):
    """The node is switched off. To a coordinator that is a missing signature."""


class _BadAnswer(Exception):
    """A node returned something that is not a co-signing answer."""


# ------------------------------------------------------------------ one signature on a private fork
def guard_storage_slot() -> int:
    """The ERC-7201 slot of the guard's storage struct, from its namespace."""
    inner = int.from_bytes(Web3.keccak(text=GUARD_NAMESPACE), "big") - 1
    return int.from_bytes(Web3.keccak(inner.to_bytes(32, "big")), "big") & ~0xFF


def quorum_slot(w3: Web3, guard: str, member: str, quorum: int) -> int:
    """The storage slot in which `guard` records the quorum for the attester `member`.

    The guard keeps `attester => quorum of the current set` in a mapping inside its namespaced
    struct. The position of that mapping is not hard-coded here: it is found by looking for the
    one mapping in the struct under which this member's entry holds the quorum the contract
    reports. If the layout ever changes in a way this cannot follow, nothing is found and the
    node declines; it never guesses.
    """
    base, key = guard_storage_slot(), Web3.to_checksum_address(member)
    found = []
    for offset in range(_SLOTS_TO_SEARCH):
        slot = int.from_bytes(Web3.keccak(abi_encode(["address", "uint256"], [key, base + offset])), "big")
        if int.from_bytes(w3.eth.get_storage_at(Web3.to_checksum_address(guard), slot), "big") == quorum:
            found.append(slot)
    if len(found) != 1:
        raise ForkError(f"the quorum entry of {member} was not found in the storage of {guard}")
    return found[0]


class _NodeScreener(Screener):
    """The screener of one node: one key, and that key's signature carries the simulated call."""

    def prepare_fork(self, fork: Fork, g: GuardedContract, state: _ChainState) -> None:
        quorum = int(state.roles["attesterQuorum"])
        if quorum <= 1:
            return
        # Where the entry sits depends on the contract and the key, not on the state: look once per
        # contract, and look again whenever the entry no longer holds what the contract reports.
        slots = self.__dict__.setdefault("_quorum_slots", {})
        slot = slots.get(g.address.lower())
        if slot is None or int.from_bytes(fork.w3.eth.get_storage_at(g.address, slot), "big") != quorum:
            slot = slots[g.address.lower()] = quorum_slot(fork.w3, g.address, self.signers[0].address, quorum)
        fork.rpc("anvil_setStorageAt", [g.address, hex(slot), "0x" + (1).to_bytes(32, "big").hex()])

    def check(self, att: Attestation, g: GuardedContract, account: str, payload: bytes, amount: int,
              max_ttl_seconds: int, max_block_window: int) -> list[Reason]:
        """Why this node will not even simulate with the attestation it was handed (empty: no objection)."""
        w3 = self._upstream()
        state = self._chain_state(w3, g)
        label = g.name or g.address
        me = self.signers[0].address
        if me.lower() not in {a.lower() for a in state.roles["attesters"]}:
            return [Reason(code="not_an_attester", detail=f"{me} is not in the attester set of {label}.")]
        out: list[Reason] = []
        raw_hash = Web3.keccak(payload)
        wrong = [name for name, same in (("account", att.account.lower() == account.lower()),
                                         ("target", att.target.lower() == g.address.lower()),
                                         ("selector", att.selector == payload[:4]),
                                         ("callDataHash", att.call_data_hash == bytes(raw_hash)),
                                         ("value", att.value == amount)) if not same]
        if wrong:
            out.append(Reason(code="attestation_mismatch",
                              detail=f"The attestation is not for this call: {', '.join(wrong)} differ(s)."))
        # It is staged in a later block than the one this node sees, at that block's time.
        if att.deadline < state.time or att.max_block <= state.block:
            out.append(Reason(code="attestation_expired",
                              detail=f"The attestation ends at time {att.deadline} and block {att.max_block}; the "
                                     f"chain is at time {state.time} and block {state.block}."))
        if att.deadline > state.time + max_ttl_seconds:
            out.append(Reason(code="attestation_out_of_bounds",
                              detail=f"The deadline is {att.deadline - state.time} s ahead; this node signs at most "
                                     f"{max_ttl_seconds} s ahead."))
        if att.max_block > state.block + max_block_window:
            out.append(Reason(code="attestation_out_of_bounds",
                              detail=f"The last block is {att.max_block - state.block} blocks ahead; this node signs "
                                     f"at most {max_block_window} blocks ahead."))
        if DEP.guard(w3, g.address).functions.nonceUsed(att.nonce).call(block_identifier=state.block):
            out.append(Reason(code="nonce_used", detail=f"Nonce {att.nonce} was already consumed on {label}."))
        return out


# ------------------------------------------------------------------ a node
class ScreenerNode:
    """One attester: one key, its own RPC endpoint, its own limits and thresholds.

    `cosign` takes and returns plain JSON, so the same node can sit behind an HTTP endpoint. It
    never raises for a bad request (that is a refusal); it raises `NodeOffline` when switched off.
    """

    def __init__(self, rpc_url: str, guards: Sequence[GuardedContract], signer: LocalAccount, *, name: str | None = None,
                 max_ttl_seconds: int = 300, max_block_window: int = 50, enabled: bool = True, log_size: int = 200,
                 **screener_options: Any):
        if not isinstance(signer, LocalAccount):
            raise ValueError("a node holds exactly one attester key")
        if max_ttl_seconds <= 0 or max_block_window <= 0:
            raise ValueError("max_ttl_seconds and max_block_window must be positive")
        self.name = name or f"node-{signer.address[2:8].lower()}"
        self.max_ttl_seconds, self.max_block_window = int(max_ttl_seconds), int(max_block_window)
        self.enabled = enabled
        self._screener = _NodeScreener(rpc_url, guards, [signer], **screener_options)
        self._log: deque[dict] = deque(maxlen=log_size)
        self._lock = threading.Lock()

    @classmethod
    def from_deployment(cls, dep: DEP.FirewallDeployment, signer: LocalAccount, rpc_url: str | None = None,
                        **options: Any) -> "ScreenerNode":
        """A node for the demonstration set, reading the guards through its own endpoint."""
        url = rpc_url or dep.rpc_url
        return cls(url, demo_guards(dep, url), signer, **options)

    @property
    def address(self) -> str:
        return self._screener.signers[0].address

    def info(self) -> dict:
        return {"name": self.name, "attester": self.address, "enabled": self.enabled,
                "chain_id": self._screener.chain_id, "guards": [g.address for g in self._screener.guards.values()],
                "max_ttl_seconds": self.max_ttl_seconds, "max_block_window": self.max_block_window,
                "fresh_contract_blocks": self._screener.fresh_blocks}

    def answers(self, limit: int = 50) -> list[dict]:
        """What this node was asked and what it answered, newest first."""
        with self._lock:
            return [dict(a) for a in islice(self._log, max(0, int(limit)))]

    def cosign(self, request: dict) -> dict:
        """Co-sign the attestation in `request` for the call in `request`, or refuse with reasons.

        Request: `{guard, sender, data, value, attestation: {account, target, selector, callDataHash,
        value, nonce, deadline, maxBlock}, client?}`. Answer: `{node, attester, decision: "sign" |
        "refuse", signature, digest, route, reasons: [{code, detail, detector, severity}],
        simulation, latency_ms}`. `signature` is this node's 65 bytes over exactly that
        attestation, and only present when it signs.
        """
        if not self.enabled:
            raise NodeOffline(f"{self.name} is switched off")
        started = time.monotonic()
        scr = self._screener
        try:
            g = scr._guard(request["guard"])
            account = _address(request["sender"], "sender")
            payload = _calldata(request["data"])
            amount = _wei(request.get("value", 0))
            att = Attestation.from_json(request["attestation"])
        except (KeyError, TypeError, ValueError, AttributeError) as e:
            what = f"missing field {e}" if isinstance(e, KeyError) else str(e)
            return self._answer(started, request, None, [Reason(code="bad_request", detail=what)])
        try:
            objections = scr.check(att, g, account, payload, amount, self.max_ttl_seconds, self.max_block_window)
        except Exception as e:      # this node cannot read its chain: no signature, and say only the kind of failure
            log.warning("%s could not check a request: %s: %s", self.name, type(e).__name__, e)
            return self._answer(started, request, att, [Reason(
                code="simulation_unavailable", detail=f"The node could not read the chain ({type(e).__name__}).")])
        if objections:
            return self._answer(started, request, att, objections)
        with events.capture(lambda *_: None):     # the coordinator reports the decision; a node's own is internal
            decision = scr.screen(g.address, account, payload, amount, client=request.get("client"), attestation=att)
        signature = decision.signatures if decision.approved else None
        return self._answer(started, request, att, decision.reasons, signature, decision.route, decision.simulation)

    def _answer(self, started: float, request: dict, att: Attestation | None, reasons: list[Reason],
                signature: str | None = None, route: str | None = None, simulation: Simulation | None = None) -> dict:
        answer = {"node": self.name, "attester": self.address, "decision": "sign" if signature else "refuse",
                  "signature": signature,
                  "digest": "0x" + att.digest(self._screener.chain_id).hex() if att is not None else None,
                  "route": route, "reasons": [r.model_dump(mode="json") for r in reasons],
                  "simulation": simulation.model_dump(mode="json") if simulation is not None else None,
                  "latency_ms": int((time.monotonic() - started) * 1000)}
        with self._lock:
            self._log.appendleft({"t": time.time(), "guard": request.get("guard") if isinstance(request, dict) else None,
                                  "sender": request.get("sender") if isinstance(request, dict) else None, **answer})
        return answer


class NodeClient(Protocol):
    """What a coordinator needs from a node, in process or over HTTP."""

    def cosign(self, request: dict) -> dict: ...

    def info(self) -> dict: ...


def demo_guards(dep: DEP.FirewallDeployment, rpc_url: str | None = None) -> list[GuardedContract]:
    """The guarded twins of the demonstration set, with their admins read from the chain."""
    w3 = Web3(Web3.HTTPProvider(rpc_url or dep.rpc_url, request_kwargs={"timeout": 30}))
    return [GuardedContract.read(w3, g["address"], g["name"], privileged=DEMO_PRIVILEGED.get(g["name"], []),
                                 abi=A.abi(g["name"]), view_probes=DEMO_PROBES.get(g["name"])) for g in dep.guards]


# ------------------------------------------------------------------ the coordinator
class QuorumDecision(Decision):
    """A `Decision` (same keys, same meaning) plus `quorum`: how many signatures were needed, whose
    were used, and what every node answered."""

    quorum: dict[str, Any] = Field(default_factory=dict)


class QuorumCoordinator:
    """Collects a quorum of node signatures for one attestation. Holds no key.

    `screen` has the signature and the result shape of `Screener.screen`, so whatever serves or
    shows a screener's decisions can use either.
    """

    def __init__(self, rpc_url: str, nodes: Sequence[NodeClient], guards: Sequence[GuardedContract], *,
                 ttl_seconds: int = 120, block_window: int = 20, node_timeout: float = 15.0,
                 nonces: NonceAllocator | None = None, log_size: int = 500, log_path: str | Path | None = None,
                 enabled: bool = True):
        if not nodes:
            raise ValueError("a coordinator needs at least one node")
        if not guards:
            raise ValueError("a coordinator needs at least one guarded contract")
        if ttl_seconds <= 0 or block_window <= 0 or node_timeout <= 0:
            raise ValueError("ttl_seconds, block_window and node_timeout must be positive")
        self.rpc_url, self.nodes = rpc_url, list(nodes)
        self.guards: dict[str, GuardedContract] = {g.address.lower(): g for g in guards}
        self.ttl_seconds, self.block_window, self.node_timeout = int(ttl_seconds), int(block_window), float(node_timeout)
        self.nonces = nonces or NonceAllocator()
        self.enabled = enabled
        self.log_path = Path(log_path) if log_path else None
        self._local = threading.local()
        self._log: deque[dict] = deque(maxlen=log_size)
        self._log_lock = threading.Lock()
        self._counts = {"approve": 0, "decline": 0}
        self.chain_id = int(self._w3().eth.chain_id)

    @classmethod
    def from_deployment(cls, dep: DEP.FirewallDeployment, nodes: Sequence[NodeClient], rpc_url: str | None = None,
                        **options: Any) -> "QuorumCoordinator":
        url = rpc_url or dep.rpc_url
        return cls(url, nodes, demo_guards(dep, url), **options)

    # ------------------------------------------------------------------ public surface
    def screen(self, guard: str, sender: str, data: bytes | str, value: int | str = 0, *,
               client: str | None = None) -> QuorumDecision:
        """Ask the nodes for an attestation for `sender` calling `guard` with `data` and `value`.

        Raises ValueError for malformed input or an unknown guard and ScreenerOffline when switched
        off, as the screener does; everything else is a decision.
        """
        if not self.enabled:
            raise ScreenerOffline("the coordinator is switched off: no attestation can be collected. Calls below the "
                                  "attestation threshold and the hold path do not need one.")
        started = time.monotonic()
        g = self.guards.get(_address(guard, "guard").lower())
        if g is None:
            raise ValueError(f"{guard} is not a guarded contract this coordinator serves")
        account, payload, amount = _address(sender, "sender"), _calldata(data), _wei(value)
        selector = "0x" + payload[:4].hex()
        decision = QuorumDecision(id=f"qrm-{uuid.uuid4().hex[:12]}", t=time.time(), guard=g.address, guard_name=g.name,
                                  account=account, selector=selector, function=g.function_name(selector))
        try:
            self._collect(decision, g, account, payload, amount, client)
        except Exception as e:
            # Fail closed. The message of a connection error can carry the RPC URL and its key.
            log.warning("collecting %s failed: %s: %s", decision.id, type(e).__name__, e)
            decision.decision = "decline"
            decision.attestation = decision.signatures = decision.attested_calldata = None
            decision.reasons = [Reason(code="quorum_unavailable",
                                       detail=f"The coordinator could not put the request to the nodes ({type(e).__name__}).")]
            decision.route = self._fallback_route(g, selector)
        return self._finish(decision, started)

    def decisions(self, limit: int = 50) -> list[dict]:
        with self._log_lock:
            return [dict(d) for d in islice(self._log, max(0, int(limit)))]

    def status(self) -> dict:
        nodes = []
        for node in self.nodes:
            try:
                nodes.append({**node.info(), "reachable": True})
            except Exception as e:
                nodes.append({"name": getattr(node, "name", "?"), "reachable": False, "error": type(e).__name__})
        with self._log_lock:
            counts = dict(self._counts)
        return {"enabled": self.enabled, "mode": "quorum", "rpc_url": self.rpc_url, "chain_id": self.chain_id,
                "signers": [n["attester"] for n in nodes if n.get("attester")], "nodes": nodes,
                "guards": [{"address": g.address, "name": g.name, "trusted_admins": sorted(g.trusted_admins),
                            "privileged": list(g.privileged)} for g in self.guards.values()],
                "ttl_seconds": self.ttl_seconds, "block_window": self.block_window, "node_timeout": self.node_timeout,
                "decisions": counts}

    # ------------------------------------------------------------------ collecting
    def _w3(self) -> Web3:
        w3 = getattr(self._local, "w3", None)
        if w3 is None:
            w3 = self._local.w3 = Web3(Web3.HTTPProvider(self.rpc_url, request_kwargs={"timeout": 30}))
        return w3

    @staticmethod
    def _fallback_route(g: GuardedContract, selector: str) -> str | None:
        # As the screener: when no attestation can be had, a value-moving call still has the hold path.
        return None if g.privileged_signature(selector) else "hold"

    def _ask(self, node: NodeClient, request: dict) -> dict:
        answer = node.cosign(dict(request))
        if not isinstance(answer, dict) or answer.get("decision") not in ("sign", "refuse"):
            raise _BadAnswer()
        return answer

    def _ask_all(self, request: dict) -> list[dict]:
        """Every node's answer, or why there is none, in the order of `self.nodes`."""
        pool = ThreadPoolExecutor(max_workers=len(self.nodes), thread_name_prefix="quorum-node")
        try:
            futures = [pool.submit(self._ask, node, request) for node in self.nodes]
            deadline = time.monotonic() + self.node_timeout
            out = []
            for node, future in zip(self.nodes, futures):
                name = str(getattr(node, "name", "") or f"node-{len(out) + 1}")
                try:
                    out.append({"name": name, "status": "answered",
                                **future.result(timeout=max(0.0, deadline - time.monotonic()))})
                except FutureTimeout:
                    out.append({"name": name, "status": "unreachable",
                                "error": f"no answer within {self.node_timeout:g} s"})
                except _BadAnswer:
                    out.append({"name": name, "status": "invalid", "error": "its answer is not a co-signing answer"})
                except Exception as e:
                    # Only the kind of failure: a transport error's message can carry a URL and its key.
                    log.warning("node %s failed: %s: %s", name, type(e).__name__, e)
                    out.append({"name": name, "status": "unreachable", "error": type(e).__name__})
            return out
        finally:
            pool.shutdown(wait=False, cancel_futures=True)     # a node that hangs is not waited for

    def _collect(self, decision: QuorumDecision, g: GuardedContract, account: str, payload: bytes, amount: int,
                 client: str | None) -> None:
        w3 = self._w3()
        latest = w3.eth.get_block("latest")
        number, now = int(latest["number"]), int(latest["timestamp"])
        try:    # the time the next block gets, as the screener reads it
            now = max(now, int(w3.eth.get_block("pending")["timestamp"]))
        except Exception:
            pass
        roles = DEP.roles_dict(DEP.guard(w3, g.address).functions.guardRoles().call(block_identifier=number))
        members = {a.lower() for a in roles["attesters"]}
        quorum = int(roles["attesterQuorum"])
        label = g.name or g.address
        decision.simulation.block = number

        att = Attestation.for_call(account, g.address, payload, amount, nonce=self.nonces.next(g.address),
                                   deadline=now + self.ttl_seconds, max_block=number + self.block_window)
        digest = att.digest(self.chain_id)
        request = {"guard": g.address, "sender": account, "data": "0x" + payload.hex(), "value": str(amount),
                   "attestation": att.to_json()}
        if client:
            request["client"] = client
        answers = self._ask_all(request)

        # Nothing a node says is taken on trust except a signature, and that is checked: it has to
        # be over this attestation, by a member of the set, and by a key no other node used.
        valid: dict[int, bytes] = {}
        for a in answers:
            if a["status"] != "answered":
                continue
            if a["decision"] != "sign":
                a["status"] = "refused"
                continue
            try:
                raw = to_bytes(a.get("signature"))
                signer = recover_signer(digest, raw)
            except ValueError:
                a.update(status="invalid", error="what it returned is not a signature over this attestation")
                continue
            if signer.lower() not in members:
                a.update(status="invalid", error=f"it signed with {signer}, which is not in the attester set")
            elif int(signer, 16) in valid:
                a.update(status="invalid", error=f"it signed with {signer}, a key another node already used")
            else:
                valid[int(signer, 16)] = raw
                a.update(status="signed", signer=signer)

        signed = [a for a in answers if a["status"] == "signed"]
        refused = [a for a in answers if a["status"] == "refused"]
        missing = [a for a in answers if a["status"] in ("unreachable", "invalid")]
        notes = [Reason(code="node_unreachable" if a["status"] == "unreachable" else "node_invalid_answer",
                        detail=f"{a['name']}: {a.get('error')}", blocking=False) for a in missing]
        if len(valid) >= quorum:
            used = sorted(valid)[:quorum]       # no more signatures than needed: each costs gas on-chain
            signatures = combine_signatures(digest, [valid[k] for k in used])
            decision.decision = "approve"
            decision.attestation = att.to_json()
            decision.signatures = "0x" + signatures.hex()
            decision.attested_calldata = "0x" + encode_attested_call(att, signatures, payload).hex()
            decision.reasons = self._node_reasons(signed[:1], notes_only=True) + [
                Reason(code="node_refused", blocking=False,
                       detail=f"{a['name']} refused ({', '.join(self._codes(a)) or 'no reason given'}); "
                              f"{len(valid)} other node(s) signed.") for a in refused] + notes
        else:
            decision.reasons = []
            if len(signed) + len(refused) < quorum:
                # Too few nodes answered at all: the service's own limit, not a verdict on the call.
                decision.reasons.append(Reason(
                    code="quorum_unavailable",
                    detail=f"{label} needs {quorum} of its {len(members)} attesters to sign and only "
                           f"{len(signed) + len(refused)} of {len(answers)} nodes answered."))
            decision.reasons += self._node_reasons(refused) + notes
            if not decision.reasons:
                decision.reasons.append(Reason(code="quorum_unavailable",
                                               detail=f"{label} needs {quorum} signatures and {len(valid)} were collected."))
            routes = {a.get("route") for a in refused}
            decision.route = "hold" if refused and routes == {"hold"} else (
                self._fallback_route(g, decision.selector) if not refused else None)
        shown = (signed or refused)[:1]
        if shown and isinstance(shown[0].get("simulation"), dict):
            decision.simulation = Simulation.model_validate(shown[0]["simulation"])
        used_keys = sorted(valid)[:quorum] if len(valid) >= quorum else []
        decision.quorum = {
            "needed": quorum, "attesters": len(members), "nodes": len(answers),
            "signed": [a["signer"] for a in signed],
            "used": [Web3.to_checksum_address(k.to_bytes(20, "big")) for k in used_keys],
            "answers": [{"node": a["name"], "status": a["status"], "attester": a.get("signer") or a.get("attester"),
                         "reasons": a.get("reasons") or [], "route": a.get("route"), "error": a.get("error"),
                         "simulation": a.get("simulation"), "latency_ms": a.get("latency_ms")} for a in answers]}

    @staticmethod
    def _codes(answer: dict) -> list[str]:
        return list(dict.fromkeys(r.get("code", "") for r in answer.get("reasons") or [] if r.get("code") not in NOTE_CODES))

    @staticmethod
    def _node_reasons(answers: list[dict], notes_only: bool = False) -> list[Reason]:
        """The reasons the nodes gave, each naming its node. With `notes_only`, just the non-blocking ones."""
        out = []
        for a in answers:
            for r in a.get("reasons") or []:
                note = r.get("code") in NOTE_CODES
                if notes_only and not note:
                    continue
                out.append(Reason(code=str(r.get("code") or "node_refused"), detail=f"{a['name']}: {r.get('detail', '')}",
                                  detector=r.get("detector"), severity=r.get("severity"), blocking=not note))
        return out

    def _finish(self, decision: QuorumDecision, started: float) -> QuorumDecision:
        decision.latency_ms = int((time.monotonic() - started) * 1000)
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
