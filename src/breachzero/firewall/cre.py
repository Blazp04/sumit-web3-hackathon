"""Hold verdicts delivered as Chainlink CRE reports instead of transactions signed with a key.

The verdict service normally signs `approveHold` and `cancelHold` itself, so whoever holds that
one key can release or cancel any pending hold. The alternative the design names: the guard's
`verdictSigner` is a `CREVerdictReceiver` contract, a verdict is a report produced by a Chainlink
Runtime Environment workflow, and Chainlink's forwarder delivers it. Then no BreachZero key can
deliver a verdict at all.

This module is the off-chain side of that hand-over, as far as it can be built without Chainlink:

- `encode_report` and `verdict_report`: the report for a verdict the service reached, in the
  exact format the receiver decodes (chain id, guard, hold id, action, reason, hold digest,
  validity). The hold digest is the one the verdict service put into the call it proposed: the
  digest of the hold it judged. Guard v2 takes that digest on `approveHold` and `cancelHold` and
  refuses a verdict whose digest is not that of the hold now stored under the id, and the
  receiver checks the same thing first. So a report cannot land on another hold that came to
  have the same id (a chain reorganisation), which is only true if the digest in it is of the
  hold that was looked at and not of whatever is there when the report is built.
- `CreDelivery`: hands a report to a forwarder and says what the chain did with it.
- `CreVerdictRunner`: a `VerdictService` in propose-only mode whose decisions are delivered as
  reports. The service judges exactly as before and sends nothing itself.

THE FORWARDER HERE IS A MOCK. `MockKeystoneForwarder` is a test helper from
`contracts/test/firewall/extensions/utils`: it calls the receiver the way Chainlink's
`KeystoneForwarder.route` does and verifies NO signature, and it passes on whatever workflow
identity it is handed. Nothing in this module has met a real Chainlink forwarder, a DON or a CRE
workflow. What a run through it shows is the on-chain half (the receiver's checks, the guard
accepting the receiver as its verdict signer) and the report format. Every delivery record says
so in `forwarder_kind`.

What the mock leaves out, and what a real deployment needs instead of this module's delivery: a
CRE workflow that reaches the verdict (the judging done here in `verdicts.decide`, run by the
DON's nodes) and writes the report; Chainlink's forwarder address on the chain; and a receiver
pinned to that workflow's owner and name. The transaction that carries a report is then sent by
a DON transmitter, not by this process.

Off the local sandbox nothing is sent from here: a delivery returns the report it would have
handed over.
"""

from __future__ import annotations

import hashlib
import time
import uuid
from collections import deque
from dataclasses import dataclass
from typing import Any

from eth_abi import decode as abi_decode
from eth_abi import encode as abi_encode
from web3 import Web3
from web3.contract import Contract
from web3.logs import DISCARD

from breachzero import events
from breachzero.firewall import abi as A
from breachzero.firewall import deploy as D
from breachzero.firewall import keys as K
from breachzero.firewall.verdicts import VerdictService, chain_now, send_signed
from breachzero.policy import assert_sandbox_rpc

RECEIVER, MOCK_FORWARDER = "CREVerdictReceiver", "MockKeystoneForwarder"
MOCK_FORWARDER_KIND = ("MOCK: MockKeystoneForwarder, a test helper. It verifies no signature and is not Chainlink's "
                       "contract; this delivery has not met a real forwarder or workflow.")
DEMO_WORKFLOW_NAME = "breachzero_verdicts"
# CREVerdictReceiver's report: abi.encode(chainId, guard, holdId, action, reason, holdDigest, validUntil).
REPORT_FIELDS = (("chainId", "uint256"), ("guard", "address"), ("holdId", "uint256"), ("action", "uint8"),
                 ("reason", "bytes32"), ("holdDigest", "bytes32"), ("validUntil", "uint64"))
ACTIONS = {"approve": 1, "cancel": 2}       # CREVerdictReceiver.ACTION_APPROVE / ACTION_CANCEL
DEFAULT_VALIDITY = 600                      # seconds a report stays deliverable
DIGEST_OF_JUDGED = "the hold the verdict service judged (from the call it proposed)"
DIGEST_OF_CURRENT = "the hold stored under the id when the report was built (the verdict carried no proposed call)"
ROUTE_GAS = 1_500_000                       # for the forwarder transaction; see _send_with_gas
_SERVICE_CODES = {"noted", "propose_only"}  # reason codes that are not the verdict's own reason


# ------------------------------------------------------------------ the report
def workflow_name(name: str) -> bytes:
    """Chainlink's bytes10 form of a workflow name: the first ten hex characters of its SHA-256."""
    return hashlib.sha256(name.encode()).hexdigest()[:10].encode("ascii")


@dataclass(frozen=True)
class Workflow:
    """The identity a forwarder attaches to a report. The receiver compares it with what it pins."""

    owner: str
    name: bytes = workflow_name(DEMO_WORKFLOW_NAME)     # already encoded, ten bytes
    id: bytes = bytes(32)

    def __post_init__(self) -> None:
        object.__setattr__(self, "owner", Web3.to_checksum_address(self.owner))
        if len(self.name) != 10 or len(self.id) != 32:
            raise ValueError("a workflow name is 10 bytes (see workflow_name) and a workflow id 32 bytes")

    def as_tuple(self) -> tuple:
        """`MockKeystoneForwarder.Workflow`: (id, name, owner)."""
        return (self.id, self.name, self.owner)


def reason_bytes(code: str) -> bytes:
    """A reason code as the bytes32 the guard records, the way the verdict service writes it."""
    return A.scope_bytes(code[:32])


def encode_report(chain_id: int, guard: str, hold_id: int, action: str | int, reason: bytes | str,
                  hold_digest: bytes, valid_until: int) -> bytes:
    """The 224 bytes `CREVerdictReceiver.onReport` decodes."""
    code = ACTIONS[action] if isinstance(action, str) else int(action)
    raw = reason_bytes(reason) if isinstance(reason, str) else bytes(reason)
    return abi_encode([kind for _, kind in REPORT_FIELDS],
                      [int(chain_id), Web3.to_checksum_address(guard), int(hold_id), code, raw, bytes(hold_digest),
                       int(valid_until)])


def decode_report(report: bytes | str) -> dict:
    raw = bytes.fromhex(report.removeprefix("0x")) if isinstance(report, str) else bytes(report)
    values = abi_decode([kind for _, kind in REPORT_FIELDS], raw)
    out = dict(zip((name for name, _ in REPORT_FIELDS), values))
    out["guard"] = Web3.to_checksum_address(out["guard"])
    out["action"] = {v: k for k, v in ACTIONS.items()}.get(out["action"], out["action"])
    out["reason"] = A.scope_name(out["reason"]) if int.from_bytes(out["reason"], "big") else ""
    out["holdDigest"] = "0x" + bytes(out["holdDigest"]).hex()
    return out


def receiver_contract(w3: Web3, address: str) -> Contract:
    return w3.eth.contract(address=Web3.to_checksum_address(address), abi=A.abi(RECEIVER))


def verdict_reason(verdict: dict) -> str:
    """The short code a verdict was reached for: the first reason that is the verdict's own."""
    return next((r["code"] for r in verdict.get("reasons") or [] if r.get("code") not in _SERVICE_CODES), "")


def judged_digest(w3: Web3, verdict: dict) -> bytes | None:
    """The digest of the hold a verdict was given for, taken from the call the service proposed.

    In propose-only mode the service does not send `approveHold(id, digest)` or `cancelHold(id,
    reason, digest)` but returns that exact call. It is decoded with the guard's ABI and the
    argument is read by name, so the order of the arguments is the ABI's business. None when the
    verdict carries no such call. ValueError when the call it carries is for another hold.
    """
    data = (verdict.get("proposed") or {}).get("data")
    if not data:
        # No call to decode (the service sent it itself, or decided to leave the hold): the
        # verdict still says which hold was judged.
        own = verdict.get("hold_digest")
        if isinstance(own, str) and len(own) == 66:
            return bytes.fromhex(own[2:])
        return None
    try:
        _, args = D.guard(w3, verdict["guard"]).decode_function_input(data)
    except Exception:
        return None
    digest = args.get("digest")
    if not isinstance(digest, (bytes, bytearray)) or len(digest) != 32:
        return None
    if "id" in args and int(args["id"]) != int(verdict["hold_id"]):
        raise ValueError(f"the verdict is for hold {verdict['hold_id']} and the call it proposes for hold {args['id']}")
    return bytes(digest)


def verdict_report(w3: Web3, receiver: Contract, verdict: dict, *, validity: int = DEFAULT_VALIDITY) -> dict:
    """The report for one verdict of the verdict service: `{report, fields, digest_of}`.

    The hold digest is the one in the call the service proposed, which is of the hold it judged
    (`judged_digest`). A verdict without a proposed call (one written by hand) gets the digest the
    receiver computes for the id right now; `digest_of` says which of the two it was, because only
    the first ties the report to the hold that was looked at.
    """
    action = verdict["verdict"]
    if action not in ACTIONS:
        raise ValueError(f"a {action!r} verdict is not delivered: only approve and cancel are reports")
    guard, hold_id = Web3.to_checksum_address(verdict["guard"]), int(verdict["hold_id"])
    digest, digest_of = judged_digest(w3, verdict), DIGEST_OF_JUDGED
    if digest is None:
        digest, digest_of = bytes(receiver.functions.holdDigest(guard, hold_id).call()), DIGEST_OF_CURRENT
    reason, valid_until = verdict_reason(verdict), chain_now(w3) + int(validity)
    report = encode_report(w3.eth.chain_id, guard, hold_id, action, reason, digest, valid_until)
    return {"report": report, "fields": decode_report(report), "digest_of": digest_of}


# ------------------------------------------------------------------ delivery
def _revert_of(w3: Web3, tx: dict) -> dict | None:
    """Why a call would revert, decoded; None when it would go through."""
    res = w3.provider.make_request("eth_call", [tx, "latest"])
    if "error" not in res:
        return None
    data = res["error"].get("data") if isinstance(res["error"], dict) else None
    if isinstance(data, dict):
        data = data.get("data")
    return A.decode_error(data if isinstance(data, str) and data.startswith("0x") else None) or {
        "name": "Revert", "signature": "", "args": {}}


def _send_with_gas(w3: Web3, rpc_url: str, account: Any, to: str, data: str, gas: int = ROUTE_GAS) -> str:
    """Sign and send one call on the sandbox with a fixed gas limit; returns its hash once mined.

    `route` swallows a revert of the receiver, so a node's gas estimate for it is the smallest
    amount with which the OUTER call survives, which is an amount the delivery inside runs out of.
    Estimating would turn good reports into failed deliveries; the limit is therefore given.
    """
    chain_id = w3.eth.chain_id
    assert_sandbox_rpc(rpc_url, chain_id)   # asked of the node again, right before a key is used
    fee = w3.eth.gas_price
    tx = {"to": Web3.to_checksum_address(to), "data": data, "from": account.address, "value": 0, "chainId": chain_id,
          "nonce": w3.eth.get_transaction_count(account.address, "pending"), "gas": int(gas),
          "maxFeePerGas": fee * 2, "maxPriorityFeePerGas": min(fee, Web3.to_wei(2, "gwei"))}
    tx_hash = w3.eth.send_raw_transaction(account.sign_transaction(tx).raw_transaction)
    w3.eth.wait_for_transaction_receipt(tx_hash, timeout=120)
    return Web3.to_hex(tx_hash)


class CreDelivery:
    """Hands verdict reports to a forwarder for one receiver, on one chain.

    On the local sandbox the forwarder transaction (and, after an approval, the permissionless
    `finalizeHold`) is sent with the development key of the `verdictSigner` role. That key is
    only the transmitter here: once the receiver is the guard's verdict signer it has no say
    over any hold. Off the sandbox nothing is sent.
    """

    def __init__(self, rpc_url: str, forwarder: str, receiver: str, workflow: Workflow | None = None, *,
                 validity: int = DEFAULT_VALIDITY, auto_finalize: bool = True, log_size: int = 200):
        self.rpc_url = rpc_url
        self.w3 = Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": 30}))
        self.chain_id = int(self.w3.eth.chain_id)
        self.forwarder = self.w3.eth.contract(address=Web3.to_checksum_address(forwarder), abi=A.abi(MOCK_FORWARDER))
        self.receiver = receiver_contract(self.w3, receiver)
        # What the receiver pins is public; a forwarder that checks nothing is simply told it.
        self.workflow = workflow or Workflow(owner=self.receiver.functions.WORKFLOW_OWNER().call(),
                                             name=bytes(self.receiver.functions.WORKFLOW_NAME().call()),
                                             id=bytes(self.receiver.functions.WORKFLOW_ID().call()))
        self.validity, self.auto_finalize = int(validity), auto_finalize
        self._sequence = 0
        self._log: deque[dict] = deque(maxlen=log_size)

    @property
    def sandbox(self) -> bool:
        return K.is_sandbox(self.rpc_url, self.chain_id)

    def deliveries(self, limit: int = 50) -> list[dict]:
        return list(self._log)[::-1][:max(0, limit)]

    def deliver(self, verdict: dict) -> dict:
        """Deliver one approve or cancel verdict as a report. Returns the delivery record."""
        built = verdict_report(self.w3, self.receiver, verdict, validity=self.validity)
        return self.deliver_report(built["report"], finalize=verdict["verdict"] == "approve" and self.auto_finalize,
                                   digest_of=built["digest_of"])

    def deliver_report(self, report: bytes, *, workflow: Workflow | None = None, finalize: bool = False,
                       digest_of: str | None = None) -> dict:
        """Route raw report bytes through the forwarder and report what the chain did.

        The forwarder swallows a revert of the receiver, as Chainlink's does, so `delivered` is
        read from its `ReportProcessed` event. `rejected_with` is the receiver's or the guard's
        named error, obtained by simulating the same delivery through the mock's `deliver`, which
        passes the revert on. A real forwarder gives no reason.
        """
        wf = workflow or self.workflow
        self._sequence += 1
        report_id = self._sequence.to_bytes(2, "big")
        try:
            fields = decode_report(report)
        except Exception:
            fields = {}
        record: dict[str, Any] = {
            "id": f"CRE-{uuid.uuid4().hex[:8]}", "t": round(time.time(), 3), "forwarder": self.forwarder.address,
            "forwarder_kind": MOCK_FORWARDER_KIND, "receiver": self.receiver.address,
            "workflow": {"owner": wf.owner, "name": wf.name.decode("ascii", "replace"), "id": "0x" + wf.id.hex()},
            "guard": fields.get("guard"), "hold_id": fields.get("holdId"), "action": fields.get("action"),
            "reason": fields.get("reason"), "valid_until": fields.get("validUntil"), "report": "0x" + bytes(report).hex(),
            # Which hold the report names beyond its id, and where that digest came from (None: raw
            # report bytes handed in by the caller).
            "hold_digest": fields.get("holdDigest"), "hold_digest_of": digest_of,
            "report_id": "0x" + report_id.hex(), "executed": False, "delivered": False, "tx": None,
            "rejected_with": None, "rejected_text": None, "finalize_tx": None, "finalize_error": None,
            "transmitter": None, "proposed": None}
        if not self.sandbox:
            record["proposed"] = {"report": record["report"], "receiver": self.receiver.address,
                                  "note": "Not on the local sandbox: nothing was sent. A CRE workflow writes this "
                                          "report and Chainlink's forwarder delivers it to the receiver."}
            self._log.append(record)
            return record
        assert_sandbox_rpc(self.rpc_url, self.chain_id)
        transmitter = K.dev_account("verdictSigner")
        record["transmitter"] = transmitter.address
        args = [self.receiver.address, wf.as_tuple()]
        revert = _revert_of(self.w3, {"from": transmitter.address, "to": self.forwarder.address,
                                      "data": self.forwarder.encode_abi("deliver", [*args, bytes(report)])})
        tx = _send_with_gas(self.w3, self.rpc_url, transmitter, self.forwarder.address,
                            self.forwarder.encode_abi("route", [*args, report_id, bytes(report)]))
        receipt = self.w3.eth.get_transaction_receipt(tx)
        processed = self.forwarder.events.ReportProcessed().process_receipt(receipt, errors=DISCARD)
        record.update(executed=True, tx=tx, delivered=bool(processed and processed[0]["args"]["result"]))
        if not record["delivered"]:
            record["rejected_with"] = revert
            record["rejected_text"] = A.describe_error(revert) if revert else "the forwarder reported a failed delivery"
        elif finalize and fields.get("guard") is not None:
            guard = D.guard(self.w3, fields["guard"])
            try:   # permissionless, and it pays the account stored in the hold
                record["finalize_tx"] = send_signed(self.w3, self.rpc_url, transmitter, guard.address,
                                                    guard.encode_abi("finalizeHold", [int(fields["holdId"])]))
            except Exception as e:
                record["finalize_error"] = str(e)
        self._log.append(record)
        events.emit("firewall.cre", delivery=record)
        return record


class CreVerdictRunner:
    """A verdict service whose decisions leave as CRE reports.

    The service runs in its propose-only mode: it judges every new hold as it always does and
    returns the verdict without sending anything. Each approve or cancel is then delivered
    through `CreDelivery`, and the verdict comes back with a `delivery` record next to the
    service's own fields. The service's own log keeps saying "proposed": it has no way to learn
    that the proposal was carried out (see the note on a delivery hook in the module's tests and
    report).
    """

    def __init__(self, service: VerdictService, delivery: CreDelivery):
        if not service.propose_only:
            raise ValueError("the verdict service must be in propose-only mode: with CRE delivery it sends nothing itself")
        self.service, self.delivery = service, delivery
        self._log: deque[dict] = deque(maxlen=500)

    @classmethod
    def from_deployment(cls, dep: D.FirewallDeployment, forwarder: str, receiver: str,
                        workflow: Workflow | None = None, *, validity: int = DEFAULT_VALIDITY,
                        auto_finalize: bool = True, **service_options: Any) -> "CreVerdictRunner":
        service = VerdictService.from_deployment(dep, **{**service_options, "propose_only": True})
        return cls(service, CreDelivery(dep.rpc_url, forwarder, receiver, workflow, validity=validity,
                                        auto_finalize=auto_finalize))

    def poll(self) -> list[dict]:
        """Judge the holds opened since the last call and deliver every approve and cancel."""
        out = []
        for verdict in self.service.poll():
            verdict = dict(verdict)
            verdict["delivery"] = self.delivery.deliver(verdict) if verdict["verdict"] in ACTIONS else None
            self._log.append(verdict)
            out.append(verdict)
        return out

    def verdicts(self, limit: int = 50) -> list[dict]:
        return list(self._log)[::-1][:max(0, limit)]


# ------------------------------------------------------------------ setting it up on the sandbox
def deploy_mock_forwarder(w3: Web3, rpc_url: str, sender: str) -> Contract:
    """Deploy the MOCK forwarder (a test helper, see the module docstring). Sandbox only."""
    assert_sandbox_rpc(rpc_url, w3.eth.chain_id)
    return _create(w3, MOCK_FORWARDER, sender)


def deploy_receiver(w3: Web3, rpc_url: str, sender: str, forwarder: str, workflow: Workflow,
                    guards: list[str]) -> Contract:
    """Deploy a `CREVerdictReceiver` pinned to `workflow`'s owner and name, for `guards`. Sandbox only."""
    assert_sandbox_rpc(rpc_url, w3.eth.chain_id)
    return _create(w3, RECEIVER, sender, Web3.to_checksum_address(forwarder), workflow.owner, workflow.name,
                   workflow.id, [Web3.to_checksum_address(g) for g in guards])


def _create(w3: Web3, name: str, sender: str, *args: Any) -> Contract:
    factory = w3.eth.contract(abi=A.abi(name), bytecode=A.bytecode(name))
    receipt = w3.eth.wait_for_transaction_receipt(factory.constructor(*args).transact({"from": sender}))
    if receipt["status"] != 1:
        raise RuntimeError(f"deploying {name} failed")
    return w3.eth.contract(address=receipt["contractAddress"], abi=A.abi(name))


def handover_arguments(w3: Web3, guard: str, receiver: str) -> tuple[tuple, tuple]:
    """`(config, roles)` for `scheduleConfig` / `applyConfig` that make `receiver` the guard's
    verdict signer and change nothing else: both structs are read from the guard and only the
    one role is replaced, by name. The field lists come from the compiled ABI, so the tuple is
    the guard's own whatever fields its configuration has."""
    contract = D.guard(w3, guard)
    config = D.config_dict(contract.functions.guardConfig().call())
    roles = D.roles_dict(contract.functions.guardRoles().call())
    roles["verdictSigner"] = Web3.to_checksum_address(receiver)
    return D.config_tuple(config), D.roles_tuple(roles)
