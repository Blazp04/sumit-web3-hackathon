"""ERC-7512 style audit records for a finished audit run, tied to the live guard configuration.

An audit run ends with a report and a guard spec. Nothing on-chain says so, and nothing says
whether the limits the audit wrote are still the limits in force. `AuditRegistry`
(`contracts/src/firewall/extensions`) stores a signed summary per deployment and answers one
question about it: is the guard configuration that is live right now the one this record was
written for? This module builds that summary from a run directory and a deployed guarded
contract, signs it with the auditor key, registers it and reads the answer back.

What a record covers, exactly:

- `auditHash`: keccak256 of the run's `report.json`, byte for byte;
- `guardSpecHash`: keccak256 of the run's `guard/guard-spec.json`, byte for byte;
- `guardConfigHash`: keccak256 of `abi.encode(guardConfig(), guardRoles())` as read from the
  deployment when the record was built. This is the hash the guard's own timelock schedules a
  change under, and the only thing `guardConfigMatches` compares.

What it does not cover: the code at the address. The registry checks that the address has code
and answers as a guard, nothing more; no code hash is in the record, so it cannot tell whether
the deployment runs the source the audit read, and an upgrade behind a proxy changes nothing in
its answer. It does not cover a proxy retrofit's policy set or invariant module either. And it is
a statement of who reviewed what, never that the contract has no defects.

Keys. On the local sandbox the auditor is a development key: index 10 of Anvil's public mnemonic,
used for nothing else and deliberately not one of the roles in `keys.ROLE_INDEX`. Anywhere else
the key comes from `BREACHZERO_FIREWALL_AUDITOR_KEY`, and a development key is refused. Signing
is not a transaction; registering is, so off the sandbox `register` returns the exact call
instead of sending it (anyone may submit a signed record: the signature is the authority).
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from eth_abi import encode as abi_encode
from eth_account import Account
from eth_account.messages import encode_typed_data
from eth_account.signers.local import LocalAccount
from web3 import Web3
from web3.contract import Contract
from web3.logs import DISCARD

from breachzero.firewall import abi as A
from breachzero.firewall import deploy as D
from breachzero.firewall import keys as K
from breachzero.firewall.attestation import _sign_digest
from breachzero.policy import PolicyViolation, assert_sandbox_rpc

REGISTRY = "AuditRegistry"
AUDITOR_ENV = "BREACHZERO_FIREWALL_AUDITOR_KEY"
AUDITOR_DEV_INDEX = 10          # sandbox only; see the module docstring
_DEV_INDICES = range(32)        # development keys that must never sign anywhere but the sandbox
SIGNATURE_SECP256K1 = 0         # AuditRegistry.SignatureType.SECP256K1
# The ERC-7512 draft's own EIP-712 domain, reproduced as written (the draft says 7652 there).
DOMAIN = {"name": "ERC-7652: Onchain Audit Representation", "version": "1.0"}
PRIMARY_TYPE = "GuardedAuditSummary"
# How long after its eta the guard still applies a scheduled configuration (`_CONFIG_GRACE` in
# BreachZeroGuard: a private constant with no getter, so it is written here). Later `applyConfig`
# reverts with ConfigExpired and the change has to be scheduled again.
CONFIG_GRACE = 14 * 86_400

COVERS = [
    "auditHash: keccak256 of the run's report.json",
    "guardSpecHash: keccak256 of the run's guard/guard-spec.json",
    "guardConfigHash: keccak256(abi.encode(guardConfig(), guardRoles())) of the deployment when the record was built",
]
DOES_NOT_COVER = [
    "the contract's code: no code hash is in the record, and the registry only checks that the address has code "
    "and answers guardConfig() and guardRoles()",
    "whether the deployment runs the source the audit read",
    "an upgrade of the logic behind a proxy, or a proxy retrofit's policy set and invariant module",
    "that the contract has no defects: a record says who reviewed what",
]


class AuditRecordError(RuntimeError):
    """The record cannot be built, signed or registered as asked."""


# ------------------------------------------------------------------ keys
def auditor_account(rpc_url: str, chain_id: int) -> LocalAccount:
    """The key that signs audit records: the development key on the sandbox, the environment elsewhere."""
    if K.is_sandbox(rpc_url, chain_id):
        return K.dev_account(AUDITOR_DEV_INDEX)
    key = os.environ.get(AUDITOR_ENV)
    if not key:
        raise PolicyViolation(f"{AUDITOR_ENV} is not set; no audit record can be signed for chain {chain_id}. "
                              "Development keys are only ever used on the local sandbox.")
    account = Account.from_key(key)
    assert_not_dev_key(account.address, chain_id)
    return account


def assert_not_dev_key(address: str, chain_id: int) -> None:
    if address.lower() in {K.dev_account(i).address.lower() for i in _DEV_INDICES}:
        raise PolicyViolation(f"refusing to sign an audit record for chain {chain_id} with a development key: "
                              "those keys are public and only ever used on the local sandbox")


# ------------------------------------------------------------------ ABI-driven structs
def _registry_function(name: str) -> dict:
    return next(i for i in A.abi(REGISTRY) if i.get("type") == "function" and i.get("name") == name)


def _to_tuple(value: Any, item: dict) -> Any:
    """A struct given by field name, in the order the ABI declares its fields."""
    if not item["type"].startswith("tuple"):
        return value
    if item["type"].endswith("[]"):
        return [_to_tuple(v, {**item, "type": "tuple"}) for v in value]
    return tuple(_to_tuple(value[c["name"]], c) for c in item["components"])


def _named(value: Any, item: dict) -> Any:
    """A struct the contract returned, by field name."""
    if not item["type"].startswith("tuple"):
        return value
    if item["type"].endswith("[]"):
        return [_named(v, {**item, "type": "tuple"}) for v in value]
    return {c["name"]: _named(v, c) for c, v in zip(item["components"], value)}


def _struct_name(item: dict) -> str:
    return item["internalType"].removeprefix("struct ").split(".")[-1].removesuffix("[]")


def eip712_types() -> dict[str, list[dict]]:
    """The EIP-712 type table of `GuardedAuditSummary`, read from the registry's ABI: struct names
    from `internalType`, field names and types as declared. Nothing is spelled out here twice."""
    types: dict[str, list[dict]] = {"EIP712Domain": [{"name": "name", "type": "string"},
                                                     {"name": "version", "type": "string"}]}

    def walk(item: dict) -> str:
        name = _struct_name(item)
        fields = []
        for c in item["components"]:
            if c["type"].startswith("tuple"):
                fields.append({"name": c["name"], "type": walk(c) + c["type"][len("tuple"):]})
            else:
                fields.append({"name": c["name"], "type": c["type"]})
        types[name] = fields
        return name

    walk(_registry_function("register")["inputs"][0])
    return types


def typed_data(audit: dict) -> dict:
    """What an off-chain signer (a wallet, eth_account) is given to sign for `audit`."""
    return {"types": eip712_types(), "primaryType": PRIMARY_TYPE, "domain": dict(DOMAIN), "message": audit}


def audit_digest(audit: dict) -> bytes:
    """The EIP-712 digest of `audit`, computed here. Equal to the registry's `auditDigest(audit)`."""
    signable = encode_typed_data(full_message=typed_data(audit))
    return bytes(Web3.keccak(b"\x19\x01" + signable.header + signable.body))


def audit_tuple(audit: dict) -> tuple:
    return _to_tuple(audit, _registry_function("register")["inputs"][0])


# ------------------------------------------------------------------ the guard configuration hash
def guard_config_hash(config: dict | tuple | list, roles: dict | tuple | list) -> bytes:
    """`keccak256(abi.encode(config, roles))`, the hash the guard's timelock and the registry use.

    Encoded with the types of `scheduleConfig(config, roles)` from the compiled ABI, so the field
    list and its order are never written down here.
    """
    fn = next(i for i in A.guard_abi() if i.get("type") == "function" and i.get("name") == "scheduleConfig")
    by_name = {i["name"]: i for i in fn["inputs"]}
    cfg = D.config_tuple(config) if isinstance(config, dict) else tuple(config)
    members = D.roles_tuple(roles) if isinstance(roles, dict) else tuple(roles)
    return bytes(Web3.keccak(abi_encode([A._canonical(by_name["config"]), A._canonical(by_name["roles"])],
                                        [cfg, members])))


def live_config_hash(w3: Web3, deployment: str) -> bytes:
    """The configuration hash of a deployed guard, read from the guard itself."""
    guard = D.guard(w3, deployment)
    return guard_config_hash(guard.functions.guardConfig().call(), guard.functions.guardRoles().call())


def scheduled_change(w3: Web3, deployment: str) -> dict:
    """The change scheduled on a guard's configuration timelock: `{hash, eta, expires_at, expired}`.

    The guard applies a scheduled change from its eta until `CONFIG_GRACE` later. After that it
    is still pending, and still what `pendingConfig()` and the registry report, but it can no
    longer be applied: it has to be scheduled again, which restarts its delay. `hash` is None
    and `expired` False when nothing is scheduled. Time is the chain's own.
    """
    pending, eta = D.guard(w3, deployment).functions.pendingConfig().call()
    if not int.from_bytes(bytes(pending), "big"):
        return {"hash": None, "eta": None, "expires_at": None, "expired": False}
    now = int(w3.eth.get_block("latest")["timestamp"])
    return {"hash": "0x" + bytes(pending).hex(), "eta": int(eta), "expires_at": int(eta) + CONFIG_GRACE,
            "expired": now > int(eta) + CONFIG_GRACE}


# ------------------------------------------------------------------ building a record
@dataclass
class AuditDraft:
    """An unsigned record: the summary by field name and where each hash came from."""

    audit: dict                      # GuardedAuditSummary by field name (bytes32 as bytes)
    chain_id: int
    deployment: str
    run_id: str
    contract_name: str               # the contract the audit's guard spec is for
    sources: dict = field(default_factory=dict)

    @property
    def digest(self) -> bytes:
        return audit_digest(self.audit)

    def to_json(self) -> dict:
        summary = self.audit["summary"]
        return {"run_id": self.run_id, "audited_source_contract": self.contract_name, "chain_id": self.chain_id,
                "deployment": self.deployment, "auditor": dict(summary["auditor"]), "issued_at": summary["issuedAt"],
                "ercs": list(summary["ercs"]), "audit_uri": summary["auditUri"],
                "audit_hash": "0x" + summary["auditHash"].hex(), "guard_spec_hash": "0x" + self.audit["guardSpecHash"].hex(),
                "guard_config_hash": "0x" + self.audit["guardConfigHash"].hex(), "digest": "0x" + self.digest.hex(),
                "sources": dict(self.sources), "covers": list(COVERS), "does_not_cover": list(DOES_NOT_COVER)}


def build(run_dir: str | Path, w3: Web3, deployment: str, *, auditor_name: str = "BreachZero",
          auditor_uri: str = "", authors: list[str] | None = None, ercs: list[int] | None = None,
          audit_uri: str = "", issued_at: int | None = None) -> AuditDraft:
    """The summary for the audit in `run_dir` and the guarded contract at `deployment`.

    Reads `report.json` and `guard/guard-spec.json` of the run and the guard's configuration from
    the chain. `issued_at` defaults to the chain's own time, because the registry compares it with
    `block.timestamp`. Raises AuditRecordError when the run has no usable guard spec or the
    address does not answer as a guard.
    """
    root = Path(run_dir)
    report_path, spec_path = root / "report.json", root / "guard" / "guard-spec.json"
    for path, what in ((report_path, "audit report"), (spec_path, "guard spec")):
        if not path.is_file():
            raise AuditRecordError(f"{path} does not exist: the run has no {what}")
    report_bytes, spec_bytes = report_path.read_bytes(), spec_path.read_bytes()
    try:
        report, spec = json.loads(report_bytes), json.loads(spec_bytes)
    except ValueError as e:
        raise AuditRecordError(f"the run's report or guard spec is not JSON: {e}") from None
    if spec.get("status") != "generated":
        raise AuditRecordError(f"the run's guard spec has status {spec.get('status')!r} "
                               f"({spec.get('reason') or 'no reason given'}): there is no guard to tie a record to")
    run_id = str(report.get("run_id") or (spec.get("origin") or {}).get("run_id") or root.name)
    spec_run = (spec.get("origin") or {}).get("run_id")
    if spec_run and report.get("run_id") and spec_run != report["run_id"]:
        raise AuditRecordError(f"the guard spec is of run {spec_run} and the report of run {report['run_id']}")

    address = Web3.to_checksum_address(deployment)
    if not w3.eth.get_code(address):
        raise AuditRecordError(f"{address} has no code on chain {w3.eth.chain_id}")
    try:
        config_hash = live_config_hash(w3, address)
    except Exception as e:
        raise AuditRecordError(f"{address} does not answer guardConfig() and guardRoles(): {type(e).__name__}") from None
    chain_id = int(w3.eth.chain_id)
    stamp = int(issued_at) if issued_at is not None else int(w3.eth.get_block("latest")["timestamp"])
    mode = (spec.get("origin") or {}).get("mode")
    audit = {
        "summary": {
            "auditor": {"name": auditor_name, "uri": auditor_uri,
                        "authors": list(authors) if authors is not None else
                        [f"BreachZero audit pipeline ({mode} mode)" if mode else "BreachZero audit pipeline"]},
            "issuedAt": stamp,
            "ercs": [int(e) for e in (ercs or [])],
            "auditedContract": {"chainId": chain_id.to_bytes(32, "big"), "deployment": address},
            "auditHash": bytes(Web3.keccak(report_bytes)),
            "auditUri": audit_uri,
        },
        "guardSpecHash": bytes(Web3.keccak(spec_bytes)),
        "guardConfigHash": config_hash,
    }
    return AuditDraft(audit=audit, chain_id=chain_id, deployment=address, run_id=run_id,
                      contract_name=str((spec.get("contract") or {}).get("name") or ""),
                      sources={"report": str(report_path), "guard_spec": str(spec_path),
                               "guard_config": f"guardConfig() and guardRoles() of {address} at block {w3.eth.block_number}"})


def sign(draft: AuditDraft, account: LocalAccount) -> bytes:
    """The auditor's 65-byte `r || s || v` signature over the draft's EIP-712 digest."""
    return _sign_digest(account, draft.digest)


# ------------------------------------------------------------------ the registry
def registry_contract(w3: Web3, address: str) -> Contract:
    return w3.eth.contract(address=Web3.to_checksum_address(address), abi=A.abi(REGISTRY))


def deploy_registry(w3: Web3, rpc_url: str, owner: str, auditors: list[str] | None = None) -> Contract:
    """A registry on the local sandbox, owned by `owner`, trusting `auditors`. Sandbox only."""
    assert_sandbox_rpc(rpc_url, w3.eth.chain_id)
    factory = w3.eth.contract(abi=A.abi(REGISTRY), bytecode=A.bytecode(REGISTRY))
    receipt = w3.eth.wait_for_transaction_receipt(factory.constructor(owner).transact({"from": owner}))
    if receipt["status"] != 1:
        raise AuditRecordError("deploying the audit registry failed")
    registry = registry_contract(w3, receipt["contractAddress"])
    for key in auditors or []:
        D.send(w3, registry.functions.setAuditor(Web3.to_checksum_address(key), True), owner)
    return registry


def register(w3: Web3, rpc_url: str, registry: str, draft: AuditDraft, *, signer: LocalAccount | None = None,
             sender: str | None = None, signed_at: int | None = None) -> dict:
    """Sign `draft` and register it. On the sandbox the transaction is sent from `sender` (an
    unlocked account; anyone may submit). Anywhere else nothing is sent and the call is returned.

    Returns `{executed, tx, index, proposed, auditor, digest, signature, signed_at, trusted}`.
    Raises AuditRecordError when the registry computes another digest than this module (then the
    signature would be worthless) or when the registry refuses the record.
    """
    chain_id = int(w3.eth.chain_id)
    if chain_id != draft.chain_id:
        raise AuditRecordError(f"the record is for chain {draft.chain_id}, this node is chain {chain_id}")
    account = signer or auditor_account(rpc_url, chain_id)
    sandbox = K.is_sandbox(rpc_url, chain_id)
    if not sandbox:
        assert_not_dev_key(account.address, chain_id)
    contract = registry_contract(w3, registry)
    as_tuple = audit_tuple(draft.audit)
    on_chain = bytes(contract.functions.auditDigest(as_tuple).call())
    if on_chain != draft.digest:
        raise AuditRecordError("the registry computes another EIP-712 digest for this record than this module: "
                               "nothing was signed")
    signature = sign(draft, account)
    stamp = int(signed_at) if signed_at is not None else max(int(draft.audit["summary"]["issuedAt"]),
                                                             int(w3.eth.get_block("latest")["timestamp"]))
    call = contract.functions.register(as_tuple, stamp, (SIGNATURE_SECP256K1, signature))
    out: dict[str, Any] = {"executed": False, "tx": None, "index": None, "proposed": None, "registry": contract.address,
                           "auditor": account.address, "digest": "0x" + draft.digest.hex(),
                           "signature": "0x" + signature.hex(), "signed_at": stamp,
                           "trusted": bool(contract.functions.isAuditor(account.address).call())}
    data = contract.encode_abi("register", [as_tuple, stamp, (SIGNATURE_SECP256K1, signature)])
    if not sandbox:
        out["proposed"] = {"to": contract.address, "data": data, "value": "0", "chain_id": chain_id,
                           "function": A._signature(_registry_function("register")), "signer": "anyone"}
        return out
    assert_sandbox_rpc(rpc_url, chain_id)
    origin = Web3.to_checksum_address(sender) if sender else w3.eth.accounts[0]
    try:
        call.call({"from": origin})          # a refusal is read here, by name, before anything is sent
    except Exception as e:
        err = A.decode_error(getattr(e, "data", None)) if isinstance(getattr(e, "data", None), (str, bytes)) else None
        raise AuditRecordError(f"the registry refuses the record: {A.describe_error(err) if err else e}") from None
    receipt = D.send(w3, call, origin)
    [log] = contract.events.AuditRegistered().process_receipt(receipt, errors=DISCARD)
    out.update(executed=True, tx=Web3.to_hex(receipt["transactionHash"]), index=int(log["args"]["index"]))
    return out


def status(w3: Web3, registry: str, deployment: str) -> dict:
    """Where `deployment` stands in `registry` right now, with the current record when there is one.

    `config_matches` is the registry's own answer: a trusted record exists and the guard
    configuration that is live hashes to the one it was written for.
    """
    contract = registry_contract(w3, registry)
    address = Web3.to_checksum_address(deployment)
    raw = _named(contract.functions.auditStatus(address).call(), _registry_function("auditStatus")["outputs"][0])
    hexed = lambda value: "0x" + bytes(value).hex()   # noqa: E731
    out: dict[str, Any] = {
        "registry": contract.address, "deployment": address, "records": int(raw["records"]),
        "trusted": bool(raw["trusted"]), "index": int(raw["index"]) if raw["trusted"] else None,
        "config_matches": bool(raw["configMatches"]), "pending_matches": bool(raw["pendingMatches"]),
        "audited_config_hash": hexed(raw["auditedConfigHash"]), "live_config_hash": hexed(raw["liveConfigHash"]),
        "pending_config_hash": hexed(raw["pendingConfigHash"]) if int.from_bytes(raw["pendingConfigHash"], "big") else None,
        # The registry reports a pending change for as long as the guard has one. Whether it can
        # still be applied is the guard's rule (14 days from its eta) and is read from the guard.
        "pending_expired": scheduled_change(w3, address)["expired"],
        "record": None, "covers": list(COVERS), "does_not_cover": list(DOES_NOT_COVER)}
    if raw["trusted"]:
        record = _named(contract.functions.auditAt(address, raw["index"]).call(),
                        _registry_function("auditAt")["outputs"][0])
        summary = record["audit"]["summary"]
        out["record"] = {"auditor_key": record["auditorKey"], "auditor": summary["auditor"]["name"],
                         "authors": list(summary["auditor"]["authors"]), "issued_at": int(summary["issuedAt"]),
                         "signed_at": int(record["signedAt"]), "registered_at": int(record["registeredAt"]),
                         "audit_hash": hexed(summary["auditHash"]), "audit_uri": summary["auditUri"],
                         "guard_spec_hash": hexed(record["audit"]["guardSpecHash"]),
                         "guard_config_hash": hexed(record["audit"]["guardConfigHash"]),
                         "digest": hexed(record["digest"])}
    out["reading"] = reading(out)
    return out


def reading(state: dict) -> str:
    """One sentence for a person: what the registry's answer means and what it does not."""
    if not state["records"]:
        return "No audit record is registered for this address."
    if not state["trusted"]:
        return "Records exist, but none is signed by a key the registry trusts today."
    expired = (" A configuration change was scheduled on the guard and not applied in time: it has expired and "
               "cannot be applied unless it is scheduled again.")
    if state["config_matches"]:
        pending = (expired if state.get("pending_expired") else
                   " A change to a different configuration is scheduled on the guard: once it is applied this "
                   "will no longer hold.") if state["pending_config_hash"] and not state["pending_matches"] else ""
        return ("The guard configuration that is live is the one the current record was written for." + pending
                + " The record does not cover the contract's code.")
    pending = (expired if state["pending_config_hash"] and state.get("pending_expired") else
               " A configuration change is scheduled; it is the audited one." if state["pending_matches"]
               else " Another configuration change is scheduled." if state["pending_config_hash"] else "")
    return ("The guard configuration that is live is NOT the one the current record was written for: limits or "
            "roles were changed after the audit." + pending + " The record does not cover the contract's code.")
