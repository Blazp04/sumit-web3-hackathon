"""Attestations for published findings.

Two things live here.

**Attested findings.** A finding that no registered invariant can demonstrate has no ZK proof.
It can still be published, but as what it is: a statement an operator signed, labelled
"attested", never "proven". `attest_finding` records who vouched for it.

**EAS.** Published findings can additionally be written to the Ethereum Attestation Service as a
public indexing layer. The escrow's events remain the source of truth; EAS only makes findings
discoverable. The adapter has two backends:

* `LocalAttestations` (default): attestations are stored in this database with a deterministic
  UID, so local development needs no EAS deployment;
* `EasAttestations`: sends `EAS.attest` on a real network. It is constructed only when
  `BREACHZERO_EAS_ENABLED=true` and the EAS chain, RPC, schema UID and a signer key are all
  configured explicitly.

Either way an attestation is created only for a finding that has passed the disclosure
requirements. Nothing here is called before that.
"""

from __future__ import annotations

import json
import os
import time
from typing import Protocol

from eth_abi import encode
from eth_utils import keccak, to_checksum_address
from web3 import Web3

from breachzero.marketplace.db import MarketStore
from breachzero.marketplace.models import ZERO_ADDRESS, ZkStatus

SCHEMA = ("uint256 chainId,address escrow,uint256 requestId,bytes32 findingKey,uint8 tier,uint8 verification,"
          "bytes32 reportSummaryHash")
SCHEMA_TYPES = ["uint256", "address", "uint256", "bytes32", "uint8", "uint8", "bytes32"]
# verification: how the finding was established
ATTESTED, MOCK, GROTH16 = 0, 1, 2
BASE_SEPOLIA = 84532
# EAS is a predeploy on OP-stack chains, Base Sepolia included.
EAS_PREDEPLOY = "0x4200000000000000000000000000000000000021"
EAS_ABI = json.loads("""[{"type":"function","name":"attest","stateMutability":"payable","inputs":[{"name":"request","type":"tuple",
 "components":[{"name":"schema","type":"bytes32"},{"name":"data","type":"tuple","components":[
 {"name":"recipient","type":"address"},{"name":"expirationTime","type":"uint64"},{"name":"revocable","type":"bool"},
 {"name":"refUID","type":"bytes32"},{"name":"data","type":"bytes"},{"name":"value","type":"uint256"}]}]}],
 "outputs":[{"type":"bytes32"}]},
 {"type":"event","name":"Attested","anonymous":false,"inputs":[{"name":"recipient","type":"address","indexed":true},
 {"name":"attester","type":"address","indexed":true},{"name":"uid","type":"bytes32","indexed":false},
 {"name":"schemaUID","type":"bytes32","indexed":true}]}]""")


def verification_code(zk_status: str | None, track: str) -> int:
    if track != "zk":
        return ATTESTED
    return GROTH16 if zk_status == ZkStatus.PROOF_VERIFIED.value else MOCK


def encode_data(*, chain_id: int, escrow: str, onchain_id: int, finding_key: str, tier: int, verification: int,
                summary_hash: str) -> bytes:
    return encode(SCHEMA_TYPES, [chain_id, to_checksum_address(escrow), int(onchain_id), bytes.fromhex(finding_key[2:]),
                                 tier, verification, bytes.fromhex(summary_hash[2:])])


def finding_key(request_id: str, finding_id: str, commitment: str | None) -> str:
    """The registry key of a finding: its exploit commitment when proven, else a hash of its ids."""
    return commitment or "0x" + keccak(text=f"breachzero:attested:{request_id}:{finding_id}").hex()


class AttestationBackend(Protocol):
    name: str

    def attest(self, *, data: bytes, recipient: str, fields: dict) -> dict: ...


class LocalAttestations:
    """Development backend: a row in the database, shaped like an EAS attestation."""

    name = "local"

    def __init__(self, db: MarketStore, attester: str = ZERO_ADDRESS):
        self.db, self.attester = db, attester

    def attest(self, *, data: bytes, recipient: str, fields: dict) -> dict:
        now = int(time.time())
        schema_uid = "0x" + keccak(text=SCHEMA).hex()
        uid = "0x" + keccak(encode(["bytes32", "address", "address", "uint64", "bytes"],
                                   [bytes.fromhex(schema_uid[2:]), to_checksum_address(self.attester),
                                    to_checksum_address(recipient), now, data])).hex()
        return {"backend": self.name, "uid": uid, "schema": SCHEMA, "schema_uid": schema_uid,
                "attester": self.attester, "recipient": recipient, "time": now, "data": "0x" + data.hex(),
                "fields": fields, "onchain": False,
                "note": "Local development attestation. Not written to any chain."}


class EasAttestations:
    """Real EAS on a configured network (Base Sepolia by default)."""

    name = "eas"

    def __init__(self, rpc_url: str, chain_id: int, schema_uid: str, key: str, contract: str = EAS_PREDEPLOY):
        self.w3 = Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": 30}))
        self.chain_id, self.schema_uid = chain_id, schema_uid
        self.account = self.w3.eth.account.from_key(key)
        self.eas = self.w3.eth.contract(address=to_checksum_address(contract), abi=EAS_ABI)

    def attest(self, *, data: bytes, recipient: str, fields: dict) -> dict:
        if self.w3.eth.chain_id != self.chain_id:
            raise RuntimeError(f"the EAS RPC is on chain {self.w3.eth.chain_id}, expected {self.chain_id}")
        req = (bytes.fromhex(self.schema_uid[2:]), (to_checksum_address(recipient), 0, True, b"\x00" * 32, data, 0))
        tx = self.eas.functions.attest(req).build_transaction({
            "from": self.account.address, "nonce": self.w3.eth.get_transaction_count(self.account.address),
            "chainId": self.chain_id})
        tx_hash = self.w3.eth.send_raw_transaction(self.account.sign_transaction(tx).raw_transaction)
        receipt = self.w3.eth.wait_for_transaction_receipt(tx_hash, timeout=180)
        if receipt["status"] != 1:
            raise RuntimeError("the EAS attestation transaction reverted")
        logs = self.eas.events.Attested().process_receipt(receipt)
        uid = "0x" + bytes(logs[0]["args"]["uid"]).hex() if logs else None
        return {"backend": self.name, "uid": uid, "schema": SCHEMA, "schema_uid": self.schema_uid,
                "attester": self.account.address, "recipient": recipient, "time": int(time.time()),
                "data": "0x" + data.hex(), "fields": fields, "onchain": True, "chain_id": self.chain_id,
                "tx": "0x" + bytes(tx_hash).hex()}


def backend_from_env(db: MarketStore, attester: str = ZERO_ADDRESS) -> AttestationBackend:
    """The local backend unless real EAS is switched on *and* fully configured."""
    env = os.environ
    if (env.get("BREACHZERO_EAS_ENABLED") or "").lower() not in {"1", "true", "yes"}:
        return LocalAttestations(db, attester)
    missing = [k for k in ("BREACHZERO_EAS_RPC_URL", "BREACHZERO_EAS_SCHEMA_UID", "BREACHZERO_EAS_KEY") if not env.get(k)]
    if missing:
        raise RuntimeError(f"BREACHZERO_EAS_ENABLED is set but {missing} are missing")
    return EasAttestations(env["BREACHZERO_EAS_RPC_URL"], int(env.get("BREACHZERO_EAS_CHAIN_ID") or BASE_SEPOLIA),
                           env["BREACHZERO_EAS_SCHEMA_UID"], env["BREACHZERO_EAS_KEY"],
                           env.get("BREACHZERO_EAS_CONTRACT") or EAS_PREDEPLOY)
