"""Chain service: the backend's view of the `AuditEscrow` contracts.

Addresses come from the deployment manifest written by `contracts/script/Deploy.s.sol`
(`contracts/deployments/<chainId>.json`), the ABI from the Foundry artifact. This module reads
state, relays the few operator transactions, and keeps an index of the escrow's event log.

It deliberately contains no accounting. Collected amounts, base fees, reward budgets, refunds and
phases are whatever the contract returns: the escrow is the source of truth for money.

Signing: the operator key is read from `BREACHZERO_OPERATOR_KEY` when a transaction is sent and is
never stored or logged. On the local development chain (loopback RPC, chain id 31337) the node's
own unlocked account for the manifest's operator is used instead, so local runs need no key at
all. Nothing in the AI agent can reach this module.
"""

from __future__ import annotations

import json
import logging
import os
import threading
from pathlib import Path
from typing import Any

from eth_utils import keccak, to_checksum_address
from pydantic import BaseModel, Field
from web3 import Web3
from web3.exceptions import ContractCustomError, ContractLogicError

from breachzero.marketplace.db import MarketStore
from breachzero.marketplace.models import LOCAL_CHAIN_ID, ZERO_ADDRESS, ChainPhase
from breachzero.policy import is_loopback_url
from breachzero.sandbox.workspace import ROOT

log = logging.getLogger("breachzero.chain")

CONTRACTS = ROOT / "contracts"
ABI_PATH = CONTRACTS / "out" / "AuditEscrow.sol" / "AuditEscrow.json"
BASE_SEPOLIA = 84532
LEFTOVER = ["refund_pro_rata", "fix_bounty"]
FINDING_STATUS = ["none", "pending", "rejected", "finalized"]
ERC20_ABI = json.loads("""[
 {"type":"function","name":"balanceOf","stateMutability":"view","inputs":[{"name":"a","type":"address"}],"outputs":[{"type":"uint256"}]},
 {"type":"function","name":"allowance","stateMutability":"view","inputs":[{"name":"o","type":"address"},{"name":"s","type":"address"}],"outputs":[{"type":"uint256"}]},
 {"type":"function","name":"approve","stateMutability":"nonpayable","inputs":[{"name":"s","type":"address"},{"name":"v","type":"uint256"}],"outputs":[{"type":"bool"}]},
 {"type":"function","name":"decimals","stateMutability":"view","inputs":[],"outputs":[{"type":"uint8"}]},
 {"type":"function","name":"symbol","stateMutability":"view","inputs":[],"outputs":[{"type":"string"}]},
 {"type":"function","name":"mint","stateMutability":"nonpayable","inputs":[{"name":"to","type":"address"},{"name":"amount","type":"uint256"}],"outputs":[]}
]""")
VERIFIER_ABI = json.loads("""[{"type":"function","name":"verifyProof","stateMutability":"view","inputs":[
 {"name":"programVKey","type":"bytes32"},{"name":"publicValues","type":"bytes"},{"name":"proofBytes","type":"bytes"}],"outputs":[]}]""")
EIP1271_ABI = json.loads("""[{"type":"function","name":"isValidSignature","stateMutability":"view","inputs":[
 {"name":"hash","type":"bytes32"},{"name":"signature","type":"bytes"}],"outputs":[{"type":"bytes4"}]}]""")
EIP1271_MAGIC = bytes.fromhex("1626ba7e")


class ChainError(RuntimeError):
    def __init__(self, message: str, *, code: str = "chain_error"):
        super().__init__(message)
        self.code = code


def jsonable(v: Any) -> Any:
    """Contract values as JSON: bytes as hex, amounts as decimal strings (they exceed JS numbers)."""
    if isinstance(v, (bytes, bytearray)):
        return "0x" + bytes(v).hex()
    if isinstance(v, bool):
        return v
    if isinstance(v, int):
        return v if abs(v) < 2 ** 53 else str(v)
    if isinstance(v, (list, tuple)):
        return [jsonable(x) for x in v]
    if isinstance(v, dict) or hasattr(v, "items"):
        return {k: jsonable(x) for k, x in dict(v).items()}
    return v


class Deployment(BaseModel):
    """The deployment manifest, in the format documented in docs/local-blockchain.md."""

    chain_id: int
    rpc_url: str
    contracts: dict[str, dict] = Field(default_factory=dict)
    roles: dict[str, str] = Field(default_factory=dict)
    config: dict[str, Any] = Field(default_factory=dict)
    source: str = ""

    @classmethod
    def from_manifest(cls, data: dict, source: str = "") -> "Deployment":
        return cls(chain_id=int(data["chainId"]), rpc_url=str(data.get("rpcUrl") or ""),
                   contracts=data.get("contracts") or {}, roles=data.get("roles") or {},
                   config=data.get("config") or {}, source=source)

    @classmethod
    def load(cls, path: Path | None = None) -> "Deployment | None":
        """BREACHZERO_DEPLOYMENT, else the local manifest. None when there is no deployment yet."""
        path = Path(path or os.environ.get("BREACHZERO_DEPLOYMENT") or CONTRACTS / "deployments" / "31337.json")
        if not path.is_file():
            return None
        dep = cls.from_manifest(json.loads(path.read_text()), source=str(path))
        rpc = (os.environ.get("BREACHZERO_RPC_URL") or "").strip()
        return dep.model_copy(update={"rpc_url": rpc}) if rpc else dep

    def address(self, name: str) -> str | None:
        entry = self.contracts.get(name)
        return to_checksum_address(entry["address"]) if entry and entry.get("address") else None

    @property
    def is_local(self) -> bool:
        return self.chain_id == LOCAL_CHAIN_ID and is_loopback_url(self.rpc_url)

    def escrow_for(self, kind: str) -> str | None:
        """`mock` or `groth16`: a request lives in exactly one escrow and proofs are bound to it."""
        key = "mockVerifierEscrow" if kind == "mock" else "groth16VerifierEscrow"
        return self.address(str(self.config.get(key) or ("AuditEscrow" if kind == "mock" else "AuditEscrowGroth16")))

    def escrow_kind(self, address: str) -> str | None:
        for kind in ("mock", "groth16"):
            if (self.escrow_for(kind) or "").lower() == address.lower():
                return kind
        return None

    @property
    def escrows(self) -> list[str]:
        return [a for a in (self.escrow_for("mock"), self.escrow_for("groth16")) if a]


class ChainService:
    def __init__(self, deployment: Deployment, db: MarketStore | None = None, abi: list | None = None,
                 w3: Web3 | None = None):
        self.dep = deployment
        self.db = db
        self.abi = abi or json.loads(ABI_PATH.read_text())["abi"]
        self.w3 = w3 or Web3(Web3.HTTPProvider(deployment.rpc_url, request_kwargs={"timeout": 30}))
        self._errors = {keccak(text=f"{e['name']}({','.join(i['type'] for i in e['inputs'])})")[:4]: e["name"]
                        for e in self.abi if e["type"] == "error"}
        self._events = {e["name"]: e for e in self.abi if e["type"] == "event"}
        # Struct field names are read from the ABI rather than repeated here, so a field added to
        # the contract cannot silently shift every value after it.
        self._fields = {name: self._struct_fields(name) for name in ("getTerms", "getRequest", "getFinding")}
        self._tx_lock = threading.Lock()
        self._immutables: dict[tuple[str, str], Any] = {}

    def _struct_fields(self, function: str) -> list[str]:
        fn = next((f for f in self.abi if f["type"] == "function" and f["name"] == function), None)
        if fn is None or not fn["outputs"] or not fn["outputs"][0].get("components"):
            raise ChainError(f"the escrow ABI has no struct-returning {function}(); rebuild contracts/out",
                             code="abi_mismatch")
        return [c["name"] for c in fn["outputs"][0]["components"]]

    # ------------------------------------------------------------------ basics
    @classmethod
    def from_env(cls, db: MarketStore | None = None) -> "ChainService | None":
        dep = Deployment.load()
        if dep is None or not dep.rpc_url or not dep.escrows:
            return None
        if dep.chain_id not in allowed_chains():
            raise ChainError(f"chain {dep.chain_id} is not enabled; set BREACHZERO_CHAINS to allow it",
                             code="chain_not_enabled")
        return cls(dep, db)

    def connected(self) -> bool:
        try:
            return self.w3.is_connected() and self.w3.eth.chain_id == self.dep.chain_id
        except Exception:
            return False

    def require(self) -> None:
        if not self.connected():
            raise ChainError(f"no node for chain {self.dep.chain_id} at the configured RPC", code="chain_unavailable")

    def escrow(self, address: str | None = None):
        return self.w3.eth.contract(address=to_checksum_address(address or self.dep.escrows[0]), abi=self.abi)

    def block_time(self) -> int:
        return int(self.w3.eth.get_block("latest")["timestamp"])

    def _immutable(self, escrow: str, name: str):
        key = (escrow.lower(), name)
        if key not in self._immutables:
            self._immutables[key] = getattr(self.escrow(escrow).functions, name)().call()
        return self._immutables[key]

    def operator(self, escrow: str | None = None) -> str:
        return self._immutable(escrow or self.dep.escrows[0], "OPERATOR")

    def arbiter(self, escrow: str | None = None) -> str:
        return self._immutable(escrow or self.dep.escrows[0], "ARBITER")

    def program_vkey(self, escrow: str) -> str:
        return "0x" + bytes(self._immutable(escrow, "PROGRAM_VKEY")).hex()

    def code_hash(self, address: str) -> str | None:
        code = self.w3.eth.get_code(to_checksum_address(address))
        return ("0x" + keccak(bytes(code)).hex()) if code else None

    # ------------------------------------------------------------------ reads
    def request_count(self, escrow: str) -> int:
        return int(self.escrow(escrow).functions.requestCount().call())

    def request(self, escrow: str, onchain_id: int) -> dict | None:
        """Terms and live state of a request, straight from the contract."""
        c = self.escrow(escrow)
        state = dict(zip(self._fields["getRequest"], c.functions.getRequest(int(onchain_id)).call()))
        if state["phase"] == ChainPhase.NONE:
            return None
        terms = dict(zip(self._fields["getTerms"], c.functions.getTerms(int(onchain_id)).call()))
        collected, goal, bps = c.functions.fundingProgress(int(onchain_id)).call()
        tiers = bytes(c.functions.invariantTiers(int(onchain_id)).call())
        out = {
            "onchain_id": int(onchain_id), "escrow": to_checksum_address(escrow), "chain_id": self.dep.chain_id,
            "phase": ChainPhase(state["phase"]).name, "terms": jsonable(terms), "state": jsonable(state),
            "funding": {"collected": str(collected), "goal": str(goal), "bps": int(bps),
                        "remaining": str(max(0, goal - collected))},
            "invariant_tiers": list(tiers), "block_time": self.block_time(),
        }
        out["terms"]["leftover"] = LEFTOVER[terms["leftover"]]
        return out

    def contribution(self, escrow: str, onchain_id: int, account: str) -> dict:
        c, a = self.escrow(escrow), to_checksum_address(account)
        return {"contributed": str(c.functions.contributionOf(int(onchain_id), a).call()),
                "matched": str(c.functions.matchedOf(int(onchain_id), a).call()),
                "refund": str(c.functions.refundOf(int(onchain_id), a).call()),
                "refund_claimed": bool(c.functions.refundClaimed(int(onchain_id), a).call())}

    def _finding(self, escrow: str, row) -> dict:
        request_id, key, f = row
        f = dict(zip(self._fields["getFinding"], f))
        reward = self.escrow(escrow).functions.rewardOf(int(request_id), key).call()
        return {"onchain_id": int(request_id), "key": "0x" + bytes(key).hex(),
                "status": FINDING_STATUS[f["status"]], "tier": int(f["tier"]), "paid": bool(f["paid"]),
                "invariant_id": int(f["invariantId"]), "challenge_end": int(f["challengeEnd"]),
                "claimant": f["claimant"], "nominal": str(f["nominal"]), "reward": str(reward)}

    def findings_of_request(self, escrow: str, onchain_id: int) -> list[dict]:
        """The public registry of one request: findings exist on-chain only after disclosure."""
        return [self._finding(escrow, r) for r in self.escrow(escrow).functions.findingsOfRequest(int(onchain_id)).call()]

    def findings_of_target(self, escrow: str, target: str) -> list[dict]:
        return [self._finding(escrow, r)
                for r in self.escrow(escrow).functions.findingsOf(to_checksum_address(target)).call()]

    def requests_of_target(self, escrow: str, target: str) -> list[int]:
        return [int(x) for x in self.escrow(escrow).functions.requestsOfTarget(to_checksum_address(target)).call()]

    def token_info(self, token: str) -> dict:
        if int(token, 16) == 0:
            return {"address": ZERO_ADDRESS, "symbol": "ETH", "decimals": 18, "native": True}
        c = self.w3.eth.contract(address=to_checksum_address(token), abi=ERC20_ABI)
        return {"address": to_checksum_address(token), "symbol": c.functions.symbol().call(),
                "decimals": int(c.functions.decimals().call()), "native": False}

    # ------------------------------------------------------------------ verification helpers
    def verify_proof_onchain(self, escrow: str, public_values: str, proof: str) -> tuple[bool, str]:
        """Ask the escrow's own verifier contract (read-only call). Same check `submitFinding` runs."""
        verifier = self.w3.eth.contract(address=self._immutable(escrow, "VERIFIER"), abi=VERIFIER_ABI)
        try:
            verifier.functions.verifyProof(self._immutable(escrow, "PROGRAM_VKEY"), bytes.fromhex(public_values[2:]),
                                           bytes.fromhex(proof[2:])).call()
            return True, "accepted by the escrow's verifier"
        except (ContractLogicError, ValueError) as e:
            return False, f"rejected by the escrow's verifier: {self._reason(e)}"

    def is_valid_signature(self, account: str, digest: bytes, signature: bytes) -> bool:
        """EIP-1271: does the contract wallet at `account` accept this signature?"""
        if not self.w3.eth.get_code(to_checksum_address(account)):
            return False
        c = self.w3.eth.contract(address=to_checksum_address(account), abi=EIP1271_ABI)
        try:
            return bytes(c.functions.isValidSignature(digest, signature).call()) == EIP1271_MAGIC
        except Exception:
            return False

    # ------------------------------------------------------------------ operator transactions
    def _reason(self, e: Exception) -> str:
        data = getattr(e, "data", None)
        if isinstance(e, ContractCustomError) or (isinstance(data, str) and data.startswith("0x")):
            raw = bytes.fromhex(str(data or e.args[0])[2:10]) if data or e.args else b""
            name = self._errors.get(raw)
            if name:
                return name
        return str(getattr(e, "message", None) or e)[:200]

    def can_sign(self) -> bool:
        if os.environ.get("BREACHZERO_OPERATOR_KEY"):
            return True
        try:
            return self.dep.is_local and self.operator() in self.w3.eth.accounts
        except Exception:
            return False

    def _send(self, fn, *, sender: str | None = None, value: int = 0) -> dict:
        """Simulate, send and wait for one transaction. A revert surfaces the contract's error name."""
        self.require()
        key = os.environ.get("BREACHZERO_OPERATOR_KEY")
        with self._tx_lock:
            if key and sender is None:
                account = self.w3.eth.account.from_key(key)
                frm = account.address
            else:
                frm = to_checksum_address(sender or self.operator())
                if not self.dep.is_local:
                    raise ChainError("BREACHZERO_OPERATOR_KEY is required to send transactions on this chain",
                                     code="no_signer")
                account = None
            try:
                fn.call({"from": frm, "value": value})
                if account is None:
                    tx_hash = fn.transact({"from": frm, "value": value})
                else:
                    tx = fn.build_transaction({"from": frm, "value": value, "nonce": self.w3.eth.get_transaction_count(frm),
                                               "chainId": self.dep.chain_id})
                    tx_hash = self.w3.eth.send_raw_transaction(account.sign_transaction(tx).raw_transaction)
            except (ContractLogicError, ValueError) as e:
                raise ChainError(f"the escrow rejected {fn.fn_name}: {self._reason(e)}", code="reverted") from e
            receipt = self.w3.eth.wait_for_transaction_receipt(tx_hash, timeout=120)
        if receipt["status"] != 1:
            raise ChainError(f"{fn.fn_name} reverted on-chain", code="reverted")
        return {"tx": "0x" + bytes(tx_hash).hex(), "block": receipt["blockNumber"]}

    def set_controller(self, escrow: str, onchain_id: int, controller: str) -> dict:
        return self._send(self.escrow(escrow).functions.setController(int(onchain_id), to_checksum_address(controller)))

    def start_audit(self, escrow: str, onchain_id: int, claimant: str) -> dict:
        return self._send(self.escrow(escrow).functions.startAudit(int(onchain_id), to_checksum_address(claimant)))

    def commit_report(self, escrow: str, onchain_id: int, commitment: str, findings_root: str, run_hash: str) -> dict:
        return self._send(self.escrow(escrow).functions.commitReport(
            int(onchain_id), bytes.fromhex(commitment[2:]), bytes.fromhex(findings_root[2:]),
            bytes.fromhex(run_hash[2:])))

    def release_base_fee(self, escrow: str, onchain_id: int) -> dict:
        return self._send(self.escrow(escrow).functions.releaseBaseFee(int(onchain_id)))

    def submit_finding(self, escrow: str, onchain_id: int, public_values: str, proof: str, merkle_proof: list[str]) -> dict:
        """Relay a proven finding after its disclosure date. Anyone may relay: the reward goes to
        the claimant committed inside the proof."""
        return self._send(self.escrow(escrow).functions.submitFinding(
            int(onchain_id), bytes.fromhex(public_values[2:]), bytes.fromhex(proof[2:]),
            [bytes.fromhex(p[2:]) for p in merkle_proof]))

    def reveal_report(self, escrow: str, onchain_id: int, summary_hash: str, technical_hash: str, salt: str) -> dict:
        """Open the report commitment after the disclosure date. The reveal carries no location:
        the report is identified by its summary hash, so nobody can attach a link by sending the
        preimage first. Use `publish_report_uri` to say where it is hosted."""
        return self._send(self.escrow(escrow).functions.revealReport(
            int(onchain_id), bytes.fromhex(summary_hash[2:]), bytes.fromhex(technical_hash[2:]),
            bytes.fromhex(salt[2:])))

    def publish_report_uri(self, escrow: str, onchain_id: int, uri: str) -> dict:
        """Operator hint for where the revealed report can be fetched. Advisory only: readers must
        check the content against the revealed summary hash."""
        return self._send(self.escrow(escrow).functions.publishReportURI(int(onchain_id), uri))

    def finalize_finding(self, escrow: str, onchain_id: int, key: str) -> dict:
        return self._send(self.escrow(escrow).functions.finalizeFinding(int(onchain_id), bytes.fromhex(key[2:])))

    def settle(self, escrow: str, onchain_id: int) -> dict:
        return self._send(self.escrow(escrow).functions.settle(int(onchain_id)))

    def withdraw_reward(self, escrow: str, onchain_id: int, key: str) -> dict:
        return self._send(self.escrow(escrow).functions.withdrawReward(int(onchain_id), bytes.fromhex(key[2:])))

    def mark_failed(self, escrow: str, onchain_id: int) -> dict:
        return self._send(self.escrow(escrow).functions.markFailed(int(onchain_id)))

    # ------------------------------------------------------------------ event index
    def sync_events(self, max_blocks: int = 5000) -> list[dict]:
        """Pull new escrow logs into the index. Safe to call from several places and after a
        restart: the cursor is persisted and inserts are idempotent. The last few blocks are
        re-read every time so a short reorg cannot leave a hole."""
        if self.db is None:
            return []
        self.require()
        head = self.w3.eth.block_number
        fresh: list[dict] = []
        for escrow in self.dep.escrows:
            key = f"events:{self.dep.chain_id}:{escrow.lower()}"
            cursor = self.db.cursor(key, -1)
            # The index belongs to one chain history. If the block we last indexed is gone or has
            # another hash, the chain was reset (a restarted local node) or reorganised past our
            # window: the stored requests no longer describe it, and saying so beats serving them.
            # An index written before block hashes were recorded has no ":hash" row: check only the height.
            stored_tag = self.db.cursor(key + ":hash", -1)
            if cursor >= 0 and (cursor > head or (stored_tag != -1 and self._block_tag(cursor) != stored_tag)):
                raise ChainError(
                    f"the chain at {self.dep.rpc_url} is not the one this database indexed (block {cursor} differs). "
                    "A local node was probably restarted: use a fresh database for it (BREACHZERO_DB), or restore "
                    "the chain state the database belongs to.", code="chain_reset")
            if cursor >= 0 and stored_tag == -1:
                self.db.set_cursor(key + ":hash", self._block_tag(cursor))
            start = max(0, cursor + 1 - (0 if self.dep.is_local else 6))
            contract, block_times = self.escrow(escrow), {}
            while start <= head:
                end = min(head, start + max_blocks - 1)
                for raw in self.w3.eth.get_logs({"address": escrow, "fromBlock": start, "toBlock": end}):
                    ev = self._decode(contract, raw)
                    if ev is None:
                        continue
                    if ev["block"] not in block_times:
                        block_times[ev["block"]] = int(self.w3.eth.get_block(ev["block"])["timestamp"])
                    ev.update(chain_id=self.dep.chain_id, escrow=to_checksum_address(escrow),
                              block_time=block_times[ev["block"]])
                    if self.db.add_chain_event(ev):
                        fresh.append(ev)
                self.db.set_cursor(key, end)
                self.db.set_cursor(key + ":hash", self._block_tag(end))
                start = end + 1
        return fresh

    def _block_tag(self, number: int) -> int:
        """56 bits of a block's hash: enough to tell two chain histories apart, small enough for the cursor table."""
        return int.from_bytes(bytes(self.w3.eth.get_block(number)["hash"])[:7], "big")

    def _decode(self, contract, raw) -> dict | None:
        topic0 = bytes(raw["topics"][0]) if raw["topics"] else b""
        for name, abi in self._events.items():
            sig = f"{name}({','.join(i['type'] for i in abi['inputs'])})"
            if keccak(text=sig) == topic0:
                args = dict(contract.events[name]().process_log(raw)["args"])
                return {"name": name, "tx": "0x" + bytes(raw["transactionHash"]).hex(), "log_index": int(raw["logIndex"]),
                        "block": int(raw["blockNumber"]), "onchain_id": str(args["id"]) if "id" in args else None,
                        "args": jsonable(args)}
        return None

    # ------------------------------------------------------------------ local development only
    def time_travel(self, seconds: int) -> int:
        """Advance the clock of the local development chain. Refused anywhere else."""
        if not self.dep.is_local:
            raise ChainError("time travel exists only on the local development chain", code="not_local")
        self.w3.provider.make_request("evm_increaseTime", [int(seconds)])
        self.w3.provider.make_request("evm_mine", [])
        return self.block_time()


def allowed_chains() -> set[int]:
    """Chains this backend may talk to. Local only unless the operator enables more
    (for example `BREACHZERO_CHAINS=31337,84532` for Base Sepolia)."""
    raw = os.environ.get("BREACHZERO_CHAINS") or str(LOCAL_CHAIN_ID)
    return {int(x) for x in raw.replace(" ", "").split(",") if x}
