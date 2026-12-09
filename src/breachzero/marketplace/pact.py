"""The scope pact: what exactly is under audit, and which invariants count.

A pact fixes, before the audit starts, the setup contract (and through it the whole starting
state), the execution environment, and the list of invariants with the reward tier of each. The
project controller approves it twice: an EIP-712 signature kept as evidence, and the on-chain
`registerPact` transaction that every later proof is checked against.

The backend prepares a pact but never decides its content. Invariants are the `inv_*` view
functions the project wrote into its setup contract; tiers are the controller's numbers. Nothing
in the AI agent can add an invariant or change a tier: both are read from here, and a proof that
does not match the registered hashes is rejected by the contract.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from eth_account import Account
from eth_account.messages import encode_typed_data
from eth_utils import keccak, to_checksum_address
from pydantic import BaseModel, Field

from breachzero.marketplace import prooftypes as P
from breachzero.marketplace.models import (MAX_INVARIANTS, TIER_NAMES, ZERO_ADDRESS, Address, BlockEnvironment, Bytes32,
                                           InvariantInput, InvariantSpec, Limits, ProofRequest, SetupInput, Uint256)
from breachzero.marketplace.zkprove import PactReport, ZkProver

# Accounts of the isolated EVM (zk/lib/src/types.rs). A scenario can never be one of them.
DEPLOYER = "0x210697388b212892908c2b86b67dbcf73b652b14"
ACTOR = "0x5184b64bc4e51533b3025c21cff5fb81900e0a30"
OBSERVER = "0x258ca2de97af8ecfd2c9b808f4abf422b98405c5"


class PactError(ValueError):
    pass


class Pact(BaseModel):
    """Everything public about a request's scope. Stored as-is; nothing here is secret."""

    setup_contract: str
    target_contract: str = ""
    setup: SetupInput
    invariants: list[InvariantSpec] = Field(min_length=1, max_length=MAX_INVARIANTS)
    invariant_docs: dict[str, str] = Field(default_factory=dict)     # name -> NatSpec written by the project
    attacker_budget: Uint256
    block_environment: BlockEnvironment
    limits: Limits
    # Derived by `bzprove pact` and re-derived here.
    setup_hash: Bytes32
    invariants_hash: Bytes32
    target_code_hash: Bytes32
    setup_address: Address
    target_address: Address
    setup_abi: list[dict] = Field(default_factory=list)
    target_abi: list[dict] = Field(default_factory=list)
    # Approval state.
    status: str = "draft"                    # draft | signed | registered
    signer: Address | None = None
    signature: str | None = None
    signed_at: str | None = None
    registered_tx: str | None = None

    @property
    def approved(self) -> bool:
        """Scenarios run only against a setup the controller has approved."""
        return self.status in ("signed", "registered")

    def tier_of(self, invariant_id: int) -> int:
        return self.invariants[invariant_id].tier

    def statement(self, *, request_id: int | str, chain_id: int, escrow: str, claimant: str,
                  invariant_id: int = 0) -> ProofRequest:
        """The public part of a proof request for this pact."""
        return ProofRequest(request_id=str(request_id), chain_id=chain_id, escrow=escrow, claimant=claimant,
                            setup=self.setup, invariant=InvariantInput(specs=self.invariants, id=invariant_id),
                            attacker_budget=self.attacker_budget, block_environment=self.block_environment,
                            limits=self.limits)

    def public(self) -> dict:
        """What the request page shows: hashes, invariants and tiers. No bytecode."""
        return {
            "status": self.status, "setup_contract": self.setup_contract, "target_contract": self.target_contract,
            "setup_hash": self.setup_hash, "invariants_hash": self.invariants_hash,
            "target_code_hash": self.target_code_hash, "signer": self.signer, "registered_tx": self.registered_tx,
            "attacker_budget": self.attacker_budget, "limits": self.limits.model_dump(),
            "block_environment": self.block_environment.model_dump(),
            "invariants": [{"id": i, "name": s.name, "selector": s.selector, "tier": s.tier,
                            "tier_name": TIER_NAMES[s.tier], "doc": self.invariant_docs.get(s.name or "", "")}
                           for i, s in enumerate(self.invariants)],
        }


# --------------------------------------------------------------------------- reading the project's setup
def selector(signature: str) -> str:
    return "0x" + keccak(text=signature)[:4].hex()


def signature_of(fn: dict) -> str:
    def typ(i: dict) -> str:
        if i["type"].startswith("tuple"):
            return "(" + ",".join(typ(c) for c in i["components"]) + ")" + i["type"][5:]
        return i["type"]
    return f"{fn['name']}({','.join(typ(i) for i in fn.get('inputs', []))})"


def read_artifact(path: Path) -> dict:
    """A Foundry artifact (`out/<File>.sol/<Contract>.json`): creation code, ABI and NatSpec."""
    data = json.loads(Path(path).read_text())
    code = (data.get("bytecode") or {}).get("object") or ""
    if not code or code == "0x":
        raise PactError(f"{path} has no creation bytecode")
    docs = {}
    for source in ((data.get("metadata") or {}).get("output") or {}, data):
        for key in ("devdoc", "userdoc"):
            for sig, d in ((source.get(key) or {}).get("methods") or {}).items():
                text = d.get("notice") or d.get("details") or ""
                if text:
                    docs.setdefault(sig.split("(")[0], text)
    return {"initcode": code if code.startswith("0x") else "0x" + code, "abi": data.get("abi") or [], "docs": docs}


def declared_invariants(abi: list[dict]) -> list[dict]:
    """The invariants a setup contract declares: argument-less view functions named `inv_*`
    returning one `bool`, in ABI order."""
    out = []
    for fn in abi:
        if (fn.get("type") == "function" and fn["name"].startswith("inv_") and not fn.get("inputs")
                and fn.get("stateMutability") in ("view", "pure")
                and [o["type"] for o in fn.get("outputs", [])] == ["bool"]):
            out.append({"name": fn["name"], "selector": selector(f"{fn['name']}()")})
    return out


def default_environment() -> dict[str, Any]:
    """The demonstration environment (same values as `bzprove demo-request`). A controller may
    choose others; whatever is chosen is hashed into `setupHash`."""
    return {
        "block_environment": {"evm_chain_id": 31337, "number": 1, "timestamp": 1767225600, "gas_limit": 30_000_000,
                              "coinbase": ZERO_ADDRESS, "prevrandao": P.keccak_hex(b"breachzero.demo.prevrandao")},
        "limits": {"tx_gas_limit": 1_000_000, "max_transactions": 8},
        "attacker_budget": str(2 * 10 ** 18),
        "setup_value": str(10 * 10 ** 18),
    }


# --------------------------------------------------------------------------- preparing and approving
def prepare(prover: ZkProver, *, setup_contract: str, setup_initcode: str, setup_abi: list[dict],
            invariants: list[dict], setup_value: str, attacker_budget: str, block_environment: dict, limits: dict,
            target_contract: str = "", target_abi: list[dict] | None = None,
            invariant_docs: dict[str, str] | None = None) -> tuple[Pact, PactReport]:
    """Build a pact draft and have the prover inspect it.

    `invariants` is the controller's ordered list of `{"name": ..., "tier": 0..4}`. The order is
    part of the pact (a proof names an invariant by its index), so it is taken as given and never
    derived. Every name must be an invariant the setup contract declares.
    """
    declared = {d["name"]: d["selector"] for d in declared_invariants(setup_abi)}
    if not declared:
        raise PactError("the setup contract declares no invariants (argument-less `inv_*` view functions "
                        "returning bool)")
    names = [str(i.get("name")) for i in invariants]
    if not names or len(set(names)) != len(names):
        raise PactError("list each invariant once, in pact order")
    unknown = [n for n in names if n not in declared]
    if unknown:
        raise PactError(f"not declared by the setup contract: {unknown}. Declared: {sorted(declared)}")
    try:
        specs = [InvariantSpec(selector=declared[i["name"]], tier=int(i["tier"]), name=i["name"]) for i in invariants]
    except (KeyError, TypeError, ValueError) as e:
        raise PactError(f"every invariant needs a tier from 0 (informational) to 4 (critical): {e}") from e
    setup = SetupInput(initcode=setup_initcode, value=setup_value)
    env, lim = BlockEnvironment.model_validate(block_environment), Limits.model_validate(limits)
    statement = ProofRequest(request_id="0", chain_id=env.evm_chain_id, escrow=ZERO_ADDRESS, claimant=ZERO_ADDRESS,
                             setup=setup, invariant=InvariantInput(specs=specs, id=0),
                             attacker_budget=attacker_budget, block_environment=env, limits=lim)
    report = prover.pact(statement)
    # The prover and this backend must agree on both hashes; a difference is an integration fault.
    if report.setup_hash.lower() != P.setup_hash(statement) or \
            report.invariants_hash.lower() != P.invariants_hash(specs):
        raise PactError("the prover's pact hashes differ from the backend's own computation")
    if not report.all_invariants_hold:
        broken = [i["name"] or i["id"] for i in report.invariants if i["value"] != "holds"]
        raise PactError(f"these invariants do not hold right after setup, so nothing can be proven from "
                        f"them: {broken}")
    pact = Pact(setup_contract=setup_contract, target_contract=target_contract, setup=setup, invariants=specs,
                invariant_docs={k: v for k, v in (invariant_docs or {}).items() if k in names},
                attacker_budget=attacker_budget, block_environment=env, limits=lim,
                setup_hash=report.setup_hash, invariants_hash=report.invariants_hash,
                target_code_hash=report.target_code_hash, setup_address=report.setup_address,
                target_address=report.target_address, setup_abi=setup_abi, target_abi=target_abi or [])
    return pact, report


def typed_data(pact: Pact, *, chain_id: int, escrow: str, onchain_id: int, repo_commit: str) -> dict:
    """EIP-712 message the controller signs to approve the scope."""
    return {
        "types": {
            "EIP712Domain": [{"name": "name", "type": "string"}, {"name": "version", "type": "string"},
                             {"name": "chainId", "type": "uint256"}, {"name": "verifyingContract", "type": "address"}],
            "ScopePact": [{"name": "requestId", "type": "uint256"}, {"name": "repoCommit", "type": "bytes32"},
                          {"name": "setupHash", "type": "bytes32"}, {"name": "targetCodeHash", "type": "bytes32"},
                          {"name": "invariantsHash", "type": "bytes32"}, {"name": "invariantCount", "type": "uint256"}],
        },
        "primaryType": "ScopePact",
        "domain": {"name": "BreachZero Scope Pact", "version": "1", "chainId": chain_id,
                   "verifyingContract": to_checksum_address(escrow)},
        "message": {"requestId": int(onchain_id), "repoCommit": repo_commit, "setupHash": pact.setup_hash,
                    "targetCodeHash": pact.target_code_hash, "invariantsHash": pact.invariants_hash,
                    "invariantCount": len(pact.invariants)},
    }


def recover_signer(typed: dict, signature: str) -> str:
    """Address that produced an EIP-712 signature (EOA). Contract wallets go through EIP-1271."""
    try:
        return Account.recover_message(encode_typed_data(full_message=typed), signature=signature).lower()
    except Exception as e:
        raise PactError(f"the signature is not a valid EIP-712 signature: {e}") from e


def typed_digest(typed: dict) -> bytes:
    """The 32-byte digest a contract wallet is asked about (EIP-1271)."""
    msg = encode_typed_data(full_message=typed)
    return keccak(b"\x19" + msg.version + msg.header + msg.body)


def check_registered(pact: Pact, onchain: dict) -> list[str]:
    """Differences between the pact on record and what the escrow holds. Empty means they agree."""
    state, problems = onchain["state"], []
    if not state["pactRegistered"]:
        return ["the pact is not registered on-chain yet"]
    for field, key in (("setup_hash", "setupHash"), ("invariants_hash", "invariantsHash"),
                       ("target_code_hash", "targetCodeHash")):
        if getattr(pact, field).lower() != str(state[key]).lower():
            problems.append(f"{key} on-chain is {state[key]}, the pact on record has {getattr(pact, field)}")
    if list(onchain["invariant_tiers"]) != [s.tier for s in pact.invariants]:
        problems.append("the registered tiers differ from the pact on record")
    return problems
