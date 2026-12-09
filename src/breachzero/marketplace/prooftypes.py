"""Python mirror of `contracts/src/libraries/ProofTypes.sol` (and `zk/lib/src/hashing.rs`).

This is a second, independent implementation of the statement's hashes and commitments. The
backend uses it to check what `bzprove` returns instead of trusting it: a proof artifact is only
accepted when its public values, recomputed here from the registered pact and the stored
scenario, match byte for byte. It never produces proofs.

`tests/test_prooftypes.py` pins these functions to the vectors in `zk/artifacts/`.
"""

from __future__ import annotations

from eth_abi import decode, encode
from eth_utils import keccak, to_checksum_address

from breachzero.marketplace.models import ProofRequest, PublicValues, ScenarioTx

PUBLIC_VALUES_LENGTH = 288          # nine static words
INVARIANT_CONVENTION = 1
EVM_SPEC_PRAGUE = 1
MOCK_PROOF_PREFIX = keccak(b"BreachZero.MockProof.v1")[:4]     # 0xc26f238a
GROTH16_PROOF_LENGTH = 260

_PV_TYPES = ["uint256", "address", "uint256", "bytes32", "bytes32", "bytes32", "uint32", "address", "bytes32"]
_SETUP_TYPES = ["bytes32", "uint256", "uint256", "uint256", "uint256", "uint256", "uint256", "uint256", "address",
                "bytes32", "uint256", "uint256"]


def b(hexstr: str) -> bytes:
    return bytes.fromhex(hexstr[2:] if hexstr.startswith(("0x", "0X")) else hexstr)


def h(data: bytes) -> str:
    return "0x" + data.hex()


def setup_hash(req: ProofRequest) -> str:
    """keccak256(abi.encode(SetupConfig)): the setup initcode and the whole execution environment."""
    env, lim = req.block_environment, req.limits
    return h(keccak(encode(_SETUP_TYPES, [
        keccak(b(req.setup.initcode)), int(req.setup.value), int(req.attacker_budget), env.evm_chain_id,
        EVM_SPEC_PRAGUE, env.number, env.timestamp, env.gas_limit, to_checksum_address(env.coinbase),
        b(env.prevrandao), lim.tx_gas_limit, lim.max_transactions])))


def invariants_hash(specs: list) -> str:
    """keccak256(abi.encode(uint256 convention, InvariantSpec[])): binds selectors, tiers and order."""
    return h(keccak(encode(["uint256", "(bytes4,uint8)[]"],
                           [INVARIANT_CONVENTION, [(b(s.selector), s.tier) for s in specs]])))


def scenario_commitment(salt: str, transactions: list[ScenarioTx]) -> str:
    """keccak256(abi.encode(bytes32 salt, ScenarioTx[])): hiding as long as the salt stays private."""
    txs = [(t.to is None, to_checksum_address(t.to or "0x" + "00" * 20), int(t.value), b(t.data))
           for t in transactions]
    return h(keccak(encode(["bytes32", "(bool,address,uint256,bytes)[]"], [b(salt), txs])))


def finding_leaf(commitment: str, invariant_id: int) -> str:
    return h(keccak(keccak(encode(["bytes32", "uint32"], [b(commitment), invariant_id]))))


def report_commitment(summary_hash: str, technical_hash: str, salt: str) -> str:
    return h(keccak(encode(["bytes32", "bytes32", "bytes32"], [b(summary_hash), b(technical_hash), b(salt)])))


def encode_public_values(pv: PublicValues) -> str:
    return h(encode(_PV_TYPES, [pv.chain_id, to_checksum_address(pv.escrow), pv.request_id, b(pv.target_code_hash),
                                b(pv.setup_hash), b(pv.invariants_hash), pv.invariant_id,
                                to_checksum_address(pv.claimant), b(pv.exploit_commitment)]))


def decode_public_values(data: str) -> PublicValues:
    """Strict decode: exact length and canonical padding, like `ProofTypes.decodePublicValues`."""
    raw = b(data)
    if len(raw) != PUBLIC_VALUES_LENGTH:
        raise ValueError(f"public values must be {PUBLIC_VALUES_LENGTH} bytes, got {len(raw)}")
    chain_id, escrow, request_id, code, setup, inv, inv_id, claimant, commitment = decode(_PV_TYPES, raw, strict=True)
    pv = PublicValues(chain_id=chain_id, escrow=escrow, request_id=request_id, target_code_hash=h(code),
                      setup_hash=h(setup), invariants_hash=h(inv), invariant_id=inv_id, claimant=claimant,
                      exploit_commitment=h(commitment))
    if encode_public_values(pv) != h(raw):
        raise ValueError("public values are not a canonical ABI encoding")
    return pv


def mock_seal(program_vkey: str, public_values: str) -> str:
    """The 36-byte seal `LocalMockVerifier` accepts on chain 31337. Anyone can compute it."""
    return h(MOCK_PROOF_PREFIX + keccak(encode(["bytes32", "bytes32"], [b(program_vkey), keccak(b(public_values))])))


def is_mock_proof(proof: str) -> bool:
    return b(proof)[:4] == MOCK_PROOF_PREFIX


def hash_pair(a: bytes, c: bytes) -> bytes:
    lo, hi = (a, c) if a <= c else (c, a)
    return keccak(lo + hi)


def merkle_root(leaf: str, proof: list[str]) -> str:
    """OpenZeppelin `MerkleProof.processProof` (sorted pairs)."""
    node = b(leaf)
    for sibling in proof:
        node = hash_pair(node, b(sibling))
    return h(node)


def keccak_hex(data: bytes) -> str:
    return h(keccak(data))
