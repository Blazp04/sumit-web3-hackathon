"""The object the screener signs: an EIP-712 attestation for one call of one account.

A guarded contract accepts a large or privileged call only together with an attestation that names
the caller, the contract, the exact calldata and the value, and that expires by time and by block.
This module is everything about that object and nothing about the decision to issue one: building
it from a call, the digest the contract recomputes, signatures in the order the contract demands,
the calldata that carries it, and nonces.

There is no chain I/O here. The chain id, the clock and the block number are arguments, so the same
code serves the screener, the tests and a caller who only wants to check what was signed.
"""

from __future__ import annotations

import secrets
import threading
from dataclasses import dataclass
from typing import Iterable, Sequence

from eth_abi import encode as abi_encode
from eth_account.signers.local import LocalAccount
from eth_keys import keys as eth_keys
from eth_keys.exceptions import BadSignature
from web3 import Web3

DOMAIN_NAME, DOMAIN_VERSION = "BreachZeroGuard", "1"
# One table for the struct: the EIP-712 type string, the ABI tuple and the JSON keys all come from
# it. It mirrors `IBreachZeroGuard.Attestation`; tests/test_firewall_screener.py proves the result
# against a deployed guard and against the compiled ABI.
_FIELDS = (("account", "address"), ("target", "address"), ("selector", "bytes4"), ("callDataHash", "bytes32"),
           ("value", "uint256"), ("nonce", "uint256"), ("deadline", "uint64"), ("maxBlock", "uint64"))
ATTESTATION_TYPE = "Attestation(" + ",".join(f"{kind} {name}" for name, kind in _FIELDS) + ")"
DOMAIN_TYPE = "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
_TUPLE = "(" + ",".join(kind for _, kind in _FIELDS) + ")"
ATTESTED_CALL_SIGNATURE = f"attestedCall({_TUPLE},bytes,bytes)"
STAGE_SIGNATURE = f"stageAttestation({_TUPLE},bytes)"

SIGNATURE_LENGTH = 65
_SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_UINT64_MAX, _UINT256_MAX = 2 ** 64 - 1, 2 ** 256 - 1


def _keccak(data: bytes) -> bytes:
    return bytes(Web3.keccak(data))


_ATTESTATION_TYPEHASH = _keccak(ATTESTATION_TYPE.encode())
_DOMAIN_TYPEHASH = _keccak(DOMAIN_TYPE.encode())
_ATTESTED_CALL_SELECTOR = _keccak(ATTESTED_CALL_SIGNATURE.encode())[:4]


def to_bytes(data: bytes | bytearray | str) -> bytes:
    """Calldata or a signature as bytes, from bytes or a 0x-prefixed hex string."""
    if isinstance(data, (bytes, bytearray)):
        return bytes(data)
    if isinstance(data, str):
        text = data.removeprefix("0x").removeprefix("0X")
        try:
            return bytes.fromhex(text)
        except ValueError:
            raise ValueError("expected a hex string") from None
    raise ValueError(f"expected bytes or a hex string, got {type(data).__name__}")


@dataclass(frozen=True)
class Attestation:
    """`IBreachZeroGuard.Attestation`. `account` is the msg.sender of the guarded call: the user's
    own address for a direct call, the router or smart account when one stands in between.

    An attestation is bound to that account and to the exact call data, not to whoever the account
    acts for. A router that calls for many users therefore has to make its call data specific to
    the user, or one user's attestation serves the next: see `routed_call_data`."""

    account: str
    target: str
    selector: bytes          # first four bytes of the guarded call's calldata
    call_data_hash: bytes    # keccak256 of the whole calldata, a router's user word included
    value: int
    nonce: int
    deadline: int            # unix seconds of CHAIN time, inclusive
    max_block: int           # last block in which it may be staged, inclusive

    def __post_init__(self) -> None:
        object.__setattr__(self, "account", Web3.to_checksum_address(self.account))
        object.__setattr__(self, "target", Web3.to_checksum_address(self.target))
        if len(self.selector) != 4 or len(self.call_data_hash) != 32:
            raise ValueError("selector must be 4 bytes and callDataHash 32 bytes")
        if not (0 <= self.value <= _UINT256_MAX and 0 <= self.nonce <= _UINT256_MAX):
            raise ValueError("value and nonce must fit in uint256")
        if not (0 <= self.deadline <= _UINT64_MAX and 0 <= self.max_block <= _UINT64_MAX):
            raise ValueError("deadline and maxBlock must fit in uint64")

    @classmethod
    def for_call(cls, account: str, target: str, data: bytes | str, value: int = 0, *, nonce: int,
                 deadline: int, max_block: int) -> "Attestation":
        """The attestation for `account` calling `target` with exactly `data` and `value`."""
        raw = to_bytes(data)
        if len(raw) < 4:
            raise ValueError("the call has no function selector")
        return cls(account=account, target=target, selector=raw[:4], call_data_hash=_keccak(raw), value=int(value),
                   nonce=int(nonce), deadline=int(deadline), max_block=int(max_block))

    def as_tuple(self) -> tuple:
        """The struct in ABI order, as web3 and eth_abi take it."""
        return (self.account, self.target, self.selector, self.call_data_hash, self.value, self.nonce,
                self.deadline, self.max_block)

    def to_json(self) -> dict:
        # value and nonce are 256-bit: decimal strings, because JSON numbers lose precision past 2**53.
        return {"account": self.account, "target": self.target, "selector": "0x" + self.selector.hex(),
                "callDataHash": "0x" + self.call_data_hash.hex(), "value": str(self.value), "nonce": str(self.nonce),
                "deadline": self.deadline, "maxBlock": self.max_block}

    @classmethod
    def from_json(cls, data: dict) -> "Attestation":
        return cls(account=data["account"], target=data["target"], selector=to_bytes(data["selector"]),
                   call_data_hash=to_bytes(data["callDataHash"]), value=int(data["value"]), nonce=int(data["nonce"]),
                   deadline=int(data["deadline"]), max_block=int(data["maxBlock"]))

    def covers(self, account: str, data: bytes | str, value: int = 0) -> bool:
        """Whether this attestation is for exactly that call."""
        raw = to_bytes(data)
        return (self.account.lower() == account.lower() and self.selector == raw[:4]
                and self.call_data_hash == _keccak(raw) and self.value == int(value))

    def struct_hash(self) -> bytes:
        return _keccak(abi_encode(["bytes32"] + [kind for _, kind in _FIELDS],
                                  [_ATTESTATION_TYPEHASH, *self.as_tuple()]))

    def digest(self, chain_id: int) -> bytes:
        """What the attesters sign. Equal to the contract's `attestationDigest(att)`."""
        return _keccak(b"\x19\x01" + domain_separator(chain_id, self.target) + self.struct_hash())


def domain_separator(chain_id: int, verifying_contract: str) -> bytes:
    """The guard's EIP-712 domain. The verifying contract is the protected contract itself, so an
    attestation for one guarded contract is worthless on another, and on another chain."""
    return _keccak(abi_encode(
        ["bytes32", "bytes32", "bytes32", "uint256", "address"],
        [_DOMAIN_TYPEHASH, _keccak(DOMAIN_NAME.encode()), _keccak(DOMAIN_VERSION.encode()), int(chain_id),
         Web3.to_checksum_address(verifying_contract)]))


# ------------------------------------------------------------------ signatures
def _sign_digest(signer: LocalAccount, digest: bytes) -> bytes:
    """One 65-byte (r, s, v) signature in the only form the contract accepts: low s, v 27 or 28."""
    signed = signer.unsafe_sign_hash(digest)  # the digest is already the EIP-712 hash; nothing to prefix
    r, s, v = int(signed.r), int(signed.s), int(signed.v)
    if v < 27:
        v += 27
    if s > _SECP256K1_N // 2:  # the same curve point from the other side; flips the recovery bit
        s, v = _SECP256K1_N - s, 55 - v
    return r.to_bytes(32, "big") + s.to_bytes(32, "big") + bytes([v])


def recover_signer(digest: bytes, signature: bytes) -> str:
    """The address that produced one 65-byte signature over `digest`. Rejects what the contract rejects."""
    if len(signature) != SIGNATURE_LENGTH:
        raise ValueError("a signature is 65 bytes")
    r, s, v = int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:64], "big"), signature[64]
    if v not in (27, 28) or s > _SECP256K1_N // 2:
        raise ValueError("not a canonical signature (v must be 27 or 28, s in the lower half)")
    try:
        return eth_keys.Signature(vrs=(v - 27, r, s)).recover_public_key_from_msg_hash(digest).to_checksum_address()
    except (BadSignature, ValueError) as e:  # r or s out of range, or no point on the curve
        raise ValueError(f"signature does not recover to an address: {e}") from None


def split_signatures(signatures: bytes | str) -> list[bytes]:
    raw = to_bytes(signatures)
    if not raw or len(raw) % SIGNATURE_LENGTH:
        raise ValueError("signatures must be a non-empty multiple of 65 bytes")
    return [raw[i:i + SIGNATURE_LENGTH] for i in range(0, len(raw), SIGNATURE_LENGTH)]


def recover_signers(att: Attestation, chain_id: int, signatures: bytes | str) -> list[str]:
    """The signers of a signature blob, in the order they appear."""
    digest = att.digest(chain_id)
    return [recover_signer(digest, sig) for sig in split_signatures(signatures)]


def combine_signatures(digest: bytes, signatures: Iterable[bytes | str]) -> bytes:
    """Concatenate single signatures over `digest`, ordered by signer address strictly ascending.

    The contract walks the blob once and requires each recovered signer to be greater than the one
    before (the Safe convention), which is also how it rules out the same signer counting twice.
    """
    by_signer: dict[int, bytes] = {}
    for sig in signatures:
        raw = to_bytes(sig)
        signer = int(recover_signer(digest, raw), 16)
        if signer in by_signer:
            raise ValueError("two signatures from the same signer")
        by_signer[signer] = raw
    if not by_signer:
        raise ValueError("at least one signature is needed")
    return b"".join(by_signer[k] for k in sorted(by_signer))


def sign(att: Attestation, chain_id: int, signers: LocalAccount | Sequence[LocalAccount]) -> bytes:
    """Sign with one or several keys and return the blob `stageAttestation` and `attestedCall` take."""
    accounts = [signers] if isinstance(signers, LocalAccount) else list(signers)
    digest = att.digest(chain_id)
    return combine_signatures(digest, [_sign_digest(a, digest) for a in accounts])


# ------------------------------------------------------------------ calldata
def encode_attested_call(att: Attestation, signatures: bytes | str, data: bytes | str) -> bytes:
    """Calldata of `attestedCall(att, signatures, data)`: send it to `att.target` from `att.account`
    with `att.value`. The contract stages the attestation and runs `data` on itself in one call."""
    raw = to_bytes(data)
    if not att.covers(att.account, raw, att.value):
        raise ValueError("the attestation was issued for different calldata")
    return _ATTESTED_CALL_SELECTOR + abi_encode([_TUPLE, "bytes", "bytes"], [att.as_tuple(), to_bytes(signatures), raw])


def stage_args(att: Attestation, signatures: bytes | str) -> tuple[tuple, bytes]:
    """The arguments of `stageAttestation(att, signatures)`, also what a router's own entry point
    takes after its own arguments (`DemoRouter.withdrawAttested(amount, att, signatures)`)."""
    return att.as_tuple(), to_bytes(signatures)


def routed_call_data(data: bytes | str, user: str) -> bytes:
    """The call data a router sends to the guarded contract when it acts for `user`: the guarded
    call `data` followed by the user's address as one 32-byte ABI word.

    This is the pattern of `DemoRouter` (`withdrawCallData(user, amount)`): Solidity ignores call
    data beyond the declared arguments, so the guarded contract runs the same function, while the
    hash an attestation covers is different for every user. Ask the screener with these bytes and
    the router as the sender. An attestation over the bare call matches no call such a router
    makes, and one issued for another user does not match this user's call.
    """
    try:
        raw = to_bytes(data)
    except ValueError:
        raise ValueError("data must be the calldata of the guarded call, as bytes or a 0x hex string") from None
    if len(raw) < 4:
        raise ValueError("data must start with a 4-byte function selector")
    if not isinstance(user, str) or not Web3.is_address(user):
        raise ValueError(f"user is not a valid address: {user!r}")
    return raw + abi_encode(["address"], [Web3.to_checksum_address(user)])


# ------------------------------------------------------------------ nonces
class NonceAllocator:
    """Attestation nonces that never collide between screener processes and stay cheap on-chain.

    The contract keeps used nonces as a bitmap, 256 to a storage word (`nonce >> 8` picks the word),
    so a nonce next to the previous one flips a bit in a word that is already non-zero instead of
    writing a fresh slot. A nonce here is a random prefix drawn once per allocator, followed by a
    counter: two processes get different prefixes without talking to each other, and consecutive
    nonces of one process share a word. The counter is kept per contract because each guarded
    contract has its own bitmap.
    """

    COUNTER_BITS = 64
    PREFIX_BITS = 256 - COUNTER_BITS

    def __init__(self, prefix: int | None = None):
        self.prefix = secrets.randbits(self.PREFIX_BITS) if prefix is None else int(prefix)
        if not 0 <= self.prefix < 2 ** self.PREFIX_BITS:
            raise ValueError(f"the nonce prefix must fit in {self.PREFIX_BITS} bits")
        self._next: dict[str, int] = {}
        self._lock = threading.Lock()

    def next(self, target: str = "") -> int:
        key = target.lower()
        with self._lock:
            counter = self._next.get(key, 0)
            self._next[key] = counter + 1
        return (self.prefix << self.COUNTER_BITS) | counter
