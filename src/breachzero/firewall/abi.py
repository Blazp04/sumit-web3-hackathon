"""Compiled firewall artifacts: ABIs, bytecode, scope names and decoding of the guard's errors.

The contracts are built by Foundry in `contracts/`; this module only reads `contracts/out`. Every
revert of the guard is a named custom error, and the whole product leans on showing that name
("reverted with BlockOutflowCapExceeded"), so decoding lives in one place.
"""

from __future__ import annotations

import functools
import json
from pathlib import Path
from typing import Any

from eth_abi import decode as abi_decode
from web3 import Web3

from breachzero.sandbox.workspace import ROOT

OUT = ROOT / "contracts" / "out"
GUARD_SOURCES = [ROOT / "contracts/src/firewall/IBreachZeroGuard.sol", ROOT / "contracts/src/firewall/BreachZeroGuard.sol"]
INTERFACE = "IBreachZeroGuard"
_ERROR_STRING = "08c379a0"   # Error(string)
_PANIC = "4e487b71"          # Panic(uint256)
_PANICS = {0x01: "assertion failed", 0x11: "arithmetic overflow or underflow", 0x12: "division by zero",
           0x21: "invalid enum value", 0x32: "array index out of bounds", 0x41: "out of memory"}


class ArtifactMissing(RuntimeError):
    """The contracts are not built. Run `forge build` in contracts/."""


def artifact(name: str, source: str | None = None, out: Path = OUT) -> dict:
    """The Foundry artifact of contract `name` defined in `<source or name>.sol`."""
    path = out / f"{source or name}.sol" / f"{name}.json"
    if not path.exists():
        raise ArtifactMissing(f"{path} not found; build the contracts with `forge build` in contracts/")
    return _load(str(path), path.stat().st_mtime_ns)


@functools.lru_cache(maxsize=128)
def _load(path: str, _mtime_ns: int) -> dict:
    """Parsed once per build of the file: these are megabytes of JSON and are read on every call."""
    return json.loads(Path(path).read_text())


def abi(name: str, source: str | None = None) -> list[dict]:
    return artifact(name, source)["abi"]


def bytecode(name: str, source: str | None = None) -> str:
    return artifact(name, source)["bytecode"]["object"]


def available() -> bool:
    return (OUT / f"{INTERFACE}.sol" / f"{INTERFACE}.json").exists()


def guard_abi() -> list[dict]:
    """The interface every guarded contract implements; enough to talk to any of them."""
    return abi(INTERFACE)


# ------------------------------------------------------------------ scopes
def scope_bytes(name: str) -> bytes:
    """A scope is a short ASCII string stored left-aligned in a bytes32 (a Solidity string literal)."""
    raw = name.encode()
    if len(raw) > 32:
        raise ValueError("a scope name is at most 32 bytes")
    return raw.ljust(32, b"\0")


def scope_name(value: bytes | str) -> str:
    raw = bytes.fromhex(value.removeprefix("0x")) if isinstance(value, str) else bytes(value)
    text = raw.rstrip(b"\0")
    try:
        decoded = text.decode("ascii")
        return decoded if decoded.isprintable() and decoded else "0x" + raw.hex()
    except UnicodeDecodeError:
        return "0x" + raw.hex()


# ------------------------------------------------------------------ errors
def _signature(item: dict) -> str:
    return f"{item['name']}({','.join(_canonical(i) for i in item.get('inputs', []))})"


def _canonical(inp: dict) -> str:
    t = inp["type"]
    if t.startswith("tuple"):
        return "(" + ",".join(_canonical(c) for c in inp.get("components", [])) + ")" + t[5:]
    return t


@functools.lru_cache(maxsize=1)
def _errors() -> dict[str, dict]:
    """selector (8 hex chars) -> ABI item, over the guard interface and every firewall demo contract."""
    table: dict[str, dict] = {}
    for path in sorted(OUT.glob("*.sol/*.json")):
        try:
            items = json.loads(path.read_text()).get("abi", [])
        except (OSError, json.JSONDecodeError):
            continue
        for item in items:
            if item.get("type") == "error":
                table.setdefault(Web3.keccak(text=_signature(item)).hex().removeprefix("0x")[:8], item)
    return table


def _jsonable(v: Any) -> Any:
    if isinstance(v, (bytes, bytearray)):
        raw = bytes(v)
        return scope_name(raw) if len(raw) == 32 and raw.rstrip(b"\0").isascii() and raw.rstrip(b"\0") else "0x" + raw.hex()
    if isinstance(v, int) and not isinstance(v, bool):
        return v if abs(v) < 2 ** 53 else str(v)
    if isinstance(v, (list, tuple)):
        return [_jsonable(x) for x in v]
    return v


def decode_error(data: bytes | str | None) -> dict | None:
    """Revert data as {"name", "signature", "args"}; None when there is no revert data.

    bytes32 arguments that hold short text (scope names, invariant ids) come back as that text.
    """
    if data is None:
        return None
    raw = bytes.fromhex(data.removeprefix("0x")) if isinstance(data, str) else bytes(data)
    if len(raw) < 4:
        return {"name": "Revert", "signature": "", "args": {}, "raw": "0x" + raw.hex()} if raw else None
    sel, body = raw[:4].hex(), raw[4:]
    try:
        if sel == _ERROR_STRING:
            return {"name": "Error", "signature": "Error(string)", "args": {"message": abi_decode(["string"], body)[0]}}
        if sel == _PANIC:
            code = abi_decode(["uint256"], body)[0]
            return {"name": "Panic", "signature": "Panic(uint256)", "args": {"code": code, "meaning": _PANICS.get(code, "panic")}}
        item = _errors().get(sel)
        if item is None:
            return {"name": "UnknownError", "signature": "0x" + sel, "args": {}, "raw": "0x" + raw.hex()}
        inputs = item.get("inputs", [])
        values = abi_decode([_canonical(i) for i in inputs], body) if inputs else ()
        return {"name": item["name"], "signature": _signature(item),
                "args": {i.get("name") or f"arg{n}": _jsonable(v) for n, (i, v) in enumerate(zip(inputs, values))}}
    except Exception:  # malformed revert data must never break the caller that is reporting a revert
        return {"name": "UnknownError", "signature": "0x" + sel, "args": {}, "raw": "0x" + raw.hex()}


def describe_error(err: dict | None) -> str:
    """One line for logs and UI: `BlockOutflowCapExceeded(attempted=..., cap=...)`."""
    if not err:
        return "reverted without a reason"
    args = ", ".join(f"{k}={v}" for k, v in err.get("args", {}).items())
    return f"{err['name']}({args})"
