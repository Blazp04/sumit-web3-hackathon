"""A guarded twin of a Solidity source file, with the business logic left byte for byte as it was.

The replay has to answer "what would the on-chain guard have stopped?" about the contract the
audit broke, not about a rewrite of it. So the instrumenter only ever inserts text: an import, a
base contract, one modifier per externally callable state-changing function, one `_guardInit` line
in the constructor and a block of generated members before the closing brace. The contract keeps
its name and its constructor signature, so the audit's tests compile against the twin unchanged.

Every position comes from the compiler's AST (`forge build` with `ast = true`), never from a
pattern over the source text. The one exception is the version pragma: it has to be read before a
compiler accepts the file at all, so a small comment-aware scanner finds it.

When a contract cannot be instrumented safely the instrumenter refuses and says why. It never
leaves a state-changing entry point without a guard unless the plan names it and gives the reason.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator

from web3 import Web3

from breachzero.firewall.spec import CONFIG_FIELDS, INVARIANT_ID_MAX, UINT128_MAX, Invariant

GUARD_CONTRACT = "BreachZeroGuard"
GUARD_INTERFACE = "IBreachZeroGuard"
# Where the two guard sources sit inside a replay workspace, relative to src/.
GUARD_DIR = "breachzero-guard"
# The guard uses transient storage through `tstore`/`tload` and custom storage layout idioms that
# need this compiler and this EVM version at the least.
GUARD_MIN_VERSION = (0, 8, 28)
GUARD_MIN_EVM = "cancun"
EVM_ORDER = ("homestead", "tangerineWhistle", "spuriousDragon", "byzantium", "constantinople", "petersburg",
             "istanbul", "berlin", "london", "paris", "shanghai", "cancun", "prague", "osaka")

INNER_PREFIX = "__bzInner_"
ROLES_FN = "_bzGuardRoles"
CONFIG_FN = "_bzGuardConfig"
PLAIN_MODIFIER = "guarded"
PRIVILEGED_MODIFIER = "guardedPrivileged"

_DECLARATIONS = {"ContractDefinition", "FunctionDefinition", "ModifierDefinition", "VariableDeclaration",
                 "StructDefinition", "EnumDefinition", "ErrorDefinition", "EventDefinition"}
_PROXY_BASES = {"Initializable", "UUPSUpgradeable", "Proxy", "ERC1967Proxy", "TransparentUpgradeableProxy",
                "BeaconProxy", "Clones"}
_INITIALIZER_MODIFIERS = {"initializer", "reinitializer", "onlyInitializing"}
# Yul builtins that end the call (so the code after the guarded body never runs) or run foreign code
# in this contract's storage.
_YUL_REFUSED = {"return": "ends the call inside inline assembly", "stop": "ends the call inside inline assembly",
                "selfdestruct": "self-destructs", "delegatecall": "runs foreign code by delegatecall",
                "callcode": "runs foreign code by callcode"}


class InstrumentRefused(Exception):
    """The source cannot be instrumented safely. `reason` is written for the report."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


# ------------------------------------------------------------------ AST access
def span(node: dict) -> tuple[int, int]:
    """Byte range of a node in its source file. The compiler counts bytes, not characters."""
    start, length, _ = node["src"].split(":")
    return int(start), int(start) + int(length)


def walk(node) -> Iterator[dict]:
    """Every AST node below `node`, itself included, in source order."""
    stack = [node]
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            if "nodeType" in cur:
                yield cur
            stack.extend(reversed(list(cur.values())))
        elif isinstance(cur, list):
            stack.extend(reversed(cur))


@dataclass
class Unit:
    """One source file as the compiler saw it."""

    path: str       # as in the AST, relative to the workspace: src/Vault.sol
    source: bytes
    ast: dict

    def text(self, node: dict) -> str:
        a, b = span(node)
        return self.source[a:b].decode("utf-8", "replace")


class Program:
    """The ASTs of a built Foundry workspace, with declarations resolvable by id."""

    def __init__(self, root: Path):
        self.root = root
        self.units: dict[str, Unit] = {}
        self.methods: dict[tuple[str, str], dict[str, str]] = {}   # (path, contract) -> {selector: signature}
        self.sizes: dict[tuple[str, str], int] = {}                # (path, contract) -> runtime bytes
        self.compiler: dict[str, dict] = {}                        # path -> {version, evm_version}
        self._decl: dict[int, tuple[dict, str]] = {}
        self._ambiguous: set[int] = set()
        self._pending: list[Path] = []

    @classmethod
    def load(cls, workspace: Path, first: str = "src/") -> "Program":
        """Reads the artifacts under out/. Files under `first` are read now, libraries on demand."""
        prog = cls(workspace)
        wanted = {p.name for p in (workspace / first).rglob("*.sol")} if (workspace / first).exists() else set()
        for art in sorted((workspace / "out").rglob("*.json")):
            if art.parent.name == "build-info":
                continue
            if art.parent.name in wanted:
                prog._read(art)
            else:
                prog._pending.append(art)
        return prog

    def _read(self, artifact: Path) -> None:
        try:
            data = json.loads(artifact.read_text())
        except (OSError, json.JSONDecodeError):
            return
        ast = data.get("ast")
        if not isinstance(ast, dict) or "absolutePath" not in ast:
            return
        path = ast["absolutePath"]
        name = artifact.stem.split(".")[0]
        self.methods[(path, name)] = {sel: sig for sig, sel in (data.get("methodIdentifiers") or {}).items()}
        code = ((data.get("deployedBytecode") or {}).get("object") or "0x").removeprefix("0x")
        self.sizes[(path, name)] = len(code) // 2
        meta = data.get("metadata") or {}
        self.compiler.setdefault(path, {"version": (meta.get("compiler") or {}).get("version"),
                                        "evm_version": (meta.get("settings") or {}).get("evmVersion")})
        if path in self.units:
            return
        file = self.root / path
        if not file.exists():
            return
        self.units[path] = Unit(path, file.read_bytes(), ast)
        for node in walk(ast):
            if node["nodeType"] in _DECLARATIONS and isinstance(node.get("id"), int):
                known = self._decl.get(node["id"])
                if known is not None and known[1] != path:
                    self._ambiguous.add(node["id"])
                else:
                    self._decl[node["id"]] = (node, path)

    def _read_rest(self) -> None:
        pending, self._pending = self._pending, []
        for art in pending:
            self._read(art)

    def find(self, ident: int) -> dict | None:
        if ident not in self._decl and self._pending:
            self._read_rest()
        if ident in self._ambiguous:
            raise InstrumentRefused("the sources were compiled in more than one compiler run, so a declaration "
                                    "cannot be resolved unambiguously")
        entry = self._decl.get(ident)
        return entry[0] if entry else None

    def decl(self, ident: int) -> dict:
        node = self.find(ident)
        if node is None:
            raise InstrumentRefused(f"declaration {ident} is missing from the compiler output")
        return node

    def unit_of(self, ident: int) -> Unit:
        self.decl(ident)
        return self.units[self._decl[ident][1]]

    def contracts(self, prefix: str = "src/") -> list[tuple[dict, Unit]]:
        out = []
        for path in sorted(self.units):
            if path.startswith(prefix):
                unit = self.units[path]
                out += [(n, unit) for n in unit.ast.get("nodes", []) if n["nodeType"] == "ContractDefinition"]
        return out


@dataclass
class Entry:
    """A function that can be called from outside: the most derived implementation of its selector."""

    node: dict
    contract: dict
    unit: Unit
    signature: str
    selector: str | None     # 0x-prefixed; None for receive and fallback
    kind: str                # function | receive | fallback
    mutability: str          # payable | nonpayable | view | pure

    @property
    def changes_state(self) -> bool:
        return self.mutability not in ("view", "pure")

    @property
    def empty(self) -> bool:
        body = self.node.get("body") or {}
        return not body.get("statements")


class Target:
    """The contract to guard, with its inheritance chain resolved."""

    def __init__(self, program: Program, contract: dict, unit: Unit):
        self.program, self.contract, self.unit = program, contract, unit
        self.name: str = contract["name"]
        # Most derived first; chain[0] is the contract itself.
        self.chain: list[dict] = [program.decl(i) for i in contract["linearizedBaseContracts"]]

    def unit_for(self, contract: dict) -> Unit:
        return self.program.unit_of(contract["id"])

    def members(self, node_type: str) -> list[tuple[dict, dict]]:
        return [(n, c) for c in self.chain for n in c.get("nodes", []) if n["nodeType"] == node_type]

    def state_variables(self) -> list[dict]:
        """State variables in declaration order, base contracts first."""
        return [n for c in reversed(self.chain) for n in c.get("nodes", [])
                if n["nodeType"] == "VariableDeclaration" and n.get("stateVariable")]

    def overridden(self, fn: dict) -> set[int]:
        """Ids of every base function or modifier that `fn` overrides, directly or not."""
        key = "baseFunctions" if fn["nodeType"] == "FunctionDefinition" else "baseModifiers"
        seen: set[int] = set()
        todo = list(fn.get(key) or [])
        while todo:
            ident = todo.pop()
            if ident in seen:
                continue
            seen.add(ident)
            base = self.program.find(ident)
            if base is not None:
                todo += list(base.get(key) or [])
        return seen

    def resolve(self, decl: dict) -> dict:
        """The implementation an internal call to `decl` lands in for this contract (virtual dispatch)."""
        if decl["nodeType"] not in ("FunctionDefinition", "ModifierDefinition"):
            return decl
        for node, _ in self.members(decl["nodeType"]):
            if node["id"] == decl["id"] or decl["id"] in self.overridden(node):
                return node
        return decl

    def entries(self) -> list[Entry]:
        methods = self.program.methods.get((self.unit.path, self.name), {})
        seen: set[str] = set()
        out: list[Entry] = []
        for fn, contract in self.members("FunctionDefinition"):
            if fn.get("visibility") not in ("external", "public") or not fn.get("implemented"):
                continue
            kind = fn.get("kind")
            if kind == "function":
                selector = fn.get("functionSelector")
                key = selector or fn["name"]
                signature = methods.get(selector) or f"{fn['name']}({','.join(_param_types(fn))})"
            elif kind in ("receive", "fallback"):
                selector, key, signature = None, kind, f"{kind}()"
            else:
                continue
            if key in seen:      # an overridden base implementation is not an entry point
                continue
            seen.add(key)
            out.append(Entry(fn, contract, self.unit_for(contract), signature,
                             f"0x{selector}" if selector else None, kind, fn.get("stateMutability", "nonpayable")))
        return out


def _param_types(fn: dict) -> list[str]:
    return [(p.get("typeDescriptions") or {}).get("typeString", "?") for p in fn["parameters"]["parameters"]]


def pick_target(program: Program, prefer: list[str] | None = None, prefix: str = "src/") -> Target:
    """The one contract a run guards: a deployable contract nothing else in src/ inherits from."""
    guard_prefix = f"{prefix}{GUARD_DIR}/"
    own = [(c, u) for c, u in program.contracts(prefix) if not u.path.startswith(guard_prefix)]
    inherited = {b for c, _ in own for b in c["linearizedBaseContracts"][1:]}
    leaves = [(c, u) for c, u in own
              if c.get("contractKind") == "contract" and not c.get("abstract") and c["id"] not in inherited]
    if not leaves:
        raise InstrumentRefused("no deployable contract was found under src/ (only interfaces, libraries or "
                                "abstract contracts)")
    for name in prefer or []:
        for c, u in leaves:
            if c["name"] == name:
                return Target(program, c, u)
    if len(leaves) > 1:
        named = [(c, u) for c, u in leaves if c["name"] == Path(u.path).stem]
        if len(named) == 1:
            leaves = named
    if len(leaves) > 1:
        raise InstrumentRefused("several deployable contracts are in scope (" + ", ".join(c["name"] for c, _ in leaves)
                                + "); a guard spec covers one contract and none could be singled out")
    return Target(program, *leaves[0])


# ------------------------------------------------------------------ the version pragma
@dataclass
class Pragma:
    start: int
    end: int
    expression: str


def find_version_pragmas(source: bytes) -> list[Pragma]:
    """`pragma solidity ...;` directives outside comments and strings.

    This is the only place that reads Solidity without the compiler: a file whose pragma excludes
    every installed compiler has no AST to take the position from.
    """
    text = source
    out: list[Pragma] = []
    i, n = 0, len(text)
    while i < n:
        two = text[i:i + 2]
        if two == b"//":
            j = text.find(b"\n", i)
            i = n if j < 0 else j + 1
        elif two == b"/*":
            j = text.find(b"*/", i + 2)
            i = n if j < 0 else j + 2
        elif text[i:i + 1] in (b'"', b"'"):
            quote, i = text[i:i + 1], i + 1
            while i < n and text[i:i + 1] != quote:
                i += 2 if text[i:i + 1] == b"\\" else 1
            i += 1
        elif text.startswith(b"pragma", i) and (i == 0 or not _is_word(text[i - 1:i])) and not _is_word(text[i + 6:i + 7]):
            end = text.find(b";", i)
            if end < 0:
                break
            words = text[i + 6:end].split(None, 1)
            if words and words[0] == b"solidity":
                out.append(Pragma(i, end + 1, (words[1] if len(words) > 1 else b"").decode("ascii", "replace").strip()))
            i = end + 1
        else:
            i += 1
    return out


def _is_word(ch: bytes) -> bool:
    return bool(ch) and (ch.isalnum() or ch in (b"_", b"$"))


def _version(text: str) -> tuple[int, int, int] | None:
    m = re.fullmatch(r"v?(\d+)(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?", text)
    if not m:
        return None
    parts = [0 if p in (None, "x", "X", "*") else int(p) for p in m.groups()]
    return parts[0], parts[1], parts[2]


def _wildcard_level(text: str) -> int:
    """How many version parts a partial version pins: `0.8` pins two, `0.8.24` three."""
    parts = text.lstrip("v").split(".")
    return sum(1 for p in parts if p not in ("x", "X", "*"))


def _admits_one(comparator: str, v: tuple[int, int, int]) -> bool | None:
    m = re.fullmatch(r"(\^|~|>=|<=|>|<|=)?\s*(.+)", comparator)
    if not m:
        return None
    op, raw = m.group(1) or "", m.group(2).strip()
    base = _version(raw)
    if base is None:
        return None
    if op in ("", "="):
        pinned = _wildcard_level(raw)
        return v[:pinned] == base[:pinned]
    if op == "^":
        # Below 1.0.0 the caret keeps the minor version fixed, which is what every Solidity pragma relies on.
        upper = (base[0] + 1, 0, 0) if base[0] > 0 else (0, base[1] + 1, 0) if base[1] > 0 else (0, 0, base[2] + 1)
        return base <= v < upper
    if op == "~":
        upper = (base[0], base[1] + 1, 0) if _wildcard_level(raw) >= 2 else (base[0] + 1, 0, 0)
        return base <= v < upper
    return {">=": v >= base, "<=": v <= base, ">": v > base, "<": v < base}[op]


def pragma_admits(expression: str, version: tuple[int, int, int]) -> bool | None:
    """Whether a `pragma solidity` range admits `version`. None when the range cannot be read."""
    result = False
    for alternative in expression.split("||"):
        tokens = re.findall(r"(?:\^|~|>=|<=|>|<|=)?\s*v?\d+(?:\.(?:\d+|[xX*]))*|\S+", alternative.strip())
        if not tokens:
            return None
        if len(tokens) == 3 and tokens[1] == "-":        # hyphen range: a - b
            tokens = [">=" + tokens[0], "<=" + tokens[2]]
        ok = True
        for token in tokens:
            one = _admits_one(token.strip(), version)
            if one is None:
                return None
            ok = ok and one
        result = result or ok
    return result


def raise_pragma(source: bytes) -> tuple[bytes, str | None]:
    """The source with its version pragma raised to what the guard needs, and a note when it changed.

    A range that already admits a compiler the guard can use is left alone. A 0.8 range that does not
    is replaced; anything older is refused, because moving a contract across a breaking compiler
    release would change what it does.
    """
    pragmas = find_version_pragmas(source)
    if not pragmas:
        return source, None
    floor = ".".join(map(str, GUARD_MIN_VERSION))
    probes = [(0, 8, patch) for patch in range(GUARD_MIN_VERSION[2], GUARD_MIN_VERSION[2] + 40)]
    out, note = source, None
    for pragma in reversed(pragmas):
        verdicts = [pragma_admits(pragma.expression, v) for v in probes]
        if any(verdicts) or any(v is None for v in verdicts):
            continue      # usable as it is, or unreadable: the compiler has the last word
        if not any(pragma_admits(pragma.expression, (0, 8, patch)) for patch in range(0, GUARD_MIN_VERSION[2])):
            raise InstrumentRefused(f"the source asks for Solidity `{pragma.expression}`; the guard needs {floor} or "
                                    "later, and moving the contract across a breaking compiler release would "
                                    "change its behaviour")
        out = out[:pragma.start] + f"pragma solidity ^{floor};".encode() + out[pragma.end:]
        note = (f"The version pragma was raised from `{pragma.expression}` to `^{floor}`: the guard needs solc "
                f"{floor} or later and an EVM with transient storage ({GUARD_MIN_EVM} or later).")
    return out, note


def evm_at_least(name: str | None, floor: str = GUARD_MIN_EVM) -> bool:
    return name in EVM_ORDER and EVM_ORDER.index(name) >= EVM_ORDER.index(floor)


# ------------------------------------------------------------------ what can and cannot be guarded
@dataclass
class Survey:
    """What the instrumenter found before it changed anything."""

    entries: list[Entry]
    must_guard: list[Entry]                  # state-changing entry points that get a modifier
    left_open: dict[str, str]                # signature -> why a state-changing entry point gets none
    split: dict[int, Entry]                  # entries whose body moves into an internal function
    carriers: list[dict] = field(default_factory=list)   # contracts that get BreachZeroGuard as a base


def _is_guard_unit(path: str) -> bool:
    return f"/{GUARD_DIR}/" in f"/{path}"


def guard_symbols(program: Program) -> dict[str, set]:
    """Names the guard declares, by kind, read from the guard sources compiled in this workspace."""
    out: dict[str, set] = {"function": set(), "event": set(), "other": set()}
    for path, unit in program.units.items():
        if not _is_guard_unit(path):
            continue
        for contract in unit.ast.get("nodes", []):
            if contract["nodeType"] != "ContractDefinition":
                continue
            for node in contract.get("nodes", []):
                kind = node["nodeType"]
                if kind == "FunctionDefinition" and node.get("name"):
                    out["function"].add((node["name"], tuple(_param_types(node))))
                elif kind == "EventDefinition":
                    out["event"].add((node["name"], tuple(_param_types(node))))
                elif kind in ("ModifierDefinition", "ErrorDefinition", "StructDefinition", "EnumDefinition"):
                    out["other"].add(node["name"])
                elif kind == "VariableDeclaration" and node.get("visibility") != "private":
                    out["other"].add(node["name"])
    return out


def _collisions(target: Target, symbols: dict[str, set]) -> list[str]:
    function_names = {name for name, _ in symbols["function"]}
    event_names = {name for name, _ in symbols["event"]}
    every = function_names | event_names | symbols["other"]
    reserved = {ROLES_FN, CONFIG_FN}
    found: list[str] = []
    for contract in target.chain:
        if _is_guard_unit(target.unit_for(contract).path):
            continue
        for node in contract.get("nodes", []):
            kind, name = node["nodeType"], node.get("name")
            if not name:
                continue
            label = {"FunctionDefinition": "function", "ModifierDefinition": "modifier", "EventDefinition": "event",
                     "ErrorDefinition": "error", "StructDefinition": "struct", "EnumDefinition": "enum",
                     "VariableDeclaration": "state variable"}.get(kind)
            if label is None:
                continue
            if name in reserved or name.startswith(INNER_PREFIX):
                found.append(f"{label} `{name}` (a name the generated code uses)")
            elif kind == "FunctionDefinition":
                # An overload with other parameters is fine; the same parameters would be an override.
                if (name, tuple(_param_types(node))) in symbols["function"] or name in (event_names | symbols["other"]):
                    found.append(f"function `{name}`")
            elif kind == "EventDefinition":
                if (name, tuple(_param_types(node))) in symbols["event"] or name in (function_names | symbols["other"]):
                    found.append(f"event `{name}`")
            elif name in every:
                found.append(f"{label} `{name}`")
    return list(dict.fromkeys(found))


def _is_this(node: dict) -> bool:
    """`this`, or `address(this)`, `payable(address(this))` and the like."""
    while node.get("nodeType") == "FunctionCall" and node.get("kind") == "typeConversion" and node.get("arguments"):
        node = node["arguments"][0]
    return node.get("nodeType") == "Identifier" and node.get("name") == "this"


_ERC2771_BASES = {"ERC2771Context", "ERC2771ContextUpgradeable", "ERC2771Recipient", "BaseRelayRecipient"}
# Not `_contextSuffixLength` or `_msgData`: OpenZeppelin's plain `Context` has both, and returns zero
# and all of `msg.data` from them. What marks a forwarder-aware host is the forwarder itself.
_ERC2771_MEMBERS = {"isTrustedForwarder", "trustedForwarder"}


def _forwarded_sender(target: Target) -> str | None:
    """What makes the contract a meta-transaction host, or None.

    Guard v2 has to be told about such a host (`_guardActor`, `_guardContextSuffixLength`), and the
    right overrides depend on how the host decides that its caller is the trusted forwarder. That is
    not something to guess from a pattern, so the instrumenter only recognises the situation: a
    known base contract, one of the members ERC-2771 hosts carry, or a `_msgSender` that reads the
    call data itself.
    """
    for contract in target.chain:
        if contract["name"] in _ERC2771_BASES:
            return f"base contract {contract['name']}"
        for node in contract.get("nodes", []):
            name = node.get("name")
            if node["nodeType"] in ("FunctionDefinition", "VariableDeclaration") and name in _ERC2771_MEMBERS:
                return f"{contract['name']}.{name}"
            if node["nodeType"] == "FunctionDefinition" and name == "_msgSender" and node.get("body"):
                for inner in walk(node["body"]):
                    reads_calldata = (inner["nodeType"] == "MemberAccess" and inner.get("memberName") == "data"
                                      and inner["expression"].get("nodeType") == "Identifier"
                                      and inner["expression"].get("name") == "msg")
                    if reads_calldata or inner["nodeType"] == "InlineAssembly":
                        return f"{contract['name']}.{name} reads the call data"
    return None


def survey(target: Target) -> Survey:
    """Checks that the contract can be guarded without changing what it does. Raises InstrumentRefused."""
    contract, program = target.contract, target.program
    if contract.get("contractKind") != "contract" or contract.get("abstract"):
        raise InstrumentRefused(f"{target.name} is not a deployable contract (abstract contract, interface or library)")
    own_chain = [c for c in target.chain if not _is_guard_unit(target.unit_for(c).path)]
    if len(own_chain) != len(target.chain) or any(c["name"] in (GUARD_CONTRACT, GUARD_INTERFACE) for c in target.chain):
        raise InstrumentRefused(f"{target.name} already inherits {GUARD_CONTRACT}")

    proxy = sorted({c["name"] for c in target.chain if c["name"] in _PROXY_BASES})
    initializers = sorted({m["modifierName"]["name"] for fn, _ in target.members("FunctionDefinition")
                           for m in fn.get("modifiers", []) if m["modifierName"].get("name") in _INITIALIZER_MODIFIERS})
    if proxy or initializers:
        what = ", ".join(proxy + [f"modifier {m}" for m in initializers])
        raise InstrumentRefused(f"{target.name} is set up through an initializer or runs behind a proxy ({what}). "
                                "`_guardInit` has to run in the storage the proxy uses, so it must be placed in the "
                                "initializer by hand; a constructor call would leave the guard switched off")

    forwarded = _forwarded_sender(target)
    if forwarded:
        raise InstrumentRefused(f"{target.name} takes its sender from the end of the call data when a trusted "
                                f"forwarder calls (ERC-2771: {forwarded}). The guard keys attestations, the round trip "
                                "ban, the inflow credit and `cancelOwnHold` on its actor, so such a contract has to "
                                "override `_guardActor` and `_guardContextSuffixLength` together, by hand: generated "
                                "without them, `attestedCall` would let a forwarded caller act as any account")

    definitions = target.members("FunctionDefinition") + target.members("ModifierDefinition")
    for node, owner in definitions:
        where = f"{owner['name']}.{node.get('name') or node.get('kind')}"
        for inner in walk(node):
            kind = inner["nodeType"]
            if kind == "YulFunctionCall" and inner.get("functionName", {}).get("name") in _YUL_REFUSED:
                name = inner["functionName"]["name"]
                raise InstrumentRefused(f"{where} {_YUL_REFUSED[name]} (`{name}`): the guard's checks after the "
                                        "call would be skipped or bypassed")
            if kind == "Identifier" and inner.get("name") in ("selfdestruct", "suicide") \
                    and inner.get("referencedDeclaration", 0) < 0:
                raise InstrumentRefused(f"{where} calls selfdestruct, which ends the call before the guard's checks")
            if kind == "MemberAccess" and inner.get("memberName") == "delegatecall" \
                    and "address" in (inner["expression"].get("typeDescriptions") or {}).get("typeString", ""):
                raise InstrumentRefused(f"{where} uses delegatecall: code run that way works in this contract's "
                                        "storage and is not covered by the guard")

    entries = target.entries()
    must_guard, left_open = [], {}
    for e in entries:
        if not e.changes_state:
            continue
        if e.kind in ("receive", "fallback") and e.empty:
            left_open[e.signature] = ("empty body: nothing to guard, and a modifier would not fit the 2300 gas of a "
                                      "plain transfer; ETH that arrives this way is not seen by the guard as an "
                                      "inflow, so it is neither counted for the round trip ban nor credit against the "
                                      "caps for its sender")
        else:
            must_guard.append(e)

    foreign = [e for e in must_guard if e.unit.path != target.unit.path]
    if foreign:
        listed = ", ".join(f"{e.contract['name']}.{e.signature} ({e.unit.path})" for e in foreign[:6])
        raise InstrumentRefused("state-changing functions are inherited from another file, which the instrumenter "
                                f"does not edit: {listed}. Guard them by hand or audit a flattened source")

    guarded_ids = {e.node["id"]: e for e in must_guard}
    virtual_ids = {base: e for e in must_guard for base in target.overridden(e.node)}
    split: dict[int, Entry] = {}
    units = {target.unit_for(c).path: target.unit_for(c) for c in own_chain}
    for unit in units.values():
        for node in walk(unit.ast):
            ref = node.get("referencedDeclaration")
            if not isinstance(ref, int):
                continue
            if node["nodeType"] == "Identifier":
                if ref in guarded_ids:
                    split[ref] = guarded_ids[ref]
                elif ref in virtual_ids:
                    e = virtual_ids[ref]
                    raise InstrumentRefused(f"{e.signature} is called from inside the contract through a base "
                                            "function it overrides; with a guard on it that internal call would "
                                            "hit the guard's reentrancy lock")
            elif node["nodeType"] == "MemberAccess" and ref in guarded_ids and _is_this(node["expression"]):
                raise InstrumentRefused(f"the contract calls its own {guarded_ids[ref].signature} through `this`; "
                                        "with a guard on both ends that call would hit the guard's reentrancy lock")
    for e in split.values():
        if e.kind != "function":
            raise InstrumentRefused(f"{e.signature} is referenced from inside the contract and cannot be split")
        if any(not p.get("name") for p in e.node["parameters"]["parameters"]):
            raise InstrumentRefused(f"{e.signature} is also called from inside the contract and has an unnamed "
                                    "parameter, so its body cannot be moved behind a guarded wrapper")

    # Which contracts need the guard as a base: the target, and every base in the same file that defines a
    # guarded function, unless one of its own bases already brings the guard in.
    needs = {target.contract["id"]} | {e.contract["id"] for e in must_guard}
    carriers = [c for c in own_chain if c["id"] in needs and not (set(c["linearizedBaseContracts"][1:]) & needs)]
    touched = {c["id"] for c in own_chain if c["id"] in needs}
    for c in own_chain:
        if c["id"] in touched and c["id"] != target.contract["id"] and not c.get("abstract"):
            raise InstrumentRefused(f"{c['name']} defines guarded functions and is deployable on its own; guarding "
                                    "it as a base of " + target.name + " would turn it into an abstract contract")
    chain_ids = {c["id"] for c in target.chain}
    for other, unit in program.contracts(""):
        if other["id"] not in chain_ids and set(other["linearizedBaseContracts"]) & (touched - {target.contract["id"]}) \
                and not _is_guard_unit(unit.path) and unit.path.startswith("src/"):
            raise InstrumentRefused(f"{other['name']} shares a base contract with {target.name}; guarding the base "
                                    "would change that contract too")

    clashes = _collisions(target, guard_symbols(program))
    if clashes:
        raise InstrumentRefused(f"{target.name} declares names the guard also declares: " + ", ".join(clashes[:8]))
    return Survey(entries=entries, must_guard=must_guard, left_open=left_open, split=split, carriers=carriers)


# ------------------------------------------------------------------ the plan and the edit
def placeholder_address(label: str) -> str:
    """A fixed, obviously synthetic address for a role nobody holds in a replay build."""
    return Web3.to_checksum_address(Web3.keccak(text=f"breachzero.replay.{label}")[-20:])


REPLAY_ROLES: dict = {
    "governance": placeholder_address("governance"),
    "verdictSigner": placeholder_address("verdictSigner"),
    "guardian": placeholder_address("guardian"),
    "attesters": [placeholder_address("attester")],
    "attesterQuorum": 1,
}


@dataclass
class GuardPlan:
    """Everything the generated code is made from. The instrumenter adds nothing of its own."""

    scopes: dict[str, str]                       # signature -> scope, one per function that gets a guard
    config: dict[str, bool | int]                # GuardConfig, field by field
    config_delay: int
    privileged: set[str] = field(default_factory=set)       # signatures that are attestation-gated in production
    left_open: dict[str, str] = field(default_factory=dict)  # signature -> reason, state-changing and not guarded
    invariants: list[Invariant] = field(default_factory=list)
    roles: dict = field(default_factory=lambda: dict(REPLAY_ROLES))
    replay: bool = True                          # replay build: privileged functions take the plain modifier
    banner: list[str] = field(default_factory=list)


@dataclass
class Instrumented:
    contract: str
    path: str
    source: str
    guarded: dict[str, str]          # signature -> the modifier invocation that was added
    split: list[str]                 # signatures whose body moved into an internal function
    constructor: str                 # "existing" or "added"
    notes: list[str] = field(default_factory=list)


class _Edits:
    def __init__(self, source: bytes):
        self.source = source
        self.items: list[tuple[int, int, int, bytes]] = []

    def insert(self, pos: int, text: str) -> None:
        self.items.append((pos, len(self.items), 0, text.encode()))

    def remove(self, start: int, end: int) -> None:
        self.items.append((start, len(self.items), end - start, b""))

    def replace(self, start: int, end: int, text: str) -> None:
        self.items.append((start, len(self.items), end - start, text.encode()))

    def apply(self) -> bytes:
        out = self.source
        # From the end of the file backwards, so earlier offsets stay valid. Two insertions at one
        # offset keep the order they were added in.
        for pos, _, cut, text in sorted(self.items, key=lambda e: (e[0], e[1]), reverse=True):
            out = out[:pos] + text + out[pos + cut:]
        return out


def _indent_of(source: bytes, pos: int) -> str:
    line_start = source.rfind(b"\n", 0, pos) + 1
    lead = source[line_start:pos]
    return lead.decode("ascii", "replace") if not lead.strip() else "    "


def _literal(value: bool | int) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if value >= UINT128_MAX:
        return "type(uint128).max"
    return str(int(value))


def _scope_literal(scope: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,31}", scope):
        raise InstrumentRefused(f"scope name {scope!r} is not a short ASCII word")
    return f'"{scope}"'


def _generated_members(target: Target, plan: GuardPlan, add_constructor: bool, i1: str) -> str:
    i2 = i1 * 2
    roles, lines = plan.roles, []
    add = lines.append
    add("")
    add(f"{i1}// ------------------------------------------------------------------")
    add(f"{i1}// BreachZero guard: generated from guard-spec.json. Change the spec, not this block.")
    add(f"{i1}// ------------------------------------------------------------------")
    add("")
    if add_constructor:
        add(f"{i1}constructor() {{")
        add(f"{i2}_guardInit({ROLES_FN}(), {CONFIG_FN}(), {int(plan.config_delay)});")
        add(f"{i1}}}")
        add("")
    add(f"{i1}/// @dev {'Replay build: placeholder addresses nobody holds. ' if plan.replay else ''}"
        "A deployment sets the protocol's own roles here.")
    add(f"{i1}function {ROLES_FN}() private pure returns (GuardRoles memory roles) {{")
    for key in ("governance", "verdictSigner", "guardian"):
        add(f"{i2}roles.{key} = {Web3.to_checksum_address(roles[key])};")
    attesters = sorted((Web3.to_checksum_address(a) for a in roles["attesters"]), key=lambda a: int(a, 16))
    add(f"{i2}roles.attesters = new address[]({len(attesters)});")
    for n, attester in enumerate(attesters):
        add(f"{i2}roles.attesters[{n}] = {attester};")
    add(f"{i2}roles.attesterQuorum = {int(roles['attesterQuorum'])};")
    add(f"{i1}}}")
    add("")
    add(f"{i1}function {CONFIG_FN}() private pure returns (GuardConfig memory config) {{")
    for key in CONFIG_FIELDS:
        add(f"{i2}config.{key} = {_literal(plan.config[key])};")
    add(f"{i1}}}")
    add("")
    scopes = list(dict.fromkeys(plan.scopes.values()))
    add(f"{i1}function guardScopes() public pure override returns (bytes32[] memory scopes) {{")
    add(f"{i2}scopes = new bytes32[]({len(scopes)});")
    for n, scope in enumerate(scopes):
        add(f"{i2}scopes[{n}] = {_scope_literal(scope)};")
    add(f"{i1}}}")
    add("")
    add(f"{i1}// No hold path is generated: nothing in this contract calls `_openHold`, so these two hooks are")
    add(f"{i1}// never reached. A hold path is protocol-specific (a `requestWithdraw` that debits the caller,")
    add(f"{i1}// a release that pays, a cancellation that credits back) and has to be written with them.")
    add(f"{i1}function _onHoldReleased(address, uint256) internal override {{}}")
    add("")
    add(f"{i1}function _onHoldCancelled(address, uint256) internal override {{}}")
    add("")
    add(f"{i1}/// @dev Tells the guard there is no hold path, so it leaves the hold code out and does not read")
    add(f"{i1}///      hold totals when it works out a cap. Whoever writes a hold path removes this override:")
    add(f"{i1}///      `_openHold` refuses to run while it returns false.")
    add(f"{i1}function _guardHasHolds() internal pure override returns (bool) {{")
    add(f"{i2}return false;")
    add(f"{i1}}}")
    add("")

    # The invariants are the one part of the generated code that can come from outside (the audit agent
    # proposes them). They are checked before they get this far; this is the last line, not the first.
    captures: dict[str, tuple[str, str]] = {}
    for inv in plan.invariants:
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,%d}" % INVARIANT_ID_MAX, inv.id):
            raise InstrumentRefused(f"invariant id {inv.id!r} is not a short ASCII word that fits a bytes32")
        for text in [inv.condition] + [c.expression for c in inv.captures]:
            if not text.strip() or re.search(r"[;{}\n\r\\\"']|//|/\*", text):
                raise InstrumentRefused(f"invariant {inv.id}: `{text[:60]}` is not a single Solidity expression")
        for cap in inv.captures:
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", cap.name) or not re.fullmatch(r"[A-Za-z0-9. ]+", cap.type):
                raise InstrumentRefused(f"invariant {inv.id}: capture `{cap.name}` of type `{cap.type}` is not usable")
            known = captures.get(cap.name)
            if known is not None and known != (cap.type, cap.expression):
                raise InstrumentRefused(f"two invariants capture `{cap.name}` with different expressions")
            captures[cap.name] = (cap.type, cap.expression)
    add(f"{i1}/// @dev What the invariants need from before the call.")
    add(f"{i1}function _guardSnapshot() internal view override returns (bytes memory) {{")
    if captures:
        add(f"{i2}return abi.encode({', '.join(expr for _, expr in captures.values())});")
    else:
        add(f'{i2}return "";')
    add(f"{i1}}}")
    add("")
    add(f"{i1}/// @dev Checked after every guarded call; a failed condition reverts the whole call.")
    add(f"{i1}function _guardInvariants(bytes memory{' pre' if captures else ''}) internal view override {{")
    if len(captures) == 1:
        (name, (typ, _)), = captures.items()
        add(f"{i2}{typ} {name} = abi.decode(pre, ({typ}));")
    elif captures:
        add(f"{i2}({', '.join(f'{typ} {name}' for name, (typ, _) in captures.items())}) =")
        add(f"{i2}    abi.decode(pre, ({', '.join(typ for typ, _ in captures.values())}));")
    for inv in plan.invariants:
        add(f"{i2}// " + re.sub(r"[^\x20-\x7e]", " ", inv.description))     # one line, whatever was proposed
        add(f'{i2}if (!({inv.condition})) revert InvariantViolated("{inv.id}");')
    add(f"{i1}}}")
    return "\n".join(lines) + "\n"


def instrument(target: Target, plan: GuardPlan, found: Survey | None = None) -> Instrumented:
    """The guarded twin of the target's source file. Raises InstrumentRefused instead of guessing."""
    found = found or survey(target)
    unit = target.unit
    wanted = {e.signature for e in found.must_guard}
    missing = sorted(wanted - set(plan.scopes))
    if missing:
        raise InstrumentRefused("the spec has no scope for " + ", ".join(missing)
                                + "; a state-changing function is never left without a guard silently")
    unknown = sorted(set(plan.scopes) - wanted)
    if unknown:
        raise InstrumentRefused("the spec guards functions the contract does not expose as state-changing: "
                                + ", ".join(unknown))
    for signature in found.left_open:
        if signature not in plan.left_open:
            raise InstrumentRefused(f"{signature} would be left without a guard and the spec does not say why")

    edits = _Edits(unit.source)
    first = next((n for n in target.contract.get("nodes", [])), None)
    i1 = _indent_of(unit.source, span(first)[0]) if first else "    "
    i2 = i1 * 2

    # 1. The import, after the last pragma or import of the file.
    heads = [n for n in unit.ast.get("nodes", []) if n["nodeType"] in ("PragmaDirective", "ImportDirective")]
    guard_path = os.path.relpath(f"src/{GUARD_DIR}/{GUARD_CONTRACT}.sol", os.path.dirname(unit.path) or ".")
    guard_path = guard_path.replace(os.sep, "/")
    if not guard_path.startswith("."):
        guard_path = "./" + guard_path
    header = "".join(f"// {line}\n" if line else "//\n" for line in plan.banner)
    statement = f'import {{{GUARD_CONTRACT}}} from "{guard_path}";'
    if heads:
        edits.insert(span(heads[-1])[1], "\n\n" + header + statement)
    else:
        nodes = unit.ast.get("nodes", [])
        anchor = span(nodes[0].get("documentation") or nodes[0])[0] if nodes else 0
        edits.insert(anchor, header + statement + "\n\n")

    # 2. The base contract.
    for contract in found.carriers:
        if target.unit_for(contract).path != unit.path:
            raise InstrumentRefused(f"{contract['name']} is defined in another file")
        bases = contract.get("baseContracts") or []
        if bases:
            edits.insert(span(bases[-1])[1], f", {GUARD_CONTRACT}")
        else:
            start, length, _ = contract["nameLocation"].split(":")
            edits.insert(int(start) + int(length), f" is {GUARD_CONTRACT}")

    # 3. One modifier per guarded function, directly after the parameter list so that it is the
    #    outermost modifier whatever else the function already carries.
    guarded: dict[str, str] = {}
    for e in found.must_guard:
        privileged = e.signature in plan.privileged and not plan.replay
        call = f"{PRIVILEGED_MODIFIER if privileged else PLAIN_MODIFIER}({_scope_literal(plan.scopes[e.signature])})"
        guarded[e.signature] = call
        fn = e.node
        params_end = span(fn["parameters"])[1]
        edits.insert(params_end, f" {call}")
        if fn["id"] not in found.split:
            continue
        # The function is also called from inside the contract. Its body moves, unchanged and with its
        # own modifiers, into an internal function; the public name becomes a guarded wrapper around it.
        inner = INNER_PREFIX + fn["name"]
        params = fn["parameters"]["parameters"]
        returns = fn["returnParameters"]["parameters"]
        modifiers = fn.get("modifiers", [])
        for m in modifiers:
            a, b = span(m)
            edits.remove(a, b + 1 if unit.source[b:b + 1] == b" " else b)
        tail = "".join(f" {unit.text(m)}" for m in modifiers)
        tail += f" returns {unit.text(fn['returnParameters'])}" if returns else ""
        forward = f"{inner}({', '.join(p['name'] for p in params)});"
        edits.insert(span(fn["body"])[0],
                     "{\n" + f"{i2}{'return ' if returns else ''}{forward}\n{i1}}}\n\n"
                     f"{i1}/// @dev The body of `{fn['name']}`, moved here unchanged: the contract also calls it from\n"
                     f"{i1}///      inside, and the guard may only wrap the external entry point.\n"
                     f"{i1}function {inner}{unit.text(fn['parameters'])} internal{tail} ")
    for node in walk(unit.ast):
        if node["nodeType"] == "Identifier" and node.get("referencedDeclaration") in found.split:
            a, b = span(node)
            edits.replace(a, b, INNER_PREFIX + node["name"])

    # 4. Initialization, first thing in the constructor.
    constructor = next((n for n in target.contract.get("nodes", [])
                        if n["nodeType"] == "FunctionDefinition" and n.get("kind") == "constructor"), None)
    if constructor is not None and constructor.get("body"):
        edits.insert(span(constructor["body"])[0] + 1,
                     f"\n{i2}_guardInit({ROLES_FN}(), {CONFIG_FN}(), {int(plan.config_delay)});")

    # 5. The generated members, before the closing brace of the contract.
    edits.insert(span(target.contract)[1] - 1, _generated_members(target, plan, constructor is None, i1))

    notes = []
    if found.split:
        notes.append("Also called from inside the contract, so the body moved into an internal function and the "
                     "public name became a guarded wrapper: "
                     + ", ".join(sorted(e.signature for e in found.split.values())) + ".")
    return Instrumented(contract=target.name, path=unit.path, source=edits.apply().decode("utf-8"), guarded=guarded,
                        split=sorted(e.signature for e in found.split.values()),
                        constructor="added" if constructor is None else "existing", notes=notes)
