"""Exports the validated invariants of a guard spec as Phylax Credible Layer assertions.

Phylax enforces protocol-written Solidity "assertions" at the sequencer (Linea) or the block
builder, which reaches contracts that cannot be given a modifier. Its rules are only as good as
whoever writes them, and a BreachZero audit already produces invariants that were validated against
the contract's own intended-behaviour tests. Writing those out in Phylax's form turns a competing
enforcement point into a way to distribute the audit's result.

This is an EXPORT OF TEXT. Nothing here is compiled against Phylax's library or run against its
network, and the generated file says so in its header. Review it before it is used for anything.

What the form is, and where it was read. The generated contract follows `credible-std` as it was
read on 2026-11-29:

- github.com/phylaxsystems/credible-std, branch master at commit
  cf04ce2c54e61b6acd70eeff049119f3b476716e (committed 2026-11-19). Its README names 0.8.1 as the
  latest stable release and PCL 1.6.0 as the CLI its CI uses, and shows the example this module
  follows. Files read: README.md, src/Assertion.sol, src/PhEvm.sol, src/TriggerRecorder.sol,
  src/SpecRecorder.sol, src/Credible.sol, src/utils/ForkUtils.sol, CHANGELOG.md (stale: it stops
  at 0.4.0).
- phylaxsystems.github.io/credible-std (the library's generated reference, built from commit
  8f08f2e88b601ec1584986e6d6b257230443e8bd): the pages of Assertion and ForkUtils, used to
  cross-check every signature below against a second rendering.
- docs.phylax.systems: /credible/cheatcodes-reference, /credible/triggers.md,
  /credible/writing-your-own-policies.md and the llms.txt index.
- github.com/phylaxsystems/credible-layer-starter, README.md (file layout: `assertions/src/*.a.sol`).

The pages were read through a fetch tool that returns a digest of each page, not its bytes, so the
signatures used here were transcribed, then cross-checked between the repository and the reference
site, but never diffed against the files or compiled against them. What is used, and only this:

    import {Assertion} from "credible-std/Assertion.sol";
    import {AssertionSpec} from "credible-std/SpecRecorder.sol";
    import {PhEvm} from "credible-std/PhEvm.sol";
    abstract contract Assertion                      (function triggers() external view virtual)
    registerAssertionSpec(AssertionSpec.Reshiram)    in the constructor
    registerFnCallTrigger(bytes4 fnSelector, bytes4 triggerSelector) internal view
    registerTxEndTrigger(bytes4 fnSelector) internal view
    ph.getAssertionAdopter() external view returns (address)
    _preTx() / _postTx() internal pure returns (PhEvm.ForkId memory)
    _readUintAt / _readAddressAt / _readBoolAt (address target, bytes memory data, PhEvm.ForkId memory fork)
    _viewAt(address target, bytes memory data, PhEvm.ForkId memory fork) internal view returns (bytes memory)

An assertion fails by reverting (the README's example uses `require`). The docs call
`registerCallTrigger` legacy and the fork-switching cheatcodes (`forkPreTx`, `forkPostTx`)
deprecated, so neither is generated.

How an invariant becomes an assertion. A guard spec invariant is a Solidity condition over the
contract's state after a call, plus values captured before it. Here every capture is read from the
snapshot before the transaction and the condition is checked against the snapshot after it, and the
assertion is registered for every function the spec marks as guarded. The condition is copied
unchanged: each name in it becomes a local variable read through the contract's public getter.
That is the limit of the model, and an invariant outside it is listed as not exported with the
reason, never dropped and never weakened:

- it depends on `msg.sender` (or `msg.value`, `tx.origin`, `block.*`): an assertion runs after the
  transaction, outside the call, and has no such value;
- it reads a name that has no public getter (an assertion could only read it by storage slot, and
  the spec does not carry the layout), or the source was not available to tell;
- it needs the contract's own ETH balance and `native_balance` is "skip". credible-std, as read,
  has snapshot reads for storage and for static calls but none for a native balance. By default
  the balance is read with a static call to Multicall3's `getEthBalance` at the snapshot, which
  assumes Multicall3 is deployed on the target chain; the assumption is written into the file and
  the manifest.

One difference from the on-chain guard cannot be exported away: the guard checks after every
guarded call, an assertion generated here checks once per triggering call against the state before
and after the whole TRANSACTION. A violation that is undone before the transaction ends is not seen.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field
from web3 import Web3

from breachzero.firewall.spec import GuardSpec, Invariant

EXPORT_VERSION = 1
CREDIBLE_STD = {
    "repository": "https://github.com/phylaxsystems/credible-std",
    "commit": "cf04ce2c54e61b6acd70eeff049119f3b476716e",
    "commit_date": "2026-11-19",
    "release_named_by_readme": "0.8.1",
    "read_on": "2026-11-29",
    "sources": [
        "https://github.com/phylaxsystems/credible-std (README.md, src/Assertion.sol, src/PhEvm.sol, "
        "src/TriggerRecorder.sol, src/SpecRecorder.sol, src/Credible.sol, src/utils/ForkUtils.sol, CHANGELOG.md)",
        "https://phylaxsystems.github.io/credible-std (reference pages of Assertion and ForkUtils, built from commit "
        "8f08f2e88b601ec1584986e6d6b257230443e8bd)",
        "https://docs.phylax.systems/credible/cheatcodes-reference",
        "https://docs.phylax.systems/credible/triggers.md",
        "https://docs.phylax.systems/credible/writing-your-own-policies.md",
        "https://github.com/phylaxsystems/credible-layer-starter (README.md)",
    ],
    "how_read": "through a fetch tool that returns a digest of each page; signatures were transcribed and "
                "cross-checked between two renderings, not diffed against the files and not compiled",
}
ASSERTION_SPEC = "Reshiram"
TRIGGER_FUNCTION = "registerFnCallTrigger"
MULTICALL3 = "0xcA11bde05977b3631167028862bE2a173976CA11"
PRAGMA = "^0.8.20"        # the pragma of the README's example

_VALUE_TYPE = (r"(?:address(?:\s+payable)?|bool|u?int(?:8|16|24|32|40|48|56|64|72|80|88|96|104|112|120|128|136|144|152|160|"
               r"168|176|184|192|200|208|216|224|232|240|248|256)?|bytes(?:[1-9]|[12][0-9]|3[0-2]))")
_PUBLIC_VARIABLE = re.compile(
    rf"(?<![\w.])(?P<type>mapping\s*\(\s*(?P<key>{_VALUE_TYPE})(?:\s+\w+)?\s*=>\s*(?P<value>{_VALUE_TYPE})(?:\s+\w+)?\s*\)"
    rf"|{_VALUE_TYPE})\s+(?P<mods>(?:(?:public|constant|immutable|override|transient)\s+)+)(?P<name>[A-Za-z_]\w*)\s*(?:=[^;]*)?;")
_VIEW_FUNCTION = re.compile(
    rf"\bfunction\s+(?P<name>[A-Za-z_]\w*)\s*\(\s*\)(?P<mods>[^{{}};]*?)\breturns\s*\(\s*(?P<type>{_VALUE_TYPE})(?:\s+\w+)?\s*\)")
_TOKEN = re.compile(r"(?P<ws>\s+)|(?P<num>0[xX][0-9a-fA-F_]+|\d[\d_]*(?:\.[\d_]+)?(?:[eE]\d+)?)|(?P<id>[A-Za-z_][\w]*)"
                    r"|(?P<op>==|!=|<=|>=|&&|\|\||<<|>>|\*\*|[-+*/%<>!~&|^?:.,()\[\]])")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,30}")
_CAPTURE_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,30}")
# Words of the language that may appear in a condition and mean the same thing in an assertion.
_PLAIN_WORDS = {"true", "false", "address", "payable", "bool", "abi", "keccak256", "sha256", "ripemd160", "addmod",
                "mulmod", "type", "wei", "gwei", "ether", "seconds", "minutes", "hours", "days", "weeks"}
# Names the generated function or the assertion base already uses.
_RESERVED = {"ph", "triggers", "triggerRecorder", "specRecorder", "bzAdopter", "bzPre", "bzPost", "bzBalance",
             "BZ_MULTICALL3", "FORK_VIEW_GAS", "this", "super"}
_CALL_CONTEXT = {"msg", "tx", "block"}
_NO_SENDER = ("An assertion runs after the transaction, outside the call it checks, so it has no {what} of that call. "
              "credible-std records the caller of every traced call (PhEvm.CallInputs.caller, PhEvm.TriggerCall.caller) "
              "and a hand-written, per-call assertion could use it; none is generated here, because \"some call in the "
              "transaction came from the admin\" is a weaker statement than the invariant.")


class ExportError(RuntimeError):
    """The spec cannot be exported at all (not: one invariant could not be)."""


class _NotExportable(Exception):
    """One invariant does not fit the assertion model. The message is the reason given in the manifest."""


# ------------------------------------------------------------------ what the source says is readable
@dataclass
class _Getter:
    type: str                    # Solidity type of the value
    key: str | None = None       # key type of a public mapping; None for a plain variable or a function
    call: bool = False           # a view function without arguments, written `name()` in a condition


@dataclass
class Readable:
    """The names of a contract an assertion can read from outside: public variables and argument-free views."""

    names: dict[str, _Getter] = field(default_factory=dict)
    known: bool = False          # False: no source was given, so nothing is known to be readable

    def get(self, name: str) -> _Getter | None:
        return self.names.get(name)


def _strip(source: str) -> str:
    """The source without comments and string literals, so that nothing inside them looks like code."""
    return re.sub(r"//[^\n]*|/\*.*?\*/|\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'", " ", source, flags=re.S)


def _canonical(sol_type: str) -> str:
    t = " ".join(sol_type.split())
    return {"uint": "uint256", "int": "int256", "address payable": "address"}.get(t, t)


def scan_source(source: str) -> Readable:
    """Public state variables of value type, public mappings between value types, and argument-free views.

    Read from the text by pattern, not by a compiler: enough for the declarations an invariant
    usually names, and anything this does not recognise is simply not readable (the invariant that
    needs it is then reported as not exported). A name declared twice with different types is
    dropped as ambiguous.
    """
    text = _strip(source)
    found: dict[str, list[_Getter]] = {}
    for m in _PUBLIC_VARIABLE.finditer(text):
        if "public" not in m.group("mods").split():
            continue
        if m.group("key"):
            getter = _Getter(type=_canonical(m.group("value")), key=_canonical(m.group("key")))
        else:
            getter = _Getter(type=_canonical(m.group("type")))
        found.setdefault(m.group("name"), []).append(getter)
    for m in _VIEW_FUNCTION.finditer(text):
        mods = m.group("mods").split()
        if ("public" in mods or "external" in mods) and ("view" in mods or "pure" in mods):
            found.setdefault(m.group("name"), []).append(_Getter(type=_canonical(m.group("type")), call=True))
    names = {name: seen[0] for name, seen in found.items() if all(g == seen[0] for g in seen)}
    return Readable(names=names, known=True)


# ------------------------------------------------------------------ one expression
@dataclass
class _Read:
    local: str
    type: str
    expression: str              # the Solidity expression that reads it at one snapshot
    what: str                    # for the manifest: "owner()", "balances(address)", "native balance"


@dataclass
class _Translated:
    text: str
    reads: list[_Read]


def _read_call(sol_type: str, target: str, data: str, fork: str) -> str:
    helper = {"uint256": "_readUintAt", "address": "_readAddressAt", "bool": "_readBoolAt"}.get(sol_type)
    if helper:
        return f"{helper}({target}, {data}, {fork})"
    return f"abi.decode(_viewAt({target}, {data}, {fork}), ({sol_type}))"


def _tokens(expression: str) -> list[tuple[str, str]]:
    if re.search(r"[;{}\"'\\\n\r]|//|/\*", expression):
        raise _NotExportable("it is not one plain expression (it has a statement, a block, a string or a comment in it).")
    out, pos = [], 0
    while pos < len(expression):
        m = _TOKEN.match(expression, pos)
        if m is None:
            raise _NotExportable(f"it contains `{expression[pos]}`, which the exporter does not read")
        out.append((m.lastgroup or "", m.group()))
        pos = m.end()
    return out


class _Translator:
    """Rewrites one expression of the spec into locals read at one snapshot. Raises _NotExportable."""

    def __init__(self, readable: Readable, captures: set[str], fork: str, native_balance: str, prefix: str = ""):
        self.readable, self.captures, self.fork, self.native_balance = readable, captures, fork, native_balance
        # In the condition a plain variable keeps its own name, so the condition can be copied as it
        # is. What is read before the transaction gets a prefix: solc warns when a block reuses a
        # name the function declares later, and the same variable is often read at both snapshots.
        self.prefix = prefix
        self.reads: list[_Read] = []
        self._count = 0

    def run(self, expression: str) -> _Translated:
        text = self._walk([t for t in _tokens(expression)])
        return _Translated(text=text.strip(), reads=self.reads)

    # -------------------------------------------------------------- helpers over the token list
    @staticmethod
    def _next(tokens: list, i: int) -> int:
        """Index of the next token after `i` that is not whitespace (len(tokens) when there is none)."""
        i += 1
        while i < len(tokens) and tokens[i][0] == "ws":
            i += 1
        return i

    @staticmethod
    def _text(tokens: list, i: int) -> str:
        return tokens[i][1] if 0 <= i < len(tokens) else ""

    def _closing(self, tokens: list, start: int, open_: str, close: str) -> int:
        depth = 0
        for j in range(start, len(tokens)):
            depth += tokens[j][1] == open_
            depth -= tokens[j][1] == close
            if depth == 0:
                return j
        raise _NotExportable("it has unbalanced brackets")

    def _add(self, local: str, sol_type: str, expression: str, what: str) -> str:
        if not any(r.local == local for r in self.reads):
            self.reads.append(_Read(local=local, type=sol_type, expression=expression, what=what))
        return local

    def _balance(self) -> str:
        if self.native_balance == "skip":
            raise _NotExportable(
                "it needs the contract's own ETH balance at a snapshot. credible-std, as read, has snapshot reads for "
                "storage (loadStateAt) and for static calls (staticcallAt) but none for a native balance; the export "
                "was asked not to assume Multicall3 (native_balance=\"skip\").")
        data = 'abi.encodeWithSignature("getEthBalance(address)", bzAdopter)'
        local = f"{self.prefix}balance" if self.prefix else "bzBalance"
        return self._add(local, "uint256", _read_call("uint256", "BZ_MULTICALL3", data, self.fork), "native balance")

    # -------------------------------------------------------------- the walk
    def _walk(self, tokens: list) -> str:
        out: list[str] = []
        i, previous = 0, ""
        while i < len(tokens):
            kind, text = tokens[i]
            if kind != "id" or previous == ".":
                out.append(text)
            else:
                i = self._name(tokens, i, out)
            if kind != "ws":
                previous = text
            i += 1
        return "".join(out)

    def _name(self, tokens: list, i: int, out: list[str]) -> int:
        """Handle the identifier at `i`; returns the index of the last token it consumed."""
        text = tokens[i][1]
        a = self._next(tokens, i)
        if text == "address" and self._text(tokens, a) == "(":
            b = self._next(tokens, a)
            c = self._next(tokens, b)
            if self._text(tokens, b) == "this" and self._text(tokens, c) == ")":
                d = self._next(tokens, c)
                e = self._next(tokens, d)
                if self._text(tokens, d) == "." and self._text(tokens, e) == "balance":
                    out.append(self._balance())
                    return e
                out.append("bzAdopter")
                return c
        if text in _CALL_CONTEXT:
            member = self._text(tokens, self._next(tokens, a)) if self._text(tokens, a) == "." else ""
            what = f"{text}.{member}" if member else text
            if text == "msg":
                raise _NotExportable(f"it depends on {what}. " + _NO_SENDER.format(what=what))
            raise _NotExportable(f"it depends on {what}, which an assertion run after the transaction does not see "
                                 "the way the call did.")
        if text in ("this", "super", "gasleft", "blockhash", "now", "new", "delete", "selfdestruct"):
            raise _NotExportable(f"it uses `{text}`, which has no meaning outside the contract.")
        if text in self.captures or text in _PLAIN_WORDS or re.fullmatch(_VALUE_TYPE, text):
            out.append(text)
            return i
        getter = self.readable.get(text)
        if getter is None:
            if not self.readable.known:
                raise _NotExportable(f"it reads `{text}` and the contract's source was not given, so the exporter "
                                     "cannot tell whether that name has a public getter.")
            raise _NotExportable(f"it reads `{text}`, which is not a public state variable of a value type (or an "
                                 "argument-free view) in the audited source. Without a getter an assertion could only "
                                 "read it by storage slot, and the spec does not carry the storage layout.")
        if text in _RESERVED:
            raise _NotExportable(f"the name `{text}` is also a name of the assertion base contract.")
        follows = self._text(tokens, a)
        if getter.key is not None:
            if follows != "[":
                raise _NotExportable(f"it uses the mapping `{text}` without a key.")
            close = self._closing(tokens, a, "[", "]")
            if self._text(tokens, self._next(tokens, close)) == "[":
                raise _NotExportable(f"it reads a nested entry of `{text}`.")
            key = self._walk(tokens[a + 1:close]).strip()
            self._count += 1
            data = f'abi.encodeWithSignature("{text}({getter.key})", {key})'
            out.append(self._add(f"{self.prefix or 'bz_'}{text}_{self._count}", getter.type,
                                 _read_call(getter.type, "bzAdopter", data, self.fork), f"{text}({getter.key})"))
            return close
        if getter.call:
            b = self._next(tokens, a)
            if follows != "(" or self._text(tokens, b) != ")":
                raise _NotExportable(f"it uses the function `{text}` in a way the exporter does not read.")
            data = f'abi.encodeWithSignature("{text}()")'
            out.append(self._add(f"{self.prefix or 'bz_'}{text}", getter.type,
                                 _read_call(getter.type, "bzAdopter", data, self.fork), f"{text}()"))
            return b
        if follows in ("(", "["):
            raise _NotExportable(f"it uses `{text}` as a function or an array.")
        data = f'abi.encodeWithSignature("{text}()")'
        out.append(self._add(self.prefix + text, getter.type, _read_call(getter.type, "bzAdopter", data, self.fork), f"{text}()"))
        return i


# ------------------------------------------------------------------ one invariant
@dataclass
class _Assertion:
    invariant: Invariant
    function: str
    lines: list[str]
    reads_pre: list[str]
    reads_post: list[str]
    assumptions: list[str]


def _one_line(text: str, limit: int = 300) -> str:
    """Text that is safe inside a `//` or `///` comment: one line, and no `@`, which solc reads as a NatSpec tag."""
    return " ".join(str(text).replace("*/", "* /").replace("@", "(at)").split())[:limit]


def _first_sentence(text: str) -> str:
    return text.split(". ")[0].rstrip(".") + "."


def _function_name(invariant_id: str, taken: set[str]) -> str:
    base = "assertion_" + re.sub(r"[^A-Za-z0-9]+", "_", invariant_id).strip("_")
    name, n = base, 2
    while name in taken:
        name, n = f"{base}_{n}", n + 1
    return name


def _build(inv: Invariant, function: str, readable: Readable, native_balance: str) -> _Assertion:
    if not _ID.fullmatch(inv.id):
        raise _NotExportable("its id is not a short ASCII name, so it cannot be used as the failure message.")
    names = [c.name for c in inv.captures]
    for name in names:
        if not _CAPTURE_NAME.fullmatch(name) or name in _RESERVED or name.startswith("bz"):
            raise _NotExportable(f"the capture name `{name}` cannot be used as a local variable in the assertion.")
        if readable.get(name) is not None:
            raise _NotExportable(f"the capture name `{name}` is also a name of the contract.")
    if len(set(names)) != len(names):
        raise _NotExportable("two captures have the same name.")
    for c in inv.captures:
        if not re.fullmatch(_VALUE_TYPE, c.type):
            raise _NotExportable(f"the capture `{c.name}` is not of a value type.")

    body: list[str] = []
    reads_pre: list[str] = []
    for c in inv.captures:
        try:
            t = _Translator(readable, set(), "bzPre", native_balance, prefix="bzPre_").run(c.expression)
        except _NotExportable as e:
            raise _NotExportable(f"the capture `{c.name}`: {e}") from None
        reads_pre += [r.what for r in t.reads]
        ctype = " ".join(c.type.split())
        if len(t.reads) == 1 and t.text == t.reads[0].local and _canonical(ctype) == t.reads[0].type:
            body.append(f"{ctype} {c.name} = {t.reads[0].expression};")
            continue
        # Its own scope, so that what was only needed to compute the capture does not stay on the stack.
        body.append(f"{ctype} {c.name};")
        body.append("{")
        body += [f"    {r.type} {r.local} = {r.expression};" for r in t.reads]
        body.append(f"    {c.name} = {t.text};")
        body.append("}")
    condition = _Translator(readable, set(names), "bzPost", native_balance).run(inv.condition)
    clash = sorted({r.local for r in condition.reads} & set(names))
    if clash:
        raise _NotExportable(f"`{clash[0]}` is both a capture and a name the condition reads.")
    body += [f"{r.type} {r.local} = {r.expression};" for r in condition.reads]
    body.append(f'require({condition.text}, "BreachZero: {inv.id}");')

    balance = "native balance" in reads_pre or any(r.what == "native balance" for r in condition.reads)
    assumptions = ([f"Multicall3 is deployed at {MULTICALL3} on the target chain (its getEthBalance is how the "
                    "contract's ETH balance is read at a snapshot)."] if balance else [])
    head = [f"/// @notice {inv.id}: {_one_line(inv.description)}",
            f"/// @dev Condition of the guard spec, copied unchanged: {_one_line(inv.condition)}"]
    if inv.captures:
        head.append("///      Captured before the transaction: " + "; ".join(
            f"{c.name} = {_one_line(c.expression, 120)}" for c in inv.captures))
    lines = head + [f"function {function}() external view {{", "    address bzAdopter = ph.getAssertionAdopter();"]
    if inv.captures:
        lines.append("    PhEvm.ForkId memory bzPre = _preTx();")
    lines.append("    PhEvm.ForkId memory bzPost = _postTx();")
    lines += ["    " + line for line in body] + ["}"]
    return _Assertion(invariant=inv, function=function, lines=lines, reads_pre=reads_pre,
                      reads_post=[r.what for r in condition.reads], assumptions=assumptions)


# ------------------------------------------------------------------ the export
class PhylaxExport(BaseModel):
    """One Solidity file and the manifest that says what is in it and what is not."""

    filename: str = Field(description="Name for the Solidity file, in Phylax's `*.a.sol` convention")
    solidity: str
    manifest: dict[str, Any]

    def manifest_json(self) -> str:
        return json.dumps(self.manifest, indent=2) + "\n"

    def write(self, directory: str | Path) -> dict[str, Path]:
        """Write the Solidity file and `<name>.manifest.json` into `directory`."""
        out = Path(directory)
        out.mkdir(parents=True, exist_ok=True)
        solidity, manifest = out / self.filename, out / (self.filename.removesuffix(".a.sol") + ".manifest.json")
        solidity.write_text(self.solidity)
        manifest.write_text(self.manifest_json())
        return {"solidity": solidity, "manifest": manifest}


def _wrap(prefix: str, text: str, width: int = 100) -> list[str]:
    words, lines, line = text.split(), [], ""
    for word in words:
        if line and len(prefix) + len(line) + 1 + len(word) > width:
            lines.append(prefix + line)
            line = word
        else:
            line = f"{line} {word}".strip()
    return lines + ([prefix + line] if line else [])


def export_phylax(spec: GuardSpec | dict, *, source: str | None = None, run_dir: str | Path | None = None,
                  native_balance: Literal["multicall3", "skip"] = "multicall3") -> PhylaxExport:
    """Write the validated invariants of `spec` as one Credible Layer assertion contract.

    `source` is the audited Solidity source of the contract (the exporter needs it to know which
    names have a public getter); with `run_dir` instead it is read from the run's snapshot of the
    audited version. Either way it has to match the SHA-256 the spec recorded, or ExportError is
    raised: typing an invariant against another version of the contract would be a silent error.
    Without a source only invariants that read no contract state can be exported.

    `native_balance` says how an invariant over the contract's own ETH balance is handled:
    "multicall3" reads it with a static call to Multicall3 at the snapshot and records that
    assumption; "skip" lists such invariants as not exported.

    Deterministic: the same spec and source give the same bytes. Only invariants with status
    `validated` are exported. Returns the file and the manifest; nothing is written to disk.
    """
    spec = spec if isinstance(spec, GuardSpec) else GuardSpec.model_validate(spec)
    if native_balance not in ("multicall3", "skip"):
        raise ValueError('native_balance is "multicall3" or "skip"')
    if spec.contract is None:
        raise ExportError("the spec names no contract (the guard phase did not get as far as picking one)")
    name = spec.contract.name
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
        raise ExportError(f"{name!r} is not a contract name")
    if source is None and run_dir is not None:
        relative = Path(spec.contract.file)
        relative = relative.relative_to("src") if relative.parts[:1] == ("src",) else relative
        path = Path(run_dir) / "versions" / spec.contract.version / relative
        if not path.is_file():
            raise ExportError(f"the audited source was not found at {path}")
        source = path.read_text()
    if source is not None and hashlib.sha256(source.encode()).hexdigest() != spec.contract.source_sha256:
        raise ExportError("the source does not match the SHA-256 recorded in the spec: it is not the version the "
                          "invariants were validated against")
    readable = scan_source(source) if source is not None else Readable()

    taken: set[str] = set()
    exported: list[_Assertion] = []
    not_exported: list[dict] = []
    skipped: list[dict] = []
    for inv in spec.invariants:
        if inv.status != "validated":
            skipped.append({"invariant": inv.id, "status": inv.status,
                            "reason": "only validated invariants are exported" + (f" ({_one_line(inv.reason)})" if inv.reason else "")})
            continue
        try:
            exported.append(_build(inv, _function_name(inv.id, taken), readable, native_balance))
            taken.add(exported[-1].function)
        except _NotExportable as e:
            not_exported.append({"invariant": inv.id, "status": inv.status, "condition": inv.condition,
                                 "reason": str(e)[0].upper() + str(e)[1:]})

    has_selector = lambda f: bool(f.selector and re.fullmatch(r"0x[0-9a-fA-F]{8}", f.selector))
    triggers = [f for f in spec.functions if f.guarded and has_selector(f)]
    no_selector = [_one_line(f.signature, 120) for f in spec.functions if f.guarded and not has_selector(f)]
    contract_name = f"{name}BreachZeroAssertions"
    filename = f"{name}BreachZero.a.sol"
    uses_balance = any(a.assumptions for a in exported)
    notes = [
        "The guard checks after every guarded call. These assertions check the state before and after the whole "
        "transaction, once per call to a guarded function. A violation that is undone before the transaction ends "
        "is not seen.",
        "Public names were read from the audited source by pattern, not by a compiler. A getter that does not exist "
        "makes the read fail, which fails the assertion.",
        "`validated` means the invariant compiled into the guard and the intended-behaviour tests still passed with "
        "it. It does not mean the invariant is sufficient.",
    ]
    if no_selector:
        notes.append(f"{', '.join(no_selector)} is guarded in the spec but has no selector to trigger on: a transaction "
                     "that only reaches the contract that way does not run these assertions.")
    if exported and not triggers:
        notes.append("The spec marks no function with a selector as guarded, so the assertions are registered to run "
                     "at the end of every transaction that touches the contract (registerTxEndTrigger).")

    header = ["// SPDX-License-Identifier: MIT", "//", "// GENERATED BY BREACHZERO. REVIEW BEFORE USE.", "//"]
    header += _wrap("// ", f"Phylax Credible Layer assertions, exported from the guard spec of audit run "
                           f"{_one_line(spec.origin.run_id)} ({_one_line(spec.origin.mode)} audit, spec generated "
                           f"{_one_line(spec.origin.generated_at)}) for the contract {name} ({_one_line(spec.contract.file)}, "
                           f"version {_one_line(spec.contract.version)}, sha256 {spec.contract.source_sha256}).")
    header.append("//")
    header += _wrap("// ", "NOT COMPILED AGAINST credible-std AND NOT RUN. This file was produced as text. It follows "
                           f"credible-std as read on {CREDIBLE_STD['read_on']} (master at commit {CREDIBLE_STD['commit']}; "
                           f"the README names {CREDIBLE_STD['release_named_by_readme']} as the latest release) and "
                           "docs.phylax.systems. Check every signature against the version you pin, compile it, and "
                           "test it with `pcl test` before it is used for anything.")
    header.append("//")
    if exported:
        header.append("// Invariants in this file (validated in the audit):")
        header += [f"//   {a.invariant.id} -> {a.function}()" for a in exported]
    else:
        header.append("// No invariant of this spec could be exported. See below and the manifest.")
    if not_exported:
        header.append("// Validated invariants that are NOT in this file, because they do not fit the assertion model:")
        for item in not_exported:      # the first sentence here, the whole reason in the manifest
            header += _wrap("//   ", f"{_one_line(item['invariant'])}: {_one_line(_first_sentence(item['reason']))}")
    if skipped:
        header.append(f"// Not validated in the audit, so not exported: {', '.join(i['invariant'] for i in skipped)}.")
    header.append("//")
    for note in notes:
        header += _wrap("// ", note)
    header.append("")

    lines = list(header)
    if exported:
        lines += [f"pragma solidity {PRAGMA};", "",
                  'import {Assertion} from "credible-std/Assertion.sol";',
                  'import {AssertionSpec} from "credible-std/SpecRecorder.sol";',
                  'import {PhEvm} from "credible-std/PhEvm.sol";', "",
                  f"/// @title {contract_name}",
                  f"/// @notice Invariants of {name} from a BreachZero audit, in the form of Credible Layer assertions.",
                  "/// @dev Generated. Every assertion reads the adopter's public getters at the snapshot before or after",
                  "///      the transaction and reverts when the invariant does not hold.",
                  f"contract {contract_name} is Assertion {{"]
        if uses_balance:
            lines += ["    /// @dev credible-std has no snapshot read for a native balance. Multicall3's getEthBalance is read",
                      "    ///      with a static call at the snapshot instead. ASSUMPTION: Multicall3 is deployed at this",
                      "    ///      address on the target chain. If it is not, the read fails and so does the assertion.",
                      f"    address internal constant BZ_MULTICALL3 = {MULTICALL3};", ""]
        lines += ["    constructor() {", f"        registerAssertionSpec(AssertionSpec.{ASSERTION_SPEC});", "    }", "",
                  "    /// @notice Every assertion runs for every function the guard spec marks as guarded.",
                  "    function triggers() external view override {"]
        if triggers:
            for f in triggers:
                lines.append(f"        // {_one_line(f.signature, 120)}")
                lines += [f"        {TRIGGER_FUNCTION}(this.{a.function}.selector, bytes4({f.selector.lower()}));"
                          for a in exported]
        else:
            lines += [f"        registerTxEndTrigger(this.{a.function}.selector);" for a in exported]
        lines.append("    }")
        for a in exported:
            lines.append("")
            lines += ["    " + line for line in a.lines]
        lines.append("}")
        lines.append("")
    solidity = "\n".join(lines)

    selector = lambda fn: "0x" + Web3.keccak(text=f"{fn}()")[:4].hex()
    manifest = {
        "version": EXPORT_VERSION,
        "generator": "breachzero.firewall.export_phylax",
        "file": filename,
        "assertion_contract": contract_name if exported else None,
        "solidity_sha256": hashlib.sha256(solidity.encode()).hexdigest(),
        "run_id": spec.origin.run_id,
        "contract": spec.contract.model_dump(mode="json"),
        "credible_std": CREDIBLE_STD,
        "checked": {"compiled_against_credible_std": False, "run_against_phylax": False,
                    "source_matches_spec_hash": source is not None, "source_given": source is not None},
        "assertion_spec": ASSERTION_SPEC,
        "trigger": {"registered_with": TRIGGER_FUNCTION if triggers else "registerTxEndTrigger",
                    "functions": [{"signature": f.signature, "selector": f.selector.lower()} for f in triggers],
                    "guarded_without_selector": no_selector},
        "snapshots": {"captures": "_preTx()", "condition": "_postTx()"},
        "native_balance": native_balance,
        "exported": [{"invariant": a.invariant.id, "assertion": a.function, "selector": selector(a.function),
                      "description": a.invariant.description, "condition": a.invariant.condition,
                      "captures": [c.model_dump(mode="json") for c in a.invariant.captures],
                      "proposed_by": list(a.invariant.proposed_by),
                      "reads_before": a.reads_pre, "reads_after": a.reads_post, "assumptions": a.assumptions}
                     for a in exported],
        "not_exported": not_exported,
        "not_validated": skipped,
        "notes": notes,
    }
    return PhylaxExport(filename=filename, solidity=solidity, manifest=manifest)


def export_run(run_dir: str | Path, *, native_balance: Literal["multicall3", "skip"] = "multicall3",
               write: bool = True) -> PhylaxExport:
    """Export the guard spec of a finished audit run (`runs/<id>`), reading the audited source from its snapshot.

    With `write` the two files go to `<run_dir>/guard/phylax/`.
    """
    root = Path(run_dir)
    path = root / "guard" / "guard-spec.json"
    if not path.is_file():
        raise ExportError(f"{path} does not exist: the run has no guard spec")
    result = export_phylax(GuardSpec.from_json(path.read_text()), run_dir=root, native_balance=native_balance)
    if write:
        result.write(root / "guard" / "phylax")
    return result
