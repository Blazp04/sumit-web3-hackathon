"""From an audit to a guard spec, and the replay that measures it.

Layer 1 of the firewall. Two things happen here, both without a model and without a chain:

1. The spec. Functions are classified from the compiler's AST (does it send value, take value, check
   the caller, write a role or a configuration variable). Candidate invariants come from two fixed
   heuristics, from the category of each confirmed finding and from rules the audit agent proposed.
   Limits start strict and are calibrated against the intended-behaviour tests, the only transaction
   history that exists before deployment. A candidate is kept only if those tests still pass with
   it compiled in. This is not a general invariant miner and the spec says so.

2. The replay. The original, still-vulnerable source is instrumented with the guard and the audit's
   own exploit tests are run against it, next to a control run of the unguarded original under the
   same compiler and test settings. The replay measures the ON-CHAIN layer alone: attestation and
   hold thresholds are off and privileged functions carry the plain modifier, because that is what
   still protects users when BreachZero is offline. The numbers are reported as measured; nothing
   here tunes the guard towards them.

What guard v2 means for a replay inside Foundry tests, and what was decided about it:

- The first window. A guarded contract opens its first outflow window at its first guarded call,
  and a test deploys the contract empty, so that window's base is zero and every cap is the floor
  for as long as the test does not move the clock past `windowSeconds`. The audit's tests are
  replayed as they are (editing them to warp after funding would change what they test), so the
  replay exercises the FLOOR, not the percentages. The floor starts at the smallest value the
  guard accepts and is calibrated: raised to the largest amount an intended-behaviour test takes
  out. A cap that blocks an exploit test is reported with the cap that was in force, and when
  that was the floor the row says so, because on a contract funded before its window opened the
  percentage can be the larger of the two.
- Netting. What an account put in during the window is credit against the caps, and a test is one
  window: a deposit followed by a withdrawal of the same money is not counted. So the calibrated
  floor is the largest amount a test took out BEYOND what the same account had put in.
- The same-block round trip ban arms when an account has added `attestThreshold` or more in a
  block. The replay runs with that threshold off (it measures layer 2 alone), so the ban can
  never arm in it. It is listed as not exercised and is not part of what the replay claims.

Everything runs in its own Foundry workspaces under `runs/<id>/guard/`, never in the audit workspace.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from eth_abi import decode as abi_decode
from web3 import Web3

from breachzero.firewall import abi as fw_abi
from breachzero.firewall import instrument as ins
from breachzero.firewall.instrument import (GUARD_DIR, GUARD_INTERFACE, GUARD_MIN_EVM, GuardPlan, InstrumentRefused,
                                            Instrumented, Program, Survey, Target, walk)
from breachzero.firewall.spec import (CONFIG_FIELDS, INVARIANT_ID_MAX, SCOPE_OF_CLASS, UINT128_MAX, WEI_FIELDS, Capture,
                                      ExploitRow, FindingNote, FunctionalRow, Gas, GasRow, GuardedFunction, GuardSpec,
                                      HoldPath, Invariant, Limit, Limits, Measurement, Origin, Relaxation, SecurityRow,
                                      SourceRef, config_problems, show_limit, show_wei, wei)
from breachzero.models import Category, Finding, FindingStatus, utcnow
from breachzero.policy import check_agent_solidity
from breachzero.sandbox.workspace import Workspace
from breachzero.tools.base import run as run_tool
from breachzero.tools.foundry import _parse_forge_json

ETH = 10 ** 18
VM_ADDRESS = "0x7109709ecfa91a80626ff3989d68f67f5b1dd12d"   # Foundry's cheatcode address; assertions revert there
CONFIG_DELAY = 86_400
MAX_CALIBRATION_ROUNDS = 6
MAX_CAPTURES = 6
CAP_ERRORS = ("TxOutflowCapExceeded", "BlockOutflowCapExceeded", "WindowOutflowCapExceeded")

# The smallest floor the guard accepts while a cap is on (zero is `ConfigInvalid("capFloor")`).
MIN_CAP_FLOOR = 1
# Strict starting point. The caps are percentages of what the contract held when the outflow window
# opened, over the smallest floor there is: the floor is what the calibration raises when an
# intended-behaviour test takes out more than a cap allows.
DEFAULT_CONFIG: dict[str, bool | int] = {
    "enabled": True, "banSameBlockRoundTrip": True, "txCapBps": 2_000, "blockCapBps": 2_500, "windowCapBps": 5_000,
    "windowSeconds": 3_600, "holdDelay": 3_600, "forcedHoldDelay": 21_600,
    "maxPauseDuration": 3_600, "pauseCooldown": 3_600, "attestThreshold": 5 * ETH, "holdThreshold": 25 * ETH,
    "capFloor": MIN_CAP_FLOOR, "capCeiling": 0,
}
_NOT_EXERCISED = "default; not calibrated and not exercised: the replay runs with the attestation and hold thresholds off"
_NO_PATH = "default; not exercised: no hold or pause happens in the replay"
_PERCENT = ("of what the contract held when the outflow window opened. Not exercised unless a test moves the clock past "
            "the window after funding the contract: until then the window's base is zero and the cap is the floor")
DEFAULT_HOW: dict[str, str] = {
    "enabled": "the guard is on",
    "banSameBlockRoundTrip": "default: an account that added attestThreshold or more in a block cannot take assets out "
                             "in that block. Not exercised: the ban arms at the attestation threshold, which is off in "
                             "the replay",
    "txCapBps": f"default: one transaction takes out at most 20% {_PERCENT}",
    "blockCapBps": f"default: one block takes out at most 25% {_PERCENT}",
    "windowCapBps": f"default: one window takes out at most 50% {_PERCENT}",
    "windowSeconds": "default: one hour. The base of all three caps is measured again when a window opens",
    "holdDelay": _NO_PATH, "forcedHoldDelay": _NO_PATH,
    "maxPauseDuration": _NO_PATH, "pauseCooldown": _NO_PATH,
    "attestThreshold": _NOT_EXERCISED, "holdThreshold": _NOT_EXERCISED,
    "capFloor": "default: the smallest floor the guard accepts (it refuses zero while a cap is on)",
    "capCeiling": "default: none. Not calibrated: capital that is deposited before a window opens raises that window's "
                  "caps, and a ceiling is the bound on that. Set one before deployment",
}
# What a proposal is checked against while the audit is still running: lock and invariants only.
LIMITS_OFF: dict[str, bool | int] = {**DEFAULT_CONFIG, "banSameBlockRoundTrip": False, "txCapBps": 0, "blockCapBps": 0,
                                     "windowCapBps": 0, "attestThreshold": UINT128_MAX, "holdThreshold": UINT128_MAX}

GENERATOR_NOTES = [
    "Candidate invariants come from two fixed heuristics (the ETH balance covers a total the contract tracks; a "
    "role or configuration variable only changes in a call made by the admin), from the category of each confirmed "
    "finding, and from rules the audit agent proposed. This is not a general invariant miner.",
    "`validated` means the invariant compiles and the intended-behaviour tests still pass with it. It does not mean "
    "the invariant is sufficient, and a validated invariant can still be wrong for behaviour no test exercises.",
    "The spec describes the audited original (v0), which is what the replay guards. A remediated version has to be "
    "classified again: its functions can differ.",
]
HOLD_NOTE = ("The hold path (layer 4) needs a protocol-specific `requestWithdraw` that debits the caller and calls "
             "`_openHold`, with a release hook that pays and a cancel hook that credits back. It is not generated: "
             "the two hooks are empty, the generated contract tells the guard it has no hold path "
             "(`_guardHasHolds` returns false) and no hold can be opened in it. Until a hold path is written, an "
             "outflow at or above `holdThreshold` reverts with `HoldRequired` and has no other way out, so either "
             "write one or set that threshold to off.")
TOKEN_NOTE = ("The generated guard measures the contract's ETH balance. This contract also moves tokens ({where}): the "
              "caps, the netting and the thresholds do not see token transfers. Guarding a token needs `_guardAssets` "
              "and `_guardAssetIsNative` overridden by hand.")

_ID_RE = re.compile(r"[a-z0-9][a-z0-9._-]{0,%d}" % (INVARIANT_ID_MAX - 1))
_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,30}")
_TYPE_RE = re.compile(r"address|bool|u?int(8|16|24|32|40|48|56|64|72|80|88|96|104|112|120|128|136|144|152|160|168|176|"
                      r"184|192|200|208|216|224|232|240|248|256)?|bytes([1-9]|[12][0-9]|3[0-2])")
_RESERVED_NAMES = {"pre", "this", "super", "msg", "tx", "block", "abi", "now", "roles", "config", "scopes"}


class LabError(RuntimeError):
    """The replay could not be set up or run. Becomes the reason of a `failed` spec."""


# ------------------------------------------------------------------ forge output
class GuardErrors:
    """The guard's custom errors, read from the interface compiled in the replay workspace."""

    def __init__(self, items: list[dict]):
        self.by_selector = {Web3.keccak(text=fw_abi._signature(i)).hex().removeprefix("0x")[:8]: i
                            for i in items if i.get("type") == "error"}
        self.names = {i["name"] for i in self.by_selector.values()}

    @classmethod
    def load(cls, workspace: Path) -> "GuardErrors":
        path = workspace / "out" / f"{GUARD_INTERFACE}.sol" / f"{GUARD_INTERFACE}.json"
        try:
            return cls(json.loads(path.read_text()).get("abi", []))
        except (OSError, json.JSONDecodeError) as e:
            raise LabError(f"the guard interface was not compiled in the replay workspace ({e})") from e

    def decode(self, data: str | None) -> dict | None:
        """Revert data as {"name", "args"} when it is one of the guard's errors, else None."""
        raw = (data or "").removeprefix("0x")
        item = self.by_selector.get(raw[:8]) if len(raw) >= 8 else None
        if item is None:
            return None
        inputs = item.get("inputs", [])
        try:
            values = abi_decode([fw_abi._canonical(i) for i in inputs], bytes.fromhex(raw[8:])) if inputs else ()
        except Exception:      # truncated revert data still names the error
            values = ()
        return {"name": item["name"], "args": {i.get("name") or f"arg{n}": fw_abi._jsonable(v)
                                               for n, (i, v) in enumerate(zip(inputs, values))}}

    def from_reason(self, reason: str) -> dict | None:
        """The same, from forge's failure text, for output that carries no traces.

        forge prints a decoded custom error as `Name(arg, ...)` and one it cannot decode as
        `custom error 0x<selector>`.
        """
        m = re.match(r"custom error 0x([0-9a-fA-F]{8})", reason or "")
        if m and m.group(1).lower() in self.by_selector:
            return {"name": self.by_selector[m.group(1).lower()]["name"], "args": {}}
        m = re.match(r"(\w+)\(", reason or "")
        return {"name": m.group(1), "args": {}} if m and m.group(1) in self.names else None


def describe(err: dict) -> str:
    """`InvariantViolated(id=admin.owner)`: the wording the other firewall services use for the same error."""
    return fw_abi.describe_error({"name": err["name"], "args": err.get("args", {})})


@dataclass
class TestResult:
    path: str
    contract: str
    name: str                      # as forge prints it: test_x() or testFuzz_x(uint256)
    passed: bool
    reason: str = ""
    traced: bool = False
    root_revert: str | None = None            # revert data the test function itself ended with
    assertion: bool = False                   # a forge-std assertion or expectation failed
    guard_reverts: list[dict] = field(default_factory=list)   # guard errors that reverted, in order

    @property
    def bare(self) -> str:
        return self.name.split("(")[0]

    @property
    def label(self) -> str:
        return f"{self.path}::{self.bare}"

    def outcome(self) -> str:
        return "passes" if self.passed else f"fails: {self.reason[:300] or 'no reason reported'}"


@dataclass
class ForgeRun:
    ok: bool                       # forge compiled the workspace and reported results
    error: str = ""
    raw_error: str = ""            # forge's own text when it did not get as far as running tests
    tests: list[TestResult] = field(default_factory=list)
    setups: dict[tuple[str, str], TestResult] = field(default_factory=dict)   # suites whose setUp() failed
    command: list[str] = field(default_factory=list)

    def find(self, path: str, bare: str) -> TestResult | None:
        return next((t for t in self.tests if t.path == path and t.bare == bare), None)

    def setup_failure(self, path: str) -> TestResult | None:
        return next((t for (p, _), t in self.setups.items() if p == path), None)

    def under(self, prefix: str) -> list[TestResult]:
        return [t for t in self.tests if t.path.startswith(prefix)]


def _compiler_error(text: str) -> str:
    """The first compiler error as one line: message, location, the source line, and a note if solc gave one.

    forge prints `Error: Compiler run failed:` and then solc's own errors, each as `Error (code): message`
    followed by ` --> file:line:col:`, the source line behind a `N |` gutter, and sometimes a `Note:` with a
    second location. The block ends at an empty line.
    """
    lines = text.splitlines()
    start = next((i for i, l in enumerate(lines) if re.match(r"\s*\w*Error\s*\(\d+\):", l)), None)
    if start is None:
        rest = [l.strip() for l in lines if l.strip()]
        return " | ".join(rest[-3:])[:500] or "forge produced no output"
    block = []
    for line in lines[start + 1:start + 14]:
        if not line.strip():
            break
        block.append(line)
    where = [l.strip() for l in block if "-->" in l]
    code = next((m.group(1).strip() for l in block if (m := re.match(r"\s*\d+\s*\|(.*)", l))), "")
    note = next((l.strip() for l in block if l.strip().startswith("Note:")), "")
    parts = [lines[start].strip(), where[0] if where else "", f"`{code}`" if code else ""]
    if note:
        parts.append(f"({note} {where[1] if len(where) > 1 else ''})".replace(" )", ")"))
    return " ".join(x for x in parts if x)[:700]


def _error_files(text: str) -> set[str]:
    return set(re.findall(r"-->\s*([^\s:]+\.sol)", text))


def parse_forge(out: str, err: str, errors: GuardErrors | None, command: list[str]) -> ForgeRun:
    """forge's `--json` test output as test results, with what the call traces say about each failure."""
    data = _parse_forge_json(out)
    if not data:
        text = out + "\n" + err
        if "No tests match" in text or "No tests found" in text:
            return ForgeRun(ok=True, command=command)
        return ForgeRun(ok=False, error=_compiler_error(text), raw_error=text, command=command)
    run = ForgeRun(ok=True, command=command)
    for suite, payload in data.items():
        path, _, contract = suite.partition(":")
        for name, res in (payload.get("test_results") or {}).items():
            status = res.get("status")
            if status not in ("Success", "Failure"):
                continue                       # skipped: it did not run
            t = TestResult(path, contract, name, status == "Success", res.get("reason") or "")
            for kind, trace in res.get("traces") or []:
                arena = trace.get("arena") or []
                t.traced = t.traced or bool(arena)
                for node in arena:
                    call = node.get("trace") or {}
                    if call.get("success", True):
                        continue
                    output = call.get("output") or "0x"
                    if kind == "Execution" and node.get("parent") is None:
                        t.root_revert = output
                    if kind == "Execution" and node.get("parent") == 0 and (call.get("address") or "").lower() == VM_ADDRESS:
                        t.assertion = True
                    decoded = errors.decode(output) if errors else None
                    if decoded is None:
                        continue
                    # A revert that bubbles up shows on every frame it passes; keep the frame it started in.
                    bubbled = any((arena[c].get("trace") or {}).get("output") == output
                                  and not (arena[c].get("trace") or {}).get("success", True)
                                  for c in node.get("children") or [] if isinstance(c, int) and c < len(arena))
                    if bubbled:
                        continue
                    # Did every frame above it revert as well, up to the test function? Then this revert is
                    # what failed the test, even if a contract on the way replaced the error data with its own.
                    parent, to_root = node.get("parent"), True
                    while isinstance(parent, int) and 0 <= parent < len(arena):
                        to_root = to_root and not (arena[parent].get("trace") or {}).get("success", True)
                        parent = arena[parent].get("parent")
                    t.guard_reverts.append({**decoded, "stage": kind.lower(), "to_root": to_root})
            if name == "setUp()":
                run.setups[(path, contract)] = t
            else:
                run.tests.append(t)
    return run


def root_guard_error(t: TestResult, errors: GuardErrors) -> dict | None:
    """The guard error a failed test ended on, if that is why it failed."""
    if t.passed:
        return None
    if t.traced and t.root_revert is not None:
        return errors.decode(t.root_revert)
    return errors.from_reason(t.reason)


def carried_guard_error(t: TestResult) -> dict | None:
    """A guard revert that took the whole test down although the test ended on other error data.

    An attack contract that does not catch the guard's revert passes it up through the protected
    contract's own `require(ok)`, which replaces the data. The trace still shows an unbroken chain
    of reverted frames from the guard's revert to the test function.
    """
    if t.passed:
        return None
    return next((g for g in t.guard_reverts if g.get("to_root") and g.get("stage") == "execution"), None)


def failing_guard_error(t: TestResult, errors: GuardErrors) -> dict | None:
    return root_guard_error(t, errors) or carried_guard_error(t)


def _same_failure(a: str, b: str) -> bool:
    """Two failure texts that differ only in the numbers and addresses they quote."""
    strip = lambda s: re.sub(r"0x[0-9a-fA-F]+|\d+", "#", s or "").strip()
    return bool(strip(a)) and strip(a) == strip(b)


# ------------------------------------------------------------------ three-way classification
def classify_exploit(control: TestResult | None, guarded: TestResult | None, errors: GuardErrors, *,
                     guarded_error: str = "", setup: TestResult | None = None) -> tuple[str, str, list[str]]:
    """(result, how, guard errors) for one exploit test.

    A regression test asserts the SAFE behaviour, so it fails on the vulnerable contract. With the
    guard on it counts as blocked in exactly two cases: it now passes and a guard check reverted in
    its trace, or it fails because the guard reverted one of its transactions with a guard error
    (the test did not expect a revert there). A test whose safe-behaviour assertion still fails is
    not blocked. Everything else is inconclusive and is never counted as blocked.
    """
    if guarded_error:
        return "inconclusive", f"did not compile or run with the guard on: {guarded_error}", []
    if guarded is None:
        if setup is not None:
            err = root_guard_error(setup, errors)
            why = f"the guard reverted it with {describe(err)}" if err else setup.reason[:200]
            return "inconclusive", f"setUp() failed with the guard on ({why}), so the exploit was never attempted", []
        return "inconclusive", "the test did not run with the guard on", []
    seen = list(dict.fromkeys(describe(e) for e in guarded.guard_reverts))
    if control is None:
        return "inconclusive", "the test did not run without the guard, so there is nothing to compare with", seen
    if control.passed:
        return ("inconclusive", "the test already passes without the guard under the replay settings, so it shows "
                "nothing about the guard", seen)
    if guarded.passed:
        if seen:
            return "blocked", "the test passes with the guard on: the guard reverted the attack with " + ", ".join(seen), seen
        if not guarded.traced:
            return "blocked", "the test passes with the guard on (no call trace, so the guard error is not named)", []
        return ("inconclusive", "the test passes with the guard on, but no guard check reverted in its trace, so the "
                "change cannot be attributed to the guard", [])
    root = root_guard_error(guarded, errors)
    if root is not None:
        text = describe(root)
        return ("blocked", f"the guard reverted a transaction of the test with {text}; the test did not expect a "
                "revert there, so it fails for that reason and not because the exploit worked",
                list(dict.fromkeys([text] + seen)))
    if guarded.assertion or _same_failure(guarded.reason, control.reason):
        return "not_blocked", f"the safe-behaviour check still fails with the guard on: {guarded.reason[:240]}", seen
    carried = carried_guard_error(guarded)
    if carried is not None:
        text = describe(carried)
        return ("blocked", f"the guard reverted inside a transaction of the test with {text} and that transaction "
                f"reverted as a whole (the test saw it as: {guarded.reason[:120]}); the test did not expect a revert "
                "there", list(dict.fromkeys([text] + seen)))
    return ("inconclusive", "fails with the guard on for a reason that is neither a guard error nor the original "
            f"failure: {guarded.reason[:240]}", seen)


def classify_functional(control: TestResult | None, guarded: TestResult | None, errors: GuardErrors, *,
                        guarded_error: str = "", setup: TestResult | None = None) -> tuple[str, str | None]:
    if guarded_error:
        return "failed_otherwise", f"did not compile or run with the guard on: {guarded_error}"
    if guarded is None:
        if setup is not None:
            err = root_guard_error(setup, errors)
            if err:
                return "broken_by_guard", f"setUp() was reverted by the guard with {describe(err)}"
            return "failed_otherwise", f"setUp() failed: {setup.reason[:240]}"
        return "failed_otherwise", "the test did not run with the guard on"
    if guarded.passed:
        return "passes", None
    root = failing_guard_error(guarded, errors)
    if root is not None:
        return "broken_by_guard", f"reverted by the guard with {describe(root)}"
    if control is not None and not control.passed:
        return "failed_otherwise", f"also fails without the guard: {control.reason[:200]}"
    seen = list(dict.fromkeys(describe(e) for e in guarded.guard_reverts))
    if seen:
        return "broken_by_guard", f"fails after the guard reverted a call with {', '.join(seen)}: {guarded.reason[:200]}"
    return "failed_otherwise", f"passes without the guard; fails with it for another reason: {guarded.reason[:200]}"


# ------------------------------------------------------------------ the two replay workspaces
def replay_toml(audit_toml: str, evm_version: str) -> str:
    """The audit workspace's foundry.toml with the three settings the replay needs on top."""
    kept = [l for l in audit_toml.splitlines() if not re.match(r"\s*(isolate|evm_version|ast)\s*=", l)]
    if not any(l.strip() == "[profile.default]" for l in kept):
        raise LabError("the audit workspace has no [profile.default] in foundry.toml")
    out = ["# Guard replay workspace, generated by BreachZero. Same sandbox restrictions as the audit workspace",
           "# (no FFI, no RPC endpoints, read-only file cheatcodes), plus the three settings marked below."]
    for line in kept:
        out.append(line)
        if line.strip() == "[profile.default]":
            out += ["# The guard keeps its reentrancy lock, its per-transaction outflow total and staged attestations",
                    "# in transient storage. Without isolation every call of a test function shares one transaction",
                    "# and that state would leak from call to call.",
                    "isolate = true",
                    "# Transient storage needs cancun or later.",
                    f'evm_version = "{evm_version}"',
                    "# The instrumenter takes every position from the compiler's AST.",
                    "ast = true"]
    return "\n".join(out) + "\n"


class GuardLab:
    """`control/` holds the original contract, `workspace/` its guarded twin; same tests, same settings."""

    def __init__(self, root: Path, audit: Workspace):
        self.root, self.audit = root, audit
        self.control = root / "control"
        self.guarded = root / "workspace"
        self.build: dict[str, Any] = {}
        self.notes: list[str] = []
        self.dropped: dict[str, str] = {}          # security test file -> why it is not in the replay
        self.program: Program | None = None
        self.target: Target | None = None
        self.errors: GuardErrors | None = None
        self.commands: list[list[str]] = []

    # ---------------------------------------------------------------- setup
    def _audit_compiler(self) -> dict:
        for art in sorted((self.audit.path / "out").glob("*.sol/*.json")):
            if (self.audit.path / "src" / art.parent.name).exists():
                try:
                    meta = json.loads(art.read_text()).get("metadata") or {}
                except (OSError, json.JSONDecodeError):
                    continue
                return {"version": (meta.get("compiler") or {}).get("version"),
                        "evm_version": (meta.get("settings") or {}).get("evmVersion")}
        return {"version": None, "evm_version": None}

    def prepare(self, prefer: list[str] | None = None) -> Target:
        """Builds the control workspace and picks the contract to guard. Raises LabError or InstrumentRefused."""
        for d in (self.control, self.guarded):
            if d.exists():
                shutil.rmtree(d)
        self.control.mkdir(parents=True)
        original = self.audit.versions / "v0"
        if not original.is_dir():
            original = self.audit.path / "src"
        if any(p.name in (f"{ins.GUARD_CONTRACT}.sol", f"{GUARD_INTERFACE}.sol") for p in original.rglob("*.sol")) \
                or (original / GUARD_DIR).exists():
            raise InstrumentRefused("the sources already contain the BreachZero guard")
        shutil.copytree(original, self.control / "src")
        for file in sorted((self.control / "src").rglob("*.sol")):
            raised, note = ins.raise_pragma(file.read_bytes())
            if note:
                file.write_bytes(raised)
                self.notes.append(f"{file.name}: {note} The control run uses the same raised pragma.")
        (self.control / "src" / GUARD_DIR).mkdir()
        for source in fw_abi.GUARD_SOURCES:
            shutil.copy2(source, self.control / "src" / GUARD_DIR / source.name)

        (self.control / "test").mkdir()
        for kind in ("functional", "security"):
            if (self.audit.path / "test" / kind).is_dir():
                shutil.copytree(self.audit.path / "test" / kind, self.control / "test" / kind)
        for extra in sorted((self.audit.path / "test").glob("*.sol")):     # Deployed.sol and the like
            shutil.copy2(extra, self.control / "test" / extra.name)
        (self.control / "lib").mkdir()
        for lib in sorted((self.audit.path / "lib").iterdir()):
            (self.control / "lib" / lib.name).symlink_to(lib.resolve(), target_is_directory=True)

        audit = self._audit_compiler()
        evm = audit["evm_version"] if ins.evm_at_least(audit["evm_version"]) else GUARD_MIN_EVM
        (self.control / "foundry.toml").write_text(replay_toml((self.audit.path / "foundry.toml").read_text(), evm))

        self._build(self.control, "the original contract")
        self.program = Program.load(self.control)
        self.errors = GuardErrors.load(self.control)
        self.target = ins.pick_target(self.program, prefer)
        compiled = self.program.compiler.get(self.target.unit.path, {})
        self.build = {"solc": compiled.get("version"), "evm_version": compiled.get("evm_version") or evm,
                      "isolate": True, "audit_solc": audit["version"], "audit_evm_version": audit["evm_version"]}
        if audit["version"] and compiled.get("version") and audit["version"] != compiled["version"]:
            self.notes.append(f"The audit compiled with solc {audit['version']}; the replay (control and guarded) "
                              f"compiles with solc {compiled['version']} because the guard needs "
                              f"{'.'.join(map(str, ins.GUARD_MIN_VERSION))} or later.")
        if audit["evm_version"] and audit["evm_version"] != self.build["evm_version"]:
            self.notes.append(f"The audit targeted EVM version {audit['evm_version']}; the replay targets "
                              f"{self.build['evm_version']} because the guard needs transient storage.")
        shutil.copytree(self.control, self.guarded, symlinks=True, ignore=shutil.ignore_patterns("out", "cache"))
        return self.target

    def _forge(self, cwd: Path, args: list[str], timeout: int = 420) -> tuple[str, str, bool]:
        cmd = ["forge", *args]
        self.commands.append(cmd)
        tr, out, err = run_tool("forge", cmd, cwd=cwd, timeout=timeout)
        if not tr.available:
            raise LabError("forge is not installed")
        if tr.summary == "timed out":
            raise LabError(f"`{' '.join(cmd)}` timed out")
        return out, err, tr.ok

    def _build(self, cwd: Path, what: str) -> None:
        """Builds a workspace, leaving out security tests that do not compile against this version.

        A probe written for a later version of the contract may not compile against the original;
        it is dropped and reported, and never counted as anything but inconclusive.
        """
        for _ in range(4):
            out, err, ok = self._forge(cwd, ["build"])
            if ok:
                return
            text = out + "\n" + err
            files = _error_files(text)
            bad = sorted(f for f in files if f.startswith("test/security/"))
            if not bad or len(bad) != len(files):
                raise LabError(f"{what} does not compile in the replay workspace: {_compiler_error(text)}")
            for rel in bad:
                self.dropped[rel] = _compiler_error(text)
                for ws in (self.control, self.guarded):
                    (ws / rel).unlink(missing_ok=True)
        raise LabError(f"{what} does not compile in the replay workspace")

    # ---------------------------------------------------------------- the guarded twin
    def write_guarded(self, plan: GuardPlan, found: Survey) -> Instrumented:
        """Instruments the target and puts the twin into the guarded workspace. The next test run compiles it."""
        assert self.target is not None
        result = ins.instrument(self.target, plan, found)
        (self.guarded / result.path).write_text(result.source)
        return result

    def test(self, which: str, *, traces: bool, match_path: str | None = None) -> ForgeRun:
        """Runs forge in one of the two workspaces.

        A guarded twin that does not compile is a refusal (InstrumentRefused), except when only security
        tests fail to compile against it: those are dropped, reported, and the run is repeated.
        """
        cwd = self.control if which == "control" else self.guarded
        args = ["test", "--json"] + (["-vvvv"] if traces else []) + (["--match-path", match_path] if match_path else [])
        for _ in range(4):
            out, err, _ = self._forge(cwd, args)
            run = parse_forge(out, err, self.errors, ["forge", *args])
            if run.ok or which == "control":
                return run
            files = _error_files(run.raw_error)
            bad = sorted(f for f in files if f.startswith("test/security/"))
            if not bad or len(bad) != len(files):
                raise InstrumentRefused(f"the guarded twin does not compile: {run.error}")
            for rel in bad:
                self.dropped[rel] = "does not compile against the guarded twin: " + run.error
                (self.guarded / rel).unlink(missing_ok=True)
        raise InstrumentRefused("the guarded twin does not compile")

    def tidy(self) -> None:
        """Drops build output. Sources, tests and settings stay, so either run can be repeated with forge."""
        for ws in (self.control, self.guarded):
            for d in ("out", "cache"):
                shutil.rmtree(ws / d, ignore_errors=True)

    def gas(self, which: str, match_path: str) -> dict[str, dict] | None:
        """Per-function gas of the target as forge's gas report gives it, or None when there is none."""
        assert self.target is not None
        cwd = self.control if which == "control" else self.guarded
        out, _, _ = self._forge(cwd, ["test", "--gas-report", "--json", "--match-path", match_path])
        start = out.find("[")
        if start < 0:
            return None
        try:
            report, _ = json.JSONDecoder().raw_decode(out, start)
        except json.JSONDecodeError:
            return None
        key = f"{self.target.unit.path}:{self.target.name}"
        entry = next((c for c in report if isinstance(c, dict) and c.get("contract") == key), None)
        return entry.get("functions") if entry else None

    def runtime_size(self, which: str) -> int | None:
        assert self.target is not None
        cwd = self.control if which == "control" else self.guarded
        art = cwd / "out" / Path(self.target.unit.path).name / f"{self.target.name}.json"
        try:
            code = (json.loads(art.read_text()).get("deployedBytecode") or {}).get("object") or "0x"
        except (OSError, json.JSONDecodeError):
            return None
        return len(code.removeprefix("0x")) // 2


# ------------------------------------------------------------------ what the AST says about each function
@dataclass
class Facts:
    sends_eth: list[str] = field(default_factory=list)
    sends_tokens: list[str] = field(default_factory=list)
    pulls_tokens: bool = False
    writes: list[int] = field(default_factory=list)               # state variable ids, in order of first write
    checks: list[tuple[str, str, int | None]] = field(default_factory=list)   # (where, source text, role variable)


def _is_sender(node: dict) -> bool:
    """`msg.sender`, `tx.origin` or `_msgSender()`."""
    if node.get("nodeType") == "MemberAccess" and node["expression"].get("nodeType") == "Identifier":
        return (node["expression"].get("name"), node.get("memberName")) in (("msg", "sender"), ("tx", "origin"))
    return (node.get("nodeType") == "FunctionCall" and node["expression"].get("nodeType") == "Identifier"
            and node["expression"].get("name") == "_msgSender")


def _unwrap(node: dict) -> dict:
    """Looks through `address(x)`, `payable(x)` and parentheses."""
    while True:
        if node.get("nodeType") == "FunctionCall" and node.get("kind") == "typeConversion" and node.get("arguments"):
            node = node["arguments"][0]
        elif node.get("nodeType") == "TupleExpression" and len(node.get("components") or []) == 1 and node["components"][0]:
            node = node["components"][0]
        else:
            return node


def _type(node: dict) -> str:
    return (node.get("typeDescriptions") or {}).get("typeString") or ""


class Analysis:
    """Classification facts for the entry points of one contract, read from the AST."""

    def __init__(self, target: Target, entries: list[ins.Entry]):
        self.t = target
        self.entries = entries
        self.state: dict[int, dict] = {v["id"]: v for v in target.state_variables()}
        self._local: dict[int, dict] = {}
        self._reach: dict[int, list[dict]] = {}
        self.facts: dict[str, Facts] = {e.signature: self._facts(e.node) for e in entries}

        counts: dict[int, int] = {}
        for facts in self.facts.values():
            for role in {r for _, _, r in facts.checks if r is not None}:
                counts[role] = counts.get(role, 0) + 1
        self.roles: dict[int, int] = counts
        self.admin: dict | None = None
        if counts:
            order = list(self.state)
            best = max(counts, key=lambda i: (counts[i], -order.index(i)))
            self.admin = self.state[best]

        in_modifiers: set[int] = set()
        for mod, _ in target.members("ModifierDefinition"):
            for d in self.reach(mod):
                in_modifiers |= {w["var"] for w in self.local(d)["writes"]}
        compound: set[int] = set()
        setters: set[int] = set()
        for fn, _ in target.members("FunctionDefinition"):
            if fn.get("kind") == "constructor" or not fn.get("body"):
                continue
            for w in self.local(fn)["writes"]:
                if w["kind"] == "compound":
                    compound.add(w["var"])
                elif w["kind"] == "from_parameter" and w["direct"]:
                    setters.add(w["var"])
        for e in entries:
            if self.facts[e.signature].checks:
                for d in self.reach(e.node):
                    if d["nodeType"] == "FunctionDefinition":
                        setters |= {w["var"] for w in self.local(d)["writes"] if w["kind"] == "literal" and w["direct"]}
        self.config: set[int] = {v for v in setters if v not in compound and v not in in_modifiers
                                 and self._capturable(self.state[v]) is not None}

        self.totals: list[dict] = [self.state[v] for v in self.state
                                   if any(v in self.local(d)["adds_value"] for d in self._definitions())]
        self.balance_mapping: dict | None = next(
            (self.state[v] for v in self.state
             if any(v in self.local(d)["sender_balances"] for d in self._definitions())), None)

    # ---------------------------------------------------------------- traversal
    def _definitions(self) -> list[dict]:
        return [fn for fn, _ in self.t.members("FunctionDefinition") if fn.get("body")]

    def reach(self, definition: dict) -> list[dict]:
        """`definition` and every function or modifier of the contract it runs, directly or not."""
        cached = self._reach.get(definition["id"])
        if cached is not None:
            return cached
        seen: set[int] = set()
        order: list[dict] = []
        todo = [definition]
        while todo:
            d = todo.pop()
            if d["id"] in seen:
                continue
            seen.add(d["id"])
            order.append(d)
            for n in walk(d):
                ref, dispatch = None, True
                if n["nodeType"] == "ModifierInvocation":
                    ref = n["modifierName"].get("referencedDeclaration")
                elif n["nodeType"] == "Identifier":
                    ref = n.get("referencedDeclaration")
                elif n["nodeType"] == "MemberAccess":
                    # `super.f()` and `Base.f()` run this contract's code; `other.f()` is an external call.
                    inner = n["expression"]
                    if (inner.get("nodeType") == "Identifier" and inner.get("name") == "super") or _type(inner).startswith("type("):
                        ref, dispatch = n.get("referencedDeclaration"), False
                if not isinstance(ref, int) or ref < 0 or ref in seen:
                    continue
                decl = self.t.program.find(ref)
                if decl is None or decl["nodeType"] not in ("FunctionDefinition", "ModifierDefinition") or not decl.get("body"):
                    continue
                todo.append(self.t.resolve(decl) if dispatch else decl)
        self._reach[definition["id"]] = order
        return order

    def _lvalue(self, expr: dict, pointers: dict[int, int]) -> tuple[int, bool, bool] | None:
        """(state variable, written directly, keyed by the caller) for the left side of a write."""
        direct = expr.get("nodeType") == "Identifier"
        by_sender = False
        cur = expr
        while True:
            kind = cur.get("nodeType")
            if kind == "IndexAccess":
                by_sender = by_sender or bool(cur.get("indexExpression") and _is_sender(cur["indexExpression"]))
                cur = cur["baseExpression"]
            elif kind == "IndexRangeAccess":
                cur = cur["baseExpression"]
            elif kind == "MemberAccess":
                cur = cur["expression"]
            else:
                break
        if cur.get("nodeType") != "Identifier":
            return None
        ref = cur.get("referencedDeclaration")
        if ref in self.state:
            return ref, direct, by_sender
        if ref in pointers:
            return pointers[ref], False, False
        return None

    def _role_variable(self, expr: dict) -> int | None:
        expr = _unwrap(expr)
        if expr.get("nodeType") == "Identifier":
            ref = expr.get("referencedDeclaration")
            return ref if ref in self.state and _type(self.state[ref]).startswith("address") else None
        if expr.get("nodeType") == "FunctionCall" and expr["expression"].get("nodeType") == "Identifier":
            getter = self.t.program.find(expr["expression"].get("referencedDeclaration") or -1)
            body = (getter or {}).get("body") or {}
            statements = body.get("statements") or []
            if len(statements) == 1 and statements[0].get("nodeType") == "Return" and statements[0].get("expression"):
                return self._role_variable(statements[0]["expression"])
        return None

    def _refers_to_state(self, expr: dict) -> bool:
        for n in walk(expr):
            if n["nodeType"] == "Identifier" and n.get("referencedDeclaration") in self.state:
                return True
            if n["nodeType"] == "FunctionCall" and n.get("kind") == "functionCall" and not _is_sender(n):
                return True
        return False

    def local(self, d: dict) -> dict:
        """What one function or modifier body does by itself."""
        cached = self._local.get(d["id"])
        if cached is not None:
            return cached
        unit = self.t.program.unit_of(d["id"])
        where = f"modifier {d['name']}" if d["nodeType"] == "ModifierDefinition" else (d.get("name") or d.get("kind"))
        params = {p["id"] for p in d["parameters"]["parameters"]}
        out: dict = {"sends_eth": [], "sends_tokens": [], "pulls_tokens": False, "writes": [], "checks": [],
                     "adds_value": set(), "sender_balances": set()}
        pointers: dict[int, int] = {}
        for n in walk(d):
            if n["nodeType"] == "VariableDeclarationStatement" and n.get("initialValue") and len(n.get("declarations") or []) == 1:
                decl = n["declarations"][0]
                if decl and decl.get("storageLocation") == "storage":
                    base = self._lvalue(n["initialValue"], pointers)
                    if base:
                        pointers[decl["id"]] = base[0]

        def write(expr: dict, kind: str, rhs: dict | None) -> None:
            targets = [c for c in expr.get("components") or [] if c] if expr.get("nodeType") == "TupleExpression" else [expr]
            for one in targets:
                hit = self._lvalue(one, pointers)
                if hit is None:
                    continue
                var, direct, by_sender = hit
                out["writes"].append({"var": var, "kind": kind, "direct": direct})
                has_value = rhs is not None and any(
                    m["nodeType"] == "MemberAccess" and m.get("memberName") == "value"
                    and m["expression"].get("nodeType") == "Identifier" and m["expression"].get("name") == "msg"
                    for m in walk(rhs))
                if kind == "compound" and has_value and direct and _type(self.state[var]).startswith("uint"):
                    out["adds_value"].add(var)
                if kind == "compound" and by_sender and _type(self.state[var]) == "mapping(address => uint256)":
                    out["sender_balances"].add(var)

        for n in walk(d.get("body") or d):
            kind = n["nodeType"]
            if kind == "Assignment":
                rhs = n["rightHandSide"]
                if n.get("operator") != "=":
                    write(n["leftHandSide"], "compound", rhs)
                else:
                    refs = [m.get("referencedDeclaration") for m in walk(rhs) if m["nodeType"] == "Identifier"]
                    own = self._lvalue(n["leftHandSide"], pointers)
                    if own and own[0] in refs:
                        how = "compound"                 # x = x + y is an accumulation, not a setting
                    elif any(r in params for r in refs) and not any(r in self.state for r in refs):
                        how = "from_parameter"
                    elif _unwrap(rhs).get("nodeType") == "Literal":
                        how = "literal"
                    else:
                        how = "other"
                    write(n["leftHandSide"], how, rhs)
            elif kind == "UnaryOperation" and n.get("operator") in ("++", "--", "delete"):
                write(n["subExpression"], "compound" if n["operator"] != "delete" else "other", None)
            elif kind == "FunctionCallOptions" and "value" in (n.get("names") or []):
                out["sends_eth"].append(f"{unit.text(n['expression'])}{{value: ...}}")
            elif kind == "FunctionCall" and n["expression"].get("nodeType") == "MemberAccess":
                member, callee = n["expression"].get("memberName"), n["expression"]["expression"]
                args = n.get("arguments") or []
                ctype = _type(callee)
                if member in ("transfer", "send") and ctype == "address payable":
                    out["sends_eth"].append(f"{unit.text(callee)}.{member}(...)")
                elif member == "sendValue":
                    out["sends_eth"].append(f"{unit.text(callee)}.sendValue(...)")
                elif member in ("transfer", "safeTransfer") and ctype.startswith("contract "):
                    out["sends_tokens"].append(f"{unit.text(callee)}.{member}(...)")
                elif member in ("transferFrom", "safeTransferFrom") and ctype.startswith("contract ") and len(args) >= 2:
                    if ins._is_this(args[0]):
                        out["sends_tokens"].append(f"{unit.text(callee)}.{member}(address(this), ...)")
                    elif ins._is_this(args[1]):
                        out["pulls_tokens"] = True
                elif member in ("push", "pop"):
                    write(callee, "compound", None)
            elif kind == "BinaryOperation" and n.get("operator") in ("==", "!="):
                left, right = n["leftExpression"], n["rightExpression"]
                if _is_sender(left) != _is_sender(right):
                    other = right if _is_sender(left) else left
                    role = self._role_variable(other)
                    if role is not None or self._refers_to_state(other):
                        out["checks"].append((where, unit.text(n), role))
            elif kind == "IndexAccess" and n.get("indexExpression") and _is_sender(n["indexExpression"]) \
                    and _type(n["baseExpression"]) == "mapping(address => bool)":
                out["checks"].append((where, unit.text(n), None))
        self._local[d["id"]] = out
        return out

    def _facts(self, fn: dict) -> Facts:
        facts = Facts()
        for d in self.reach(fn):
            loc = self.local(d)
            facts.sends_eth += loc["sends_eth"]
            facts.sends_tokens += loc["sends_tokens"]
            facts.pulls_tokens = facts.pulls_tokens or loc["pulls_tokens"]
            facts.checks += loc["checks"]
            for w in loc["writes"]:
                if w["var"] not in facts.writes:
                    facts.writes.append(w["var"])
        return facts

    # ---------------------------------------------------------------- classification
    def _capturable(self, var: dict) -> tuple[str, str] | None:
        """(Solidity type, expression) to snapshot a state variable, for the value types the heuristics handle."""
        text, name = _type(var), var["name"]
        if var.get("mutability", "mutable") != "mutable":
            return None
        if text in ("address", "address payable"):
            return "address", name
        if _TYPE_RE.fullmatch(text):
            return text, name
        if text.startswith("contract "):
            return "address", f"address({name})"
        if text.startswith("enum "):
            return "uint256", f"uint256({name})"
        return None

    def classify(self, e: ins.Entry, left_open: dict[str, str]) -> GuardedFunction:
        facts = self.facts[e.signature]
        guarded = e.changes_state and e.signature not in left_open
        if not e.changes_state:
            return GuardedFunction(signature=e.signature, selector=e.selector, cls="view", scope=None, guarded=False,
                                   attestation_gated=False, reason=f"{e.mutability} function: it cannot change state")
        sensitive = [self.state[v]["name"] for v in facts.writes if v in self.config or v in self.roles]
        moves = facts.sends_eth + facts.sends_tokens
        reasons: list[str] = []
        if facts.checks or sensitive:
            cls = "privileged"
            if facts.checks:
                where, text, _ = facts.checks[0]
                text = " ".join(text.split())
                reasons.append(f"checks the caller ({text[:70]}" + (f", in {where})" if where != e.node.get("name") else ")"))
            if sensitive:
                reasons.append("writes " + ("role or configuration variable " if len(sensitive) == 1 else
                                            "role or configuration variables ") + ", ".join(dict.fromkeys(sensitive)))
            if moves:
                reasons.append("also sends value out (" + moves[0][:50] + ")")
        elif moves:
            cls = "outflow"
            what = "ETH" if facts.sends_eth else "tokens"
            reasons.append(f"sends {what} out ({moves[0][:70]})")
        elif e.mutability == "payable" or facts.pulls_tokens:
            cls = "inflow"
            reasons.append("payable: takes ETH in" if e.mutability == "payable" else "pulls tokens into the contract")
        else:
            cls = "state"
            written = [self.state[v]["name"] for v in facts.writes]
            reasons.append("changes state (" + ", ".join(written[:4]) + ") and moves no value" if written
                           else "not view, moves no value")
        reason = "; ".join(reasons)
        if not guarded:
            reason += ". Not guarded: " + left_open[e.signature]
        return GuardedFunction(signature=e.signature, selector=e.selector, cls=cls,
                               scope=SCOPE_OF_CLASS[cls] if guarded else None, guarded=guarded,
                               attestation_gated=guarded and cls == "privileged", reason=reason)

    # ---------------------------------------------------------------- candidate invariants
    def admin_invariant(self, var: dict, source: str) -> Invariant | None:
        """`var` only changes in a call made by the address that held the admin role before the call."""
        if self.admin is None:
            return None
        snap = self._capturable(var)
        if snap is None:
            return None
        typ, expr = snap
        admin = self.admin["name"]
        captures = [Capture(name=f"pre_{var['name']}", type=typ, expression=expr)]
        if var["id"] != self.admin["id"]:
            captures.append(Capture(name=f"pre_{admin}", type="address", expression=admin))
            text = (f"`{var['name']}` only changes in a call made by the address that was `{admin}` before the call.")
        else:
            text = f"`{admin}` only changes in a call made by the previous `{admin}`."
        return Invariant(id=_short_id("admin", var["name"]), description=text,
                         condition=f"{expr} == pre_{var['name']} || msg.sender == pre_{admin}",
                         captures=captures, proposed_by=[source])

    def coverage_invariants(self, source: str) -> list[Invariant]:
        """The ETH balance covers the totals the contract tracks for what it took in."""
        names = [v["name"] for v in self.totals]
        if not names:
            return []
        terms, spent = [], ""
        for name in names:      # written so that no step can overflow or underflow
            terms.append(f"address(this).balance{spent} >= {name}")
            spent += f" - {name}"
        what = f"`{names[0]}`" if len(names) == 1 else "the sum of " + ", ".join(f"`{n}`" for n in names)
        out = [Invariant(id="solvency", condition=" && ".join(terms), proposed_by=[source],
                         description=f"The contract's ETH balance covers {what} (what it tracks as taken in). "
                                     "Pending holds are not added: no hold path is generated.")]
        if len(names) > 1:
            out += [Invariant(id=_short_id("covers", n), condition=f"address(this).balance >= {n}",
                              proposed_by=[source], description=f"The contract's ETH balance covers `{n}`.")
                    for n in names]
        return out


def _short_id(prefix: str, name: str) -> str:
    clean = re.sub(r"[^A-Za-z0-9._-]", "-", name)
    return f"{prefix}.{clean}"[:INVARIANT_ID_MAX]


# ------------------------------------------------------------------ rules proposed by the audit agent
def check_rule(rule: dict) -> list[str]:
    """Problems that make a proposed rule unusable before anything is compiled (empty means none)."""
    problems: list[str] = []
    ident, condition = str(rule.get("id") or ""), str(rule.get("condition") or "")
    if not _ID_RE.fullmatch(ident):
        problems.append(f"id must be lower-case ASCII (letters, digits, . _ -), at most {INVARIANT_ID_MAX} characters")
    captures = rule.get("captures") or []
    if len(captures) > MAX_CAPTURES:
        problems.append(f"at most {MAX_CAPTURES} captured values")
    names: set[str] = set()
    for cap in captures:
        name, typ, expr = str(cap.get("name") or ""), str(cap.get("type") or ""), str(cap.get("expression") or "")
        if not _NAME_RE.fullmatch(name) or name in _RESERVED_NAMES:
            problems.append(f"capture name {name!r} is not a usable identifier")
        if name in names:
            problems.append(f"capture name {name!r} is used twice")
        names.add(name)
        if not _TYPE_RE.fullmatch(typ):
            problems.append(f"capture {name!r}: type {typ!r} is not a Solidity value type (address, bool, uintN, intN, bytesN)")
        problems += [f"capture {name!r}: {p}" for p in _expression_problems(expr)]
    problems += [f"condition: {p}" for p in _expression_problems(condition)]
    text = "\n".join([condition, str(rule.get("description") or "")] + [str(c.get("expression") or "") for c in captures])
    problems += check_agent_solidity(text)
    return problems


def _expression_problems(expr: str) -> list[str]:
    """A proposed expression is pasted into generated code, so it has to stay one expression."""
    if not expr.strip():
        return ["empty expression"]
    if len(expr) > 400:
        return ["longer than 400 characters"]
    if re.search(r"[;{}\"'\\\n\r]|//|/\*", expr):
        return ["only a single expression is allowed (no statements, blocks, strings or comments)"]
    if re.search(r"\b(assembly|delegatecall|selfdestruct|new)\b", expr):
        return ["assembly, delegatecall, selfdestruct and contract creation are not allowed"]
    depth = 0
    for ch in expr:
        depth += ch in "(["
        depth -= ch in ")]"
        if depth < 0:
            return ["unbalanced brackets"]
    return ["unbalanced brackets"] if depth else []


def rule_invariant(rule: dict) -> Invariant:
    source = ["agent"] + ([f"finding:{rule['finding_id']}"] if rule.get("finding_id") else [])
    return Invariant(id=str(rule.get("id") or ""), description=" ".join(str(rule.get("description") or "").split())[:300],
                     condition=str(rule.get("condition") or "").strip(), proposed_by=source,
                     captures=[Capture(name=c["name"], type=c.get("type") or "uint256", expression=c["expression"].strip())
                               for c in rule.get("captures") or []])


# ------------------------------------------------------------------ the generator
@dataclass
class Draft:
    """Everything the lab knows once the control workspace is built and the target is classified."""

    lab: GuardLab
    target: Target
    found: Survey
    analysis: Analysis
    functions: list[GuardedFunction]

    def plan(self, config: dict, invariants: list[Invariant], banner: list[str] | None = None) -> GuardPlan:
        replay = dict(config, attestThreshold=UINT128_MAX, holdThreshold=UINT128_MAX)
        # `_guardInit` reverts on a configuration the guard does not accept, and every test would then
        # fail in its constructor with nothing to say why. Both forms are checked: the one the replay
        # runs and the one the spec hands on.
        problems = config_problems(config, CONFIG_DELAY) + config_problems(replay, CONFIG_DELAY)
        if problems:
            raise LabError("the guard would refuse this configuration: " + "; ".join(dict.fromkeys(problems)))
        return GuardPlan(scopes={f.signature: f.scope for f in self.functions if f.guarded and f.scope},
                         privileged={f.signature for f in self.functions if f.attestation_gated},
                         left_open=dict(self.found.left_open), config=replay, config_delay=CONFIG_DELAY,
                         invariants=invariants, replay=True, banner=banner or [])

    def member_names(self) -> set[str]:
        return {n.get("name") for c in self.target.chain for n in c.get("nodes", []) if n.get("name")}


def _functional(run: ForgeRun) -> list[TestResult]:
    return run.under("test/functional/")


def _newly_broken(before: ForgeRun, after: ForgeRun) -> list[TestResult]:
    """Intended-behaviour tests that passed in `before` and do not pass in `after`."""
    broken = []
    for t in _functional(before):
        if not t.passed:
            continue
        now = after.find(t.path, t.bare)
        if now is None:
            setup = after.setup_failure(t.path)
            broken.append(TestResult(t.path, t.contract, t.name, False,
                                     f"setUp() failed: {setup.reason}" if setup else "did not run",
                                     traced=bool(setup and setup.traced), root_revert=setup.root_revert if setup else None))
        elif not now.passed:
            broken.append(now)
    return broken


def calibrate(draft: Draft, control: ForgeRun) -> tuple[dict, list[Relaxation], ForgeRun, list[dict]]:
    """Loosens the limit an intended-behaviour test trips, a bounded number of times.

    Runs with no invariant compiled in, so a limit and an invariant are never confused. One limit can
    be relaxed: the cap floor is raised to the largest amount a test needed. `attempted` in a cap
    error is what the guard counted (the outflow beyond the account's own inflow of the window,
    added up over the transaction, the block or the window), so the floor ends at the largest
    amount one test took out that way. Every change is recorded with the test that forced it.

    The same-block round trip ban is not calibrated: it arms at the attestation threshold, which is
    off in the replay build, so no test can trip it here.
    """
    lab, errors = draft.lab, draft.lab.errors
    config = dict(DEFAULT_CONFIG)
    relaxations: list[Relaxation] = []
    log: list[dict] = []
    run = ForgeRun(ok=False)
    for round_no in range(MAX_CALIBRATION_ROUNDS + 1):
        lab.write_guarded(draft.plan(config, []), draft.found)
        run = lab.test("guarded", traces=True, match_path="test/functional/*")
        if not run.ok:
            raise LabError(f"the guarded twin did not run the intended-behaviour tests: {run.error}")
        failing = [(t, failing_guard_error(t, errors)) for t in _newly_broken(control, run)]
        log.append({"round": round_no, "config": {k: (wei(v) if k in WEI_FIELDS else v) for k, v in config.items()},
                    "failing": [{"test": t.label, "error": describe(e) if e else t.reason[:200]} for t, e in failing]})
        if round_no == MAX_CALIBRATION_ROUNDS:
            break
        need, forcing = int(config["capFloor"]), None
        for t, e in failing:
            if e and e["name"] in CAP_ERRORS and "attempted" in e["args"] and int(e["args"]["attempted"]) > need:
                need, forcing = int(e["args"]["attempted"]), (t, e)
        if not forcing:
            break
        relaxations.append(Relaxation(field="capFloor", before=wei(config["capFloor"]), after=wei(need),
                                      test=forcing[0].label, error=describe(forcing[1])))
        config["capFloor"] = need
    return config, relaxations, run, log


def validate(draft: Draft, config: dict, candidates: list[Invariant], reference: ForgeRun) -> list[dict]:
    """Keeps a candidate only if the intended-behaviour tests still pass with it compiled in.

    `reference` is the functional run under the calibrated limits with no invariant, so a test a
    limit already breaks is not blamed on a candidate.
    """
    log: list[dict] = []
    pool = [c for c in candidates if c.status == "unvalidated"]
    if not pool:
        return log
    if not [t for t in _functional(reference) if t.passed]:
        for c in pool:
            c.reason = "there is no passing intended-behaviour test to validate it against; it is not compiled in"
        return log
    members = draft.member_names()

    def attempt(batch: list[Invariant]) -> tuple[str | None, dict[str, str]]:
        """(why the batch fails or None, {invariant id: the test it broke}) for one compile and test run."""
        try:
            draft.lab.write_guarded(draft.plan(config, batch), draft.found)
            run = draft.lab.test("guarded", traces=True, match_path="test/functional/*")
        except InstrumentRefused as e:
            return "does not compile: " + e.reason.removeprefix("the guarded twin does not compile: "), {}
        if not run.ok:
            return f"the intended-behaviour tests did not run: {run.error}", {}
        broken = _newly_broken(reference, run)
        if not broken:
            return None, {}
        named: dict[str, str] = {}
        for t in broken:
            err = failing_guard_error(t, draft.lab.errors)
            if err is None or err["name"] != "InvariantViolated":
                first = broken[0]
                more = f" (and {len(broken) - 1} more)" if len(broken) > 1 else ""
                first_err = failing_guard_error(first, draft.lab.errors)
                return (f"breaks the intended-behaviour test {first.label}{more}: "
                        f"{describe(first_err) if first_err else first.reason[:200]}"), {}
            named.setdefault(str(err["args"].get("id")), t.label)
        return "breaks intended-behaviour tests", named

    def reject(c: Invariant, test: str) -> None:
        c.status = "rejected"
        c.reason = f"breaks the intended-behaviour test {test}: InvariantViolated(id={c.id})"

    for c in pool:
        clash = sorted({cap.name for cap in c.captures} & members)
        if clash:
            c.status, c.reason = "rejected", f"capture name `{clash[0]}` is already a name in the contract"
    pool = [c for c in pool if c.status == "unvalidated"]
    # All together first. A test that fails on `InvariantViolated(id)` names the candidate that broke it:
    # that one is rejected and the rest are tried again. Anything less clear is settled one candidate at a time.
    while pool:
        why, named = attempt(pool)
        log.append({"candidates": [c.id for c in pool], "result": why or "ok", "named": named})
        if why is None:
            for c in pool:
                c.status = "validated"
            return log
        guilty = [c for c in pool if c.id in named]
        if not guilty:
            break
        for c in guilty:
            reject(c, named[c.id])
        pool = [c for c in pool if c.status == "unvalidated"]
    kept: list[Invariant] = []
    for c in pool:
        why, named = attempt(kept + [c])
        log.append({"candidates": [k.id for k in kept] + [c.id], "result": why or "ok", "named": named})
        if why is None:
            c.status = "validated"
            kept.append(c)
        elif c.id in named:
            reject(c, named[c.id])
        else:
            c.status, c.reason = "rejected", why
    return log


def _affected_names(finding: Finding) -> set[str]:
    names = set()
    for item in finding.affected:
        text = re.sub(r"\s*\([^()]*:\d+[^()]*\)\s*$", "", item).split("(")[0].strip()
        names.add(text.split(".")[-1].strip())
    return {n for n in names if n}


def candidates_for(draft: Draft, findings: list[Finding], rules: list[dict]) -> tuple[list[Invariant], list[FindingNote]]:
    """The candidate list: heuristics first, then what confirmed findings add, then the agent's rules."""
    an = draft.analysis
    out: dict[str, Invariant] = {}

    def add(inv: Invariant | None) -> Invariant | None:
        if inv is None:
            return None
        known = out.get(inv.id)
        if known is None:
            out[inv.id] = inv
            return inv
        known.proposed_by = list(dict.fromkeys(known.proposed_by + inv.proposed_by))
        return known

    for inv in an.coverage_invariants("heuristic:tracked-total"):
        add(inv)
    for var_id in an.state:
        if var_id in an.roles:
            add(an.admin_invariant(an.state[var_id], "heuristic:role-variable"))
        elif var_id in an.config:
            add(an.admin_invariant(an.state[var_id], "heuristic:configuration-variable"))

    notes: list[FindingNote] = []
    by_name: dict[str, list[ins.Entry]] = {}
    for e in draft.found.entries:
        by_name.setdefault(e.node.get("name") or e.kind, []).append(e)
    for f in findings:
        source = f"finding:{f.id}"
        if f.category in (Category.REENTRANCY, Category.CROSS_FUNCTION):
            text = "No invariant added: the guard's reentrancy lock covers a nested call into any guarded function."
        elif f.category == Category.ACCESS_CONTROL:
            entries = [e for name in _affected_names(f) for e in by_name.get(name, [])]
            written = [an.state[v] for e in entries for v in an.facts[e.signature].writes]
            added = [inv.id for inv in (add(an.admin_invariant(v, source)) for v in written) if inv is not None]
            if not entries:
                text = "No invariant added: the affected function was not found among the contract's entry points."
            elif an.admin is None:
                text = ("No invariant added: the contract compares the caller with no stored address, so "
                        "'only the admin changes it' cannot be written.")
            elif not added:
                text = "No invariant added: the affected function writes no value-type state variable."
            else:
                text = ("Admin-only-change invariant on what the affected function writes: "
                        + ", ".join(dict.fromkeys(added)) + ".")
        elif f.category in (Category.STATE_MANIPULATION, Category.ECONOMIC, Category.BUSINESS_LOGIC, Category.ARITHMETIC):
            added = [inv.id for inv in (add(i) for i in an.coverage_invariants(source)) if inv is not None]
            text = ("Coverage invariant: " + ", ".join(added) + "." if added else
                    "No invariant added: the contract tracks no ETH total the balance could be checked against.")
        elif f.category == Category.DOS:
            text = ("No invariant added: a guard can block or delay a call, it cannot make a failing call succeed. "
                    "A denial of service needs the code fix.")
        else:
            text = f"No invariant follows from the category {f.category.value}."
        notes.append(FindingNote(id=f.id, category=f.category.value, treatment=text))

    for rule in rules:
        inv = rule_invariant(rule)
        problems = check_rule(rule)
        if rule.get("status") == "rejected":
            # It got its answer from the same check when it was proposed; that answer stands.
            problems = problems or [rule.get("reason") or "rejected when it was proposed"]
        if not problems and inv.id in out:
            problems = ["the id is already used by another candidate; the agent can add candidates, not replace them"]
        if problems:
            inv.status, inv.reason = "rejected", "; ".join(problems)
            key = inv.id if inv.id not in out else f"{inv.id} (agent)"
            out[key] = inv
        else:
            out[inv.id] = inv
    return list(out.values()), notes


def _limits(config: dict, relaxations: list[Relaxation], calibrated: bool, n_functional: int,
            why_not: str = "there is no passing intended-behaviour test to calibrate against") -> Limits:
    relaxed = {r.field: r for r in relaxations}
    items = []
    for name in CONFIG_FIELDS:
        how = DEFAULT_HOW[name]
        if name == "capFloor" and name in relaxed:
            last = [r for r in relaxations if r.field == name][-1]
            how = ("calibrated: raised to the largest amount an intended-behaviour test took out beyond what the same "
                   f"account had put in during the same window ({show_wei(config[name])}, forced by {last.test}). In "
                   "the first window after deployment, and in a test that does not move the clock, every cap is this "
                   "floor")
        elif name == "capFloor" and calibrated:
            how += (". No intended-behaviour test took out more than its account had put in during the same window, "
                    "so nothing raised it. With this floor the first window after deployment lets an account take "
                    "back what it deposited in that window and nothing more")
        items.append(Limit(field=name, value=wei(config[name]) if name in WEI_FIELDS else config[name], how=how))
    items.append(Limit(field="configDelay", value=CONFIG_DELAY,
                       how="default: a configuration change waits one day (the guard accepts 1 hour to 30 days)"))
    if not calibrated:
        text = f"Not calibrated: {why_not}. These are the defaults."
    elif relaxations:
        text = (f"Calibrated against {n_functional} intended-behaviour test(s): {len(relaxations)} relaxation(s), each "
                "recorded with the test that forced it.")
    else:
        text = f"Calibrated against {n_functional} intended-behaviour test(s): no limit had to be relaxed."
    return Limits(config=items, relaxations=relaxations, calibration=text)


def _covered_by(finding: Finding | None, functions: list[GuardedFunction]) -> str:
    if finding is not None and finding.category == Category.DOS:
        return ("No layer of the firewall. A guard can block or delay a call; it cannot make a failing call succeed. "
                "This needs the code fix.")
    gated = []
    if finding is not None:
        names = _affected_names(finding)
        gated = [f.signature for f in functions if f.attestation_gated and f.signature.split("(")[0] in names]
    if gated:
        return (f"Layer 3: {', '.join(gated)} is privileged and needs an attestation in production. That layer was "
                "not measured here.")
    return ("Not the on-chain layer. Whether layers 3 to 5 (attestation above the value threshold, hold, monitor "
            "and pause) catch it depends on the amounts and on the screener; they were not measured here.")


def _cap_in_force(t: TestResult | None, config: dict) -> str:
    """For a test a cap stopped: which bound that cap was, read from the guard's own error.

    In a test the contract's first outflow window usually opens before it is funded, and then every
    cap is the floor. A reader has to know that, because on a contract that held more when its
    window opened the cap is a percentage of that, and the same outflow could fit under it.
    """
    caps = [int(g["args"]["cap"]) for g in (t.guard_reverts if t else [])
            if g["name"] in CAP_ERRORS and "cap" in g.get("args", {})]
    if not caps:
        return ""
    floor = int(config["capFloor"])
    if max(caps) <= floor:
        return (f" The cap in force was the floor ({show_wei(floor)}): the percentage of what the contract held when "
                "the test's outflow window opened was no larger. On a contract that holds more when its window opens "
                "the cap is that percentage, and this outflow could fit under it.")
    return (f" The cap in force was {show_wei(max(caps))}, a percentage of what the contract held when the test's "
            "outflow window opened.")


def _measure(draft: Draft, spec: GuardSpec, control: ForgeRun, guarded: ForgeRun, findings: list[Finding],
             config: dict) -> Measurement:
    errors = draft.lab.errors
    build_error = "" if guarded.ok else guarded.error
    linked: set[tuple[str, str]] = set()
    rows: list[ExploitRow] = []
    for f in findings:
        if not f.regression_test or not f.regression_test_name:
            continue
        path, name = f.regression_test, f.regression_test_name
        linked.add((path, name))
        label = f"{path}::{name}"
        if path in draft.lab.dropped:
            rows.append(ExploitRow(finding=f.id, test=label, result="inconclusive",
                                   how="the test file does not compile in the replay workspace: " + draft.lab.dropped[path]))
            continue
        c, g = control.find(path, name), guarded.find(path, name)
        result, how, seen = classify_exploit(c, g, errors, guarded_error=build_error,
                                             setup=guarded.setup_failure(path) if g is None else None)
        if result == "blocked":
            how += _cap_in_force(g, config)
        rows.append(ExploitRow(finding=f.id, test=label, result=result, how=how, guard_errors=seen,
                               without_guard=c.outcome() if c else "did not run",
                               with_guard=g.outcome() if g else "did not run",
                               covered_by=_covered_by(f, spec.functions) if result == "not_blocked" else None))

    functional: list[FunctionalRow] = []
    for t in _functional(control):
        g = guarded.find(t.path, t.bare)
        result, detail = classify_functional(t, g, errors, guarded_error=build_error,
                                             setup=guarded.setup_failure(t.path) if g is None else None)
        functional.append(FunctionalRow(test=t.label, result=result, detail=detail))

    others: list[SecurityRow] = []
    for t in control.under("test/security/"):
        if (t.path, t.bare) in linked:
            continue
        g = guarded.find(t.path, t.bare)
        seen = list(dict.fromkeys(describe(e) for e in g.guard_reverts)) if g else []
        note = "Not the regression test of a confirmed finding, so it is not counted."
        if g is not None and not t.passed and g.passed and seen:
            note += " It fails without the guard and passes with it (guard: " + ", ".join(seen) + ")."
        elif g is not None and t.passed and not g.passed:
            note += " It passes without the guard and fails with it" + (f" (guard: {', '.join(seen)})." if seen else ".")
        others.append(SecurityRow(test=t.label, without_guard=t.outcome(), with_guard=g.outcome() if g else "did not run",
                                  note=note))
    for rel, why in draft.lab.dropped.items():
        if not any(r.test.startswith(rel) for r in rows):
            others.append(SecurityRow(test=rel, without_guard="does not compile against the original", with_guard="not run",
                                      note=f"Left out of the replay: {why}"))

    count = lambda items, key: sum(1 for i in items if i.result == key)
    ex = {"total": len(rows), "blocked": count(rows, "blocked"), "not_blocked": count(rows, "not_blocked"),
          "inconclusive": count(rows, "inconclusive")}
    fn = {"total": len(functional), "passes": count(functional, "passes"),
          "broken_by_guard": count(functional, "broken_by_guard"), "failed_otherwise": count(functional, "failed_otherwise")}
    if ex["total"]:
        summary = f"{ex['blocked']} of {ex['total']} exploit tests are blocked by the on-chain guard alone"
    else:
        summary = "There was no exploit test to replay (the audit confirmed no finding with a regression test)"
    summary += (f"; {fn['passes']} of {fn['total']} intended-behaviour tests still pass." if fn["total"]
                else "; there are no intended-behaviour tests, so nothing was measured about legitimate calls.")
    if ex["inconclusive"]:
        summary += f" {ex['inconclusive']} exploit test(s) could not be classified and are not counted as blocked."

    gated = [f.signature for f in spec.functions if f.attestation_gated]
    caveats = [
        "Only layer 2 was measured. Attestation (layer 3), hold and verdict (layer 4) and the monitor's pause "
        "(layer 5) took no part in the replay."
        + (f" In production {', '.join(gated)} need an attestation on top of what was measured." if gated else ""),
        f"The sample is the audit's own tests ({ex['total']} exploit test(s), {fn['total']} intended-behaviour test(s)) "
        "in a Foundry test EVM. It is not production traffic.",
        "The limits were calibrated on the same intended-behaviour tests the count of broken tests comes from, so "
        "that count is optimistic by construction. It is a floor for false positives, not an estimate.",
        "A blocked exploit test means that test no longer works against this guard configuration. It is not a "
        "statement that the contract is secure, and it says nothing about variants no test was written for.",
        "A test counts as blocked when it passes with a guard revert in its trace, or when it fails because the "
        "guard reverted one of its transactions. The guard error is listed per test so the attribution can be checked.",
        "Foundry tests stay in one block and one timestamp unless they move them, so a whole test is one block and "
        "one outflow window. The first window opens at the contract's first guarded call, which in a test is usually "
        "on a contract that was just deployed and holds nothing: then the window's base is zero and all three caps "
        f"are the floor ({show_wei(config['capFloor'])}). The percentage caps are only exercised by a test that moves "
        "the clock past the window after funding the contract.",
        "Caps count what an account takes out beyond what it put in during the same window. In a test that does not "
        "move the clock every deposit is in the same window as what follows, so taking one's own deposit back is not "
        "counted, and a cap that stops such a test means more than the floor left the contract beyond the caller's "
        "own deposits of that test.",
        "The same-block round trip ban took no part. It arms when an account has added the attestation threshold or "
        "more in one block, and that threshold is off in the replay build. Whether a legitimate flow trips the ban "
        f"at the threshold the spec lists ({show_wei(config['attestThreshold'])}) was not checked.",
    ]
    replay_build = dict(draft.lab.build, attest_threshold="off", hold_threshold="off",
                        privileged_modifier="guarded (not guardedPrivileged)",
                        round_trip_ban="cannot arm: it arms at the attestation threshold, which is off",
                        outflow_window="one per test unless the test moves the clock; the first opens on the "
                                       "contract as deployed, so its caps are the floor",
                        control="the original source under the same compiler and test settings")
    in_force = {k: (show_limit(k, v) if k in WEI_FIELDS else v) for k, v in
                dict(config, attestThreshold=UINT128_MAX, holdThreshold=UINT128_MAX).items()}
    return Measurement(
        summary=summary,
        measured=("The on-chain guard alone (layer 2): reentrancy lock, outflow caps and the validated invariants. "
                  "This is what still protects users when BreachZero is offline. In the replay build the attestation "
                  "and hold thresholds are off and privileged functions carry the plain `guarded` modifier, so no "
                  "attestation, hold or pause takes part, and the same-block round trip ban, which arms at the "
                  "attestation threshold, cannot arm. In a test the caps are the cap floor, on what an account takes "
                  "out beyond what it put in."),
        exploits=ex, functional=fn, exploit_tests=rows, functional_tests=functional, other_security_tests=others,
        limits_in_force=in_force, invariants_in_force=[i.id for i in spec.validated()], replay_build=replay_build,
        caveats=caveats)


def _gas(draft: Draft, spec: GuardSpec) -> Gas | None:
    """Median gas per function, original against guarded, over the calls the functional tests make."""
    lab = draft.lab
    try:
        before, after = lab.gas("control", "test/functional/*"), lab.gas("guarded", "test/functional/*")
    except LabError:
        return None
    if not before or not after:
        return None
    guarded = {f.signature for f in spec.functions if f.guarded}
    rows = [GasRow(function=name, original=int(before[name]["median"]), guarded=int(after[name]["median"]),
                   overhead=int(after[name]["median"]) - int(before[name]["median"]))
            for name in sorted(before) if name in after and name in guarded]
    if not rows:
        return None
    return Gas(note="Median gas per call from forge's gas report, over the calls the intended-behaviour tests make. "
                    "Isolation mode counts each call as its own transaction in both columns. Replay build: no "
                    "attestation is verified. Every test deploys the contract afresh, so the guarded column carries "
                    "first-use costs a running contract pays once per window or per account: the first guarded call "
                    "opens the outflow window, and an account's first inflow creates its record.",
               functions=rows, runtime_size_original=lab.runtime_size("control"),
               runtime_size_guarded=lab.runtime_size("guarded"))


def draft_for(lab: GuardLab, prefer: list[str] | None) -> tuple[Target, Analysis, list[ins.Entry]]:
    target = lab.prepare(prefer)
    entries = target.entries()
    return target, Analysis(target, entries), entries


def generate_guard(*, run_dir: Path, ws: Workspace, run_id: str, mode: str, findings: list[Finding],
                   rules: list[dict] | None = None, prefer: list[str] | None = None) -> GuardSpec:
    """The guard phase of an audit: spec, replay, and the three files under `runs/<id>/guard/`.

    Never raises for a contract it cannot handle: the spec comes back with status `refused` or
    `failed` and the reason. Unexpected errors do propagate; the pipeline turns them into a
    limitation line.
    """
    root = run_dir / "guard"
    spec = GuardSpec(origin=Origin(run_id=run_id, mode=mode, generated_at=utcnow()), notes=list(GENERATOR_NOTES),
                     hold_path=HoldPath(generated=False, note=HOLD_NOTE))
    confirmed = [f for f in findings if f.status in (FindingStatus.CONFIRMED, FindingStatus.RESOLVED)]
    rules = rules or []
    lab = GuardLab(root, ws)
    replay: dict[str, Any] = {"run_id": run_id}

    def finish(status: str, reason: str | None = None) -> GuardSpec:
        spec.status, spec.reason = status, reason
        spec.notes += [n for n in lab.notes if n not in spec.notes]
        root.mkdir(parents=True, exist_ok=True)
        spec.artifacts["spec"] = "guard/guard-spec.json"
        replay["commands"] = [" ".join(c) for c in lab.commands]
        (root / "replay.json").write_text(json.dumps(replay, indent=2, default=str))
        spec.artifacts["replay"] = "guard/replay.json"
        (root / "guard-spec.json").write_text(spec.to_json())
        shutil.rmtree(root / "proposals", ignore_errors=True)     # the agent's scratch lab is not evidence
        lab.tidy()
        return spec

    try:
        target, analysis, entries = draft_for(lab, prefer)
    except InstrumentRefused as e:
        return finish("refused", e.reason)
    except LabError as e:
        return finish("failed", str(e))

    source = target.unit.source
    original = (ws.versions / "v0" / Path(target.unit.path).relative_to("src"))
    digest = hashlib.sha256(original.read_bytes() if original.exists() else source).hexdigest()
    spec.contract = SourceRef(name=target.name, file=target.unit.path, source_sha256=digest)

    # Classification does not need the contract to be instrumentable, so a refused spec still has it.
    try:
        found = ins.survey(target)
        refusal = None
    except InstrumentRefused as e:
        found = Survey(entries=entries, must_guard=[e_ for e_ in entries if e_.changes_state], left_open={}, split={})
        refusal = e.reason
    spec.functions = [analysis.classify(e, found.left_open) for e in entries]
    spec.scopes = list(dict.fromkeys(f.scope for f in spec.functions if f.guarded and f.scope))
    if analysis.balance_mapping is not None:
        spec.hold_path.balance_mapping = analysis.balance_mapping["name"]
    if analysis.admin is None:
        spec.notes.append("No admin role was found: no function compares the caller with a stored address, so no "
                          "'only the admin changes it' invariant could be proposed.")
    else:
        spec.notes.append(f"The admin role is `{analysis.admin['name']}`: the stored address most functions compare "
                          "the caller with.")
    for signature, why in found.left_open.items():
        spec.notes.append(f"{signature} is not guarded: {why}.")
    tokens = list(dict.fromkeys(w for f in analysis.facts.values() for w in f.sends_tokens))
    if tokens or any(f.pulls_tokens for f in analysis.facts.values()):
        spec.notes.append(TOKEN_NOTE.format(where=", ".join(tokens[:3]) or "it pulls tokens in"))

    draft = Draft(lab=lab, target=target, found=found, analysis=analysis, functions=spec.functions)
    spec.invariants, spec.findings = candidates_for(draft, confirmed, rules)
    spec.limits = _limits(DEFAULT_CONFIG, [], False, 0, "the guard was not built")
    if refusal:
        for inv in spec.invariants:
            if inv.status == "unvalidated":
                inv.reason = "not validated: the contract could not be instrumented"
        return finish("refused", refusal)

    try:
        control = lab.test("control", traces=False)
        if not control.ok:
            raise LabError(f"the control run did not produce results: {control.error}")
        passing = [t for t in _functional(control) if t.passed]
        if passing:
            config, relaxations, reference, cal_log = calibrate(draft, control)
        else:
            config, relaxations, cal_log = dict(DEFAULT_CONFIG), [], []
            lab.write_guarded(draft.plan(config, []), found)
            reference = lab.test("guarded", traces=True, match_path="test/functional/*")
        spec.limits = _limits(config, relaxations, bool(passing), len(passing))
        val_log = validate(draft, config, spec.invariants, reference)

        banner = [
            f"GUARDED TWIN of {target.name}, generated by BreachZero (run {run_id}) from guard-spec.json.",
            "REPLAY BUILD: this is the build the audit's tests were replayed against. It measures the on-chain",
            "layer alone, so the attestation and hold thresholds are off, privileged functions carry `guarded`",
            "(production: `guardedPrivileged`) and the roles are placeholder addresses nobody holds. With the",
            "attestation threshold off the same-block round trip ban cannot arm.",
            "The business logic below is unchanged: only an import, a base contract, one modifier per guarded",
            "function (directly after the parameter list, so it is the outermost one), one line in the",
            "constructor and the generated block at the end were added. Do not deploy this file.",
        ]
        twin = lab.write_guarded(draft.plan(config, spec.validated(), banner), found)
        spec.notes += twin.notes
        guarded = lab.test("guarded", traces=True)
        spec.measurement = _measure(draft, spec, control, guarded, confirmed, config)
        spec.measurement.gas = _gas(draft, spec)
        size = lab.runtime_size("guarded")
        if size and size > 24_576:
            spec.notes.append(f"The guarded twin is {size} bytes of runtime code, above the 24,576 byte limit of "
                              "EIP-170: it runs in the test EVM but could not be deployed as it is.")
    except InstrumentRefused as e:
        return finish("refused", e.reason)
    except LabError as e:
        return finish("failed", str(e))

    name = f"Guarded{target.name}.sol"
    (root / name).write_text(twin.source)
    spec.artifacts.update({"guarded_source": f"guard/{name}", "workspace": "guard/workspace"})
    replay.update({
        "contract": spec.contract.model_dump(), "build": lab.build, "calibration": cal_log, "validation": val_log,
        "guarded": {s: c for s, c in twin.guarded.items()}, "split": twin.split, "constructor": twin.constructor,
        "dropped_tests": lab.dropped,
        "control": [{"test": t.label, "passed": t.passed, "reason": t.reason} for t in control.tests],
        "with_guard": [{"test": t.label, "passed": t.passed, "reason": t.reason,
                        "ended_on": describe(e) if (e := root_guard_error(t, lab.errors)) else None,
                        "guard_reverts": [{"error": describe(g), "stage": g.get("stage")} for g in t.guard_reverts]}
                       for t in guarded.tests],
        "setup_failures": [{"suite": f"{p}:{c}", "reason": t.reason} for (p, c), t in guarded.setups.items()],
    })
    return finish("generated")


# ------------------------------------------------------------------ the audit agent's tool
def discard_scratch(run_dir: Path) -> None:
    """Removes the lab the proposal checks ran in. It is working space, not evidence."""
    shutil.rmtree(run_dir / "guard" / "proposals", ignore_errors=True)
    try:
        (run_dir / "guard").rmdir()          # only when nothing else is in it
    except OSError:
        pass


class ProposalDesk:
    """Checks a rule the audit agent proposes while the audit is still running.

    The check is the one every candidate gets later (it must compile and must not break the
    intended-behaviour tests), against a twin with the limits off so that only the rule is tested.
    The final status is decided again in the guard phase, next to the heuristic candidates.
    """

    def __init__(self, run_dir: Path, ws: Workspace):
        self.lab = GuardLab(run_dir / "guard" / "proposals", ws)
        self.draft: Draft | None = None
        self.reference: ForgeRun | None = None
        self.unavailable: str | None = None

    def _open(self) -> None:
        if self.draft is not None or self.unavailable is not None:
            return
        try:
            target, analysis, entries = draft_for(self.lab, None)
            found = ins.survey(target)
            functions = [analysis.classify(e, found.left_open) for e in entries]
            self.draft = Draft(self.lab, target, found, analysis, functions)
            self.lab.write_guarded(self.draft.plan(LIMITS_OFF, []), found)
            self.reference = self.lab.test("guarded", traces=True, match_path="test/functional/*")
            if not self.reference.ok:
                raise LabError(self.reference.error)
        except (InstrumentRefused, LabError) as e:
            self.draft = None
            self.unavailable = getattr(e, "reason", None) or str(e)

    def check(self, inv: Invariant) -> tuple[str, str]:
        """("candidate" | "rejected" | "unchecked", reason)."""
        self._open()
        if self.draft is None or self.reference is None:
            return "unchecked", f"could not be checked now ({self.unavailable}); it is recorded as proposed"
        heuristic, _ = candidates_for(self.draft, [], [])
        if inv.id in {c.id for c in heuristic}:
            return "rejected", "the id is already used by a heuristic candidate; the agent can add candidates, not replace them"
        probe = inv.model_copy(deep=True)
        validate(self.draft, LIMITS_OFF, [probe], self.reference)
        if probe.status == "rejected":
            return "rejected", probe.reason or "rejected"
        if probe.status != "validated":
            return "unchecked", probe.reason or "there is no intended-behaviour test to check it against"
        return "candidate", "compiles and the intended-behaviour tests still pass with it"


def propose_rule(eng, rule: dict) -> dict:
    """Handler of the audit agent's `propose_guard_rule` tool. The agent can only add candidates."""
    rule = dict(rule)
    known = {r["id"] for r in eng.guard_proposals}
    problems = check_rule(rule)
    if not problems and rule["id"] in known:
        problems = [f"a rule with the id {rule['id']!r} was already proposed"]
    if problems:
        rule.update(status="rejected", reason="; ".join(problems), static=True)
    else:
        if eng.guard_desk is None:
            eng.guard_desk = ProposalDesk(eng.ws.run_dir, eng.ws)
        status, reason = eng.guard_desk.check(rule_invariant(rule))
        rule.update(status=status, reason=reason, static=False)
    eng.guard_proposals.append(rule)
    out = {"id": rule.get("id"), "status": rule["status"], "reason": rule["reason"]}
    if rule["status"] == "candidate":
        out["note"] = ("Recorded as a candidate. The guard is generated after the audit, where every candidate is "
                       "validated again; you cannot mark a rule validated, change limits or remove other candidates.")
    elif rule["status"] == "rejected":
        out["note"] = "Recorded in the guard spec as rejected with this reason. You may propose a corrected rule under a new id."
    return out
