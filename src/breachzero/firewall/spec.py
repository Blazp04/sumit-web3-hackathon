"""The guard spec: what an audit hands to the on-chain firewall, and what the replay measured.

An audit already knows which functions move assets, which ones are administrative and which
properties its exploits broke. The spec writes that down in one small JSON document an auditor can
review by eye: the class and scope of every function, the limits of the guard and how each was
chosen, the invariants with the reason they were kept or dropped, and the measurement: the audit's
own exploit tests replayed against the still-vulnerable contract with the guard switched on.

Nothing in here claims the contract is secure. `validated` means "compiles and did not break the
intended-behaviour tests", and `blocked` means "this exploit test no longer works with the on-chain
guard on". Both are statements about the tests that exist, not about the contract as a whole.

Version 2 of the spec is written for guard v2 (`guardVersion()` "2"). What a reader of version 1
has to know: the rows of `limits.config` are the fields of the v2 `GuardConfig` (`cancelMemory` is
gone, `capCeiling` is new), and `capFloor` is calibrated to something else. In v2 a cap counts what
an account takes out beyond what it put in during the same outflow window, and a contract deployed
in a test usually opens its first window before it is funded, so unless the test moves the clock
every cap in the replay is the floor.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import AliasChoices, BaseModel, ConfigDict, Field, model_serializer

SPEC_VERSION = 2

# An invariant id is reported on-chain as `InvariantViolated(bytes32 id)`: short ASCII, at most 31
# bytes so that it is a valid Solidity string literal for a bytes32.
INVARIANT_ID_MAX = 31

FunctionClass = Literal["outflow", "inflow", "privileged", "state", "view"]
InvariantStatus = Literal["validated", "rejected", "unvalidated"]
ExploitResult = Literal["blocked", "not_blocked", "inconclusive"]
FunctionalResult = Literal["passes", "broken_by_guard", "failed_otherwise"]

# Scope of each class. A scope is what the guardian can pause on its own.
SCOPE_OF_CLASS: dict[str, str] = {
    "outflow": "withdrawals",
    "inflow": "deposits",
    "privileged": "admin",
    "state": "operations",
}

# Field order of `IBreachZeroGuard.GuardConfig` (guard v2). The generated code and the JSON keep this
# order; a test compares it with the compiled interface, so it cannot drift from the contract.
CONFIG_FIELDS: tuple[str, ...] = (
    "enabled", "banSameBlockRoundTrip", "txCapBps", "blockCapBps", "windowCapBps", "windowSeconds",
    "holdDelay", "forcedHoldDelay", "maxPauseDuration", "pauseCooldown",
    "attestThreshold", "holdThreshold", "capFloor", "capCeiling",
)
# Amounts in wei do not fit a JSON number that JavaScript can read back, so they travel as strings.
WEI_FIELDS: frozenset[str] = frozenset({"attestThreshold", "holdThreshold", "capFloor", "capCeiling"})
UINT128_MAX = 2 ** 128 - 1
# The guard's own bounds on `configDelay` (`_MIN_CONFIG_DELAY`, `_MAX_CONFIG_DELAY`).
CONFIG_DELAY_MIN, CONFIG_DELAY_MAX = 3_600, 30 * 86_400


class SourceRef(BaseModel):
    name: str
    file: str = Field(description="Path inside the audit workspace, e.g. src/Vault.sol")
    source_sha256: str = Field(description="SHA-256 of that file as it was audited")
    version: str = Field("v0", description="Version of the run the spec was generated from and measured against")


class Origin(BaseModel):
    run_id: str
    mode: str = Field(description="ai | scripted | tools")
    generated_at: str


class GuardedFunction(BaseModel):
    """One externally callable function of the contract and how the guard treats it."""

    model_config = ConfigDict(populate_by_name=True)

    signature: str
    selector: str | None = Field(None, description="0x-prefixed; none for receive and fallback")
    cls: FunctionClass = Field(validation_alias=AliasChoices("class", "cls"))
    scope: str | None = Field(None, description="Pause scope; none when the function is not guarded")
    guarded: bool
    attestation_gated: bool = Field(description="In production the function always needs an attestation (layer 3)")
    reason: str = Field(description="One line: why it got this class")

    @model_serializer(mode="wrap")
    def _class_key(self, handler) -> dict[str, Any]:
        # `class` is the word every reader expects and it is not a legal Python attribute name.
        data = handler(self)
        return {("class" if k == "cls" else k): v for k, v in data.items()}


class Limit(BaseModel):
    field: str = Field(description="A field of GuardConfig, or configDelay")
    value: bool | int | str = Field(description="Wei amounts are decimal strings")
    how: str = Field(description="How the value was chosen")


class Relaxation(BaseModel):
    """A limit the calibration loosened because an intended-behaviour test tripped it."""

    field: str
    before: bool | int | str
    after: bool | int | str
    test: str = Field(description="The intended-behaviour test that forced it")
    error: str = Field(description="The guard error that test failed with")


class Limits(BaseModel):
    config: list[Limit] = Field(default_factory=list)
    relaxations: list[Relaxation] = Field(default_factory=list)
    calibration: str = Field("", description="What the calibration did, in one or two sentences")

    def value(self, field: str) -> bool | int:
        """The value of one GuardConfig field as Python (wei strings back to int)."""
        for item in self.config:
            if item.field == field:
                return int(item.value) if isinstance(item.value, str) else item.value
        raise KeyError(field)

    def values(self) -> dict[str, bool | int]:
        return {f: self.value(f) for f in CONFIG_FIELDS}


class Capture(BaseModel):
    """A value read before the call and handed to the invariants after it."""

    name: str
    type: str = Field(description="Solidity value type, e.g. address or uint256")
    expression: str


class Invariant(BaseModel):
    id: str = Field(description="Short ASCII; what InvariantViolated(id) reports on-chain")
    description: str
    condition: str = Field(description="Solidity boolean over the state after the call; the call reverts when it is false")
    captures: list[Capture] = Field(default_factory=list, description="What it needs captured before the call")
    proposed_by: list[str] = Field(default_factory=list, description="heuristic:<rule>, finding:<id> or agent")
    status: InvariantStatus = "unvalidated"
    reason: str | None = Field(None, description="Why it was rejected or left unvalidated")


class FindingNote(BaseModel):
    """How one confirmed finding fed the spec."""

    id: str
    category: str
    treatment: str


class HoldPath(BaseModel):
    generated: bool = False
    note: str = ""
    balance_mapping: str | None = Field(None, description="The per-account balance mapping a hold path would debit, if one is obvious")


class ExploitRow(BaseModel):
    finding: str | None = None
    test: str
    result: ExploitResult
    how: str = Field(description="What happened with the guard on")
    guard_errors: list[str] = Field(default_factory=list, description="The guard errors that reverted in this test")
    without_guard: str = ""
    with_guard: str = ""
    covered_by: str | None = Field(None, description="For an exploit the on-chain layer does not block: which layer would, if any")


class FunctionalRow(BaseModel):
    test: str
    result: FunctionalResult
    detail: str | None = None


class SecurityRow(BaseModel):
    """A security test that is not the regression test of a confirmed finding. Listed, not counted."""

    test: str
    without_guard: str
    with_guard: str
    note: str = ""


class GasRow(BaseModel):
    function: str
    original: int
    guarded: int
    overhead: int


class Gas(BaseModel):
    note: str
    functions: list[GasRow] = Field(default_factory=list)
    runtime_size_original: int | None = None
    runtime_size_guarded: int | None = None


class Measurement(BaseModel):
    """The replay: exploit tests and intended-behaviour tests against the guarded, still-vulnerable contract."""

    summary: str = Field(description="The result as one sentence")
    measured: str = Field(description="What the replay measures and what it leaves out")
    exploits: dict[str, int] = Field(default_factory=dict, description="total, blocked, not_blocked, inconclusive")
    functional: dict[str, int] = Field(default_factory=dict, description="total, passes, broken_by_guard, failed_otherwise")
    exploit_tests: list[ExploitRow] = Field(default_factory=list)
    functional_tests: list[FunctionalRow] = Field(default_factory=list)
    other_security_tests: list[SecurityRow] = Field(default_factory=list)
    limits_in_force: dict[str, bool | int | str] = Field(default_factory=dict)
    invariants_in_force: list[str] = Field(default_factory=list)
    replay_build: dict[str, Any] = Field(default_factory=dict)
    gas: Gas | None = None
    caveats: list[str] = Field(default_factory=list)


class GuardSpec(BaseModel):
    version: int = SPEC_VERSION
    # generated: spec and measurement are complete. refused: the contract could not be instrumented
    # safely; the classification is still there, nothing was measured. failed: the phase broke.
    status: Literal["generated", "refused", "failed"] = "generated"
    reason: str | None = None
    contract: SourceRef | None = None
    origin: Origin
    functions: list[GuardedFunction] = Field(default_factory=list)
    scopes: list[str] = Field(default_factory=list)
    limits: Limits = Field(default_factory=Limits)
    invariants: list[Invariant] = Field(default_factory=list)
    findings: list[FindingNote] = Field(default_factory=list)
    hold_path: HoldPath = Field(default_factory=HoldPath)
    notes: list[str] = Field(default_factory=list)
    measurement: Measurement | None = None
    artifacts: dict[str, str] = Field(default_factory=dict, description="Files under the run directory")

    # ------------------------------------------------------------------ JSON form
    def to_json(self) -> str:
        return self.model_dump_json(indent=2)

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")

    @classmethod
    def from_json(cls, text: str) -> "GuardSpec":
        return cls.model_validate_json(text)

    # ------------------------------------------------------------------ views
    def validated(self) -> list[Invariant]:
        return [i for i in self.invariants if i.status == "validated"]

    def function(self, signature: str) -> GuardedFunction:
        for f in self.functions:
            if f.signature == signature:
                return f
        raise KeyError(signature)


def wei(value: int) -> str:
    return str(int(value))


def show_limit(field: str, value: bool | int | str) -> str:
    """A wei limit for a reader. A ceiling of zero is no ceiling, not a cap of nothing."""
    if field == "capCeiling" and int(value) == 0:
        return "none"
    return show_wei(value)


def config_problems(config: dict[str, bool | int], config_delay: int) -> list[str]:
    """Why guard v2 would refuse this configuration at `_guardInit`, in the contract's own order.

    The same rules as `BreachZeroGuard._validate`, so that a configuration the guard would revert
    on (`ConfigInvalid`) is caught with its reason before anything is compiled. Empty means none.
    """
    capped = bool(config["txCapBps"] or config["blockCapBps"] or config["windowCapBps"])
    rules = [
        ("configDelay", CONFIG_DELAY_MIN <= int(config_delay) <= CONFIG_DELAY_MAX, "between 1 hour and 30 days"),
        *((name, int(config[name]) <= 10_000, "at most 10000") for name in ("txCapBps", "blockCapBps", "windowCapBps")),
        ("windowSeconds", int(config["windowSeconds"]) <= 30 * 86_400 and (not capped or int(config["windowSeconds"]) > 0),
         "at most 30 days, and not zero while any cap is on"),
        ("capFloor", not capped or int(config["capFloor"]) > 0, "not zero while any cap is on"),
        ("capCeiling", int(config["capCeiling"]) == 0 or int(config["capCeiling"]) >= int(config["capFloor"]),
         "zero for none, otherwise at least capFloor"),
        ("attestThreshold", int(config["attestThreshold"]) > 0, "not zero; off is the largest uint128"),
        ("holdThreshold", int(config["holdThreshold"]) >= int(config["attestThreshold"]), "at least attestThreshold"),
        ("holdDelay", 1 <= int(config["holdDelay"]) <= 7 * 86_400, "1 second to 7 days"),
        ("forcedHoldDelay", int(config["holdDelay"]) <= int(config["forcedHoldDelay"]) <= 30 * 86_400,
         "holdDelay to 30 days"),
        ("maxPauseDuration", int(config["maxPauseDuration"]) <= 7 * 86_400, "at most 7 days"),
        ("pauseCooldown", int(config["pauseCooldown"]) >= int(config["maxPauseDuration"]), "at least maxPauseDuration"),
    ]
    return [f"{name} must be {rule}" for name, ok, rule in rules if not ok]


def show_wei(value: int | str) -> str:
    """A wei amount for a reader: `4 ETH`, `0.4 ETH`, or `off` for the largest uint128."""
    n = int(value)
    if n >= UINT128_MAX:
        return "off"
    if n == 0:
        return "0"
    whole, frac = divmod(n, 10 ** 18)
    if frac == 0:
        return f"{whole} ETH"
    text = f"{n / 10 ** 18:.6f}".rstrip("0").rstrip(".")
    return f"{text} ETH" if float(text) else f"{n} wei"
