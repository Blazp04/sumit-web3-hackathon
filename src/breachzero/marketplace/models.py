"""Shared types of the community-audit marketplace: statuses, roles, and the JSON shapes
exchanged with the `bzprove` CLI.

The wire models (`ProofRequest` and friends) mirror `zk/lib/src/request.rs` field for field.
They are strict (`extra="forbid"`), like the Rust side (`deny_unknown_fields`), so a request this
backend builds is exactly a request the prover accepts.
"""

from __future__ import annotations

import re
from enum import Enum
from typing import Annotated, Any

from pydantic import AfterValidator, BaseModel, ConfigDict, Field
from pydantic.alias_generators import to_camel

ZERO_ADDRESS = "0x" + "00" * 20
MAX_INVARIANTS = 64
MAX_TRANSACTIONS = 64
MAX_TIER = 4
TIER_NAMES = ["informational", "low", "medium", "high", "critical"]
LOCAL_CHAIN_ID = 31337

_HEX = re.compile(r"^0x(?:[0-9a-fA-F]{2})*$")


def _hex_of(length: int | None):
    def check(v: str) -> str:
        if not isinstance(v, str) or not _HEX.match(v) or (length is not None and len(v) != 2 + 2 * length):
            raise ValueError(f"expected 0x-prefixed hex of {length} bytes" if length else "expected 0x-prefixed hex")
        return v.lower()
    return check


def _uint(v: str | int) -> str:
    """256-bit unsigned integers travel as decimal strings (JSON numbers lose precision)."""
    try:
        n = int(v, 16) if isinstance(v, str) and v.lower().startswith("0x") else int(v)
    except (TypeError, ValueError) as e:
        raise ValueError("expected an unsigned integer") from e
    if not 0 <= n < 2 ** 256:
        raise ValueError("integer out of the uint256 range")
    return str(n)


Address = Annotated[str, AfterValidator(_hex_of(20))]
Bytes32 = Annotated[str, AfterValidator(_hex_of(32))]
Bytes4 = Annotated[str, AfterValidator(_hex_of(4))]
HexBytes = Annotated[str, AfterValidator(_hex_of(None))]
Uint256 = Annotated[str, AfterValidator(_uint)]


# ----------------------------------------------------------------------------- statuses
class ZkStatus(str, Enum):
    """Where a finding stands in the ZK workflow. Set only from tool results, never from model text.

    MOCK_VERIFIED and PROOF_VERIFIED are deliberately separate terminal states: a mock artifact is
    an integrity check for local integration and proves nothing.
    """

    NOT_STARTED = "NOT_STARTED"
    SCENARIO_PREPARED = "SCENARIO_PREPARED"
    EXECUTION_PASSED = "EXECUTION_PASSED"
    EXECUTION_REJECTED = "EXECUTION_REJECTED"
    PROVING = "PROVING"
    PROOF_GENERATED = "PROOF_GENERATED"
    PROOF_VERIFIED = "PROOF_VERIFIED"
    PROOF_FAILED = "PROOF_FAILED"
    MOCK_VERIFIED = "MOCK_VERIFIED"
    REQUIRES_HUMAN_REVIEW = "REQUIRES_HUMAN_REVIEW"


class ProofEligibility(str, Enum):
    REGISTERED_INVARIANT = "registered_invariant"      # demonstrable through an invariant of the pact
    NEEDS_NEW_INVARIANT = "needs_new_invariant"        # would need an invariant the project has not approved
    NOT_REPRESENTABLE = "not_representable"            # outside the current proof model
    HUMAN_REVIEW = "human_review"


class FindingTrack(str, Enum):
    ZK = "zk"                 # proven through a registered invariant
    ATTESTED = "attested"     # operator-attested, no ZK statement


class FixStatus(str, Enum):
    """A fix moves forward one step at a time, and only people move it past LOCALLY_TESTED."""

    NONE = "none"
    PROPOSED = "proposed"                              # written by the remediation agent, untested
    LOCALLY_TESTED = "locally_tested"                  # tests pass and the original scenario no longer works
    CONTROLLER_APPROVED = "controller_approved"        # the project controller accepted the patch
    DEPLOYED = "deployed"                              # the controller reports it deployed
    VERIFIED_ACROSS_DEPLOYMENTS = "verified_across_deployments"  # bytecode checked on every registered deployment
    REJECTED = "rejected"


FIX_ORDER = [FixStatus.NONE, FixStatus.PROPOSED, FixStatus.LOCALLY_TESTED, FixStatus.CONTROLLER_APPROVED,
             FixStatus.DEPLOYED, FixStatus.VERIFIED_ACROSS_DEPLOYMENTS]


class DisclosurePhase(str, Enum):
    FUNDING = "FUNDING"
    FUNDED = "FUNDED"                                  # goal reached, audit not started yet
    AUDIT_IN_PROGRESS = "AUDIT_IN_PROGRESS"
    REPORT_COMMITTED = "REPORT_COMMITTED"
    ACKNOWLEDGED = "ACKNOWLEDGED"
    REMEDIATION = "REMEDIATION"
    DISCLOSURE_READY = "DISCLOSURE_READY"
    DISCLOSED = "DISCLOSED"
    SETTLED = "SETTLED"
    FAILED = "FAILED"


class Role(str, Enum):
    REQUESTER = "requester"
    DONOR = "donor"
    SPONSOR = "sponsor"
    CONTROLLER = "controller"
    OPERATOR = "operator"
    ARBITER = "arbiter"


class ChainPhase(int, Enum):
    """`AuditEscrow.Phase`, in contract order."""

    NONE = 0
    OPEN = 1
    FUNDED = 2
    AUDITING = 3
    DELIVERED = 4
    ACKNOWLEDGED = 5
    DISCLOSED = 6
    SETTLED = 7
    FAILED = 8


# ----------------------------------------------------------------------------- bzprove wire models
class Wire(BaseModel):
    model_config = ConfigDict(alias_generator=to_camel, populate_by_name=True, extra="forbid")

    def wire(self) -> dict:
        return self.model_dump(by_alias=True, exclude_none=True)


class InvariantSpec(Wire):
    selector: Bytes4
    tier: int = Field(ge=0, le=MAX_TIER)
    name: str | None = None


class SetupInput(Wire):
    initcode: HexBytes
    value: Uint256 = "0"


class InvariantInput(Wire):
    specs: list[InvariantSpec] = Field(min_length=1, max_length=MAX_INVARIANTS)
    id: int = Field(ge=0)


class BlockEnvironment(Wire):
    evm_chain_id: int = Field(ge=0)
    number: int = Field(ge=0)
    timestamp: int = Field(ge=0)
    gas_limit: int = Field(gt=0)
    coinbase: Address = ZERO_ADDRESS
    prevrandao: Bytes32


class Limits(Wire):
    tx_gas_limit: int = Field(gt=0)
    max_transactions: int = Field(ge=1, le=MAX_TRANSACTIONS)


class ScenarioTx(Wire):
    to: Address | None = None        # None: contract creation
    value: Uint256 = "0"
    data: HexBytes = "0x"

    def wire(self) -> dict:
        d = self.model_dump(by_alias=True)
        if d["to"] is None:
            d.pop("to")
        return d


class ScenarioInput(Wire):
    transactions: list[ScenarioTx] = Field(max_length=MAX_TRANSACTIONS)
    salt: Bytes32 | None = None

    def wire(self) -> dict:
        d: dict[str, Any] = {"transactions": [t.wire() for t in self.transactions]}
        if self.salt:
            d["salt"] = self.salt
        return d


class ProofRequest(Wire):
    schema_version: int = 1
    request_id: Uint256
    chain_id: int
    escrow: Address
    claimant: Address
    setup: SetupInput
    invariant: InvariantInput
    attacker_budget: Uint256
    block_environment: BlockEnvironment
    limits: Limits
    scenario: ScenarioInput | None = None

    def wire(self) -> dict:
        d = self.model_dump(by_alias=True, exclude_none=True, exclude={"scenario"})
        if self.scenario is not None:
            d["scenario"] = self.scenario.wire()
        return d

    def statement(self) -> "ProofRequest":
        """The public part only: everything except the private witness."""
        return self.model_copy(update={"scenario": None})


class PublicValues(BaseModel):
    """Decoded `ProofTypes.PublicValues` (what a proof commits to)."""

    chain_id: int
    escrow: Address
    request_id: int
    target_code_hash: Bytes32
    setup_hash: Bytes32
    invariants_hash: Bytes32
    invariant_id: int
    claimant: Address
    exploit_commitment: Bytes32
