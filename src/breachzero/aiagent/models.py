"""Structured inputs and outputs of the finding agent.

Every hand-off between a model and the workflow is one of these schemas. A model never returns
free text that the workflow has to interpret: it either produces a value that validates here, or
the stage fails and the finding goes to human review.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field, model_validator

from breachzero.marketplace.models import FindingTrack, FixStatus, ProofEligibility, ZkStatus
from breachzero.marketplace.scenario import ScenarioPlan
from breachzero.models import Finding, utcnow

STAGES = ["repository_understanding", "finding_analysis", "invariant_mapping", "scenario_preparation",
          "scenario_validation", "zk_execution", "zk_proving", "proof_verification", "remediation", "report"]


class FindingInput(BaseModel):
    """A finding as it enters the agent: from the audit pipeline, an operator, or a fixture."""

    id: str
    title: str
    severity: str = "medium"
    category: str = "other"
    affected: list[str] = Field(default_factory=list, description="Contract.function locations")
    description: str = ""
    impact: str = ""
    exploit_scenario: str = ""
    recommendation: str = ""
    evidence: list[str] = Field(default_factory=list)
    source: str = "operator"                       # pipeline:<run id> | operator | fixture:<id>
    # Reproduction steps already recorded with the finding, in the structured scenario format.
    recorded_steps: ScenarioPlan | None = None

    @classmethod
    def from_finding(cls, f: Finding, source: str) -> "FindingInput":
        return cls(id=f.id, title=f.title, severity=f.severity.value, category=f.category.value, affected=f.affected,
                   description=f.description, impact=f.impact, exploit_scenario=f.exploit_scenario,
                   recommendation=f.recommendation,
                   evidence=[e.output_excerpt or e.description for e in f.evidence][:6], source=source)


class FindingAnalysis(BaseModel):
    title: str
    description: str
    root_cause: str
    affected_contracts: list[str]
    affected_functions: list[str]
    evidence: list[str] = Field(default_factory=list)
    recommended_invariant_id: int | None = Field(
        None, description="Index of the registered invariant this finding violates, or null if none fits")
    proof_eligible: bool = Field(description="True only if a registered invariant can demonstrate the finding")
    confidence: float = Field(ge=0, le=1)
    reasoning_summary: str

    @model_validator(mode="after")
    def _consistent(self):
        if self.proof_eligible and self.recommended_invariant_id is None:
            raise ValueError("proof_eligible is true but no registered invariant is named")
        return self


class InvariantMapping(BaseModel):
    """Which registered invariant, if any, demonstrates the finding."""

    eligibility: ProofEligibility
    invariant_id: int | None = Field(None, description="Registered invariant index; required for "
                                     "registered_invariant, null otherwise")
    justification: str
    # Free-text only. A missing invariant is described for the project to consider; it is never
    # registered by the agent.
    suggested_invariant: str | None = Field(None, description="For needs_new_invariant: the property, in plain "
                                            "words, that the project would have to approve")

    @model_validator(mode="after")
    def _consistent(self):
        if self.eligibility == ProofEligibility.REGISTERED_INVARIANT and self.invariant_id is None:
            raise ValueError("registered_invariant needs an invariant_id")
        if self.eligibility != ProofEligibility.REGISTERED_INVARIANT:
            self.invariant_id = None
        return self


class PatchFile(BaseModel):
    path: str = Field(description="Existing source file to replace, e.g. src/Vault.sol")
    content: str = Field(description="Full new Solidity source of the file")


class RemediationProposal(BaseModel):
    summary: str
    root_cause: str
    affected_functions: list[str]
    files: list[PatchFile] = Field(min_length=1, max_length=6)
    notes: str = Field("", description="Trade-offs, interface changes, anything a reviewer must know")


class RegressionTest(BaseModel):
    path: str = Field(description="New Foundry test file under test/security/, e.g. test/security/Rebate.t.sol")
    test_name: str = Field(description="Test function name without parentheses")
    content: str = Field(description="Full Solidity source. The test must assert the SAFE behaviour, so it "
                         "fails on the vulnerable version and passes on the fixed one")
    description: str = ""


class RemediationReport(BaseModel):
    status: FixStatus = FixStatus.NONE
    summary: str = ""
    root_cause: str = ""
    affected_functions: list[str] = Field(default_factory=list)
    notes: str = ""
    files: list[str] = Field(default_factory=list)
    diff: list[dict] = Field(default_factory=list)           # per-file unified diff
    build_ok: bool | None = None
    existing_tests: dict | None = None                       # {passed, total, failing}
    regression_test: dict | None = None                      # {path, test_name, fails_on_original, passes_on_fixed}
    scenario_recheck: dict | None = None                     # the original scenario against the fixed build
    new_target_code_hash: str | None = None
    problems: list[str] = Field(default_factory=list)
    model: str | None = None
    provider: str | None = None


class StageRecord(BaseModel):
    name: str
    status: str = "pending"            # pending | running | done | skipped | failed
    detail: str = ""
    mode: str = ""                     # tools | structured | recorded_steps | deterministic
    provider: str | None = None
    model: str | None = None
    started_at: str | None = None
    finished_at: str | None = None


class AgentState(BaseModel):
    """Progress and results of one finding. Private to the project controller and operators."""

    run_id: str
    finding_id: str
    status: str = "running"            # running | finished | failed
    stage: str = STAGES[0]
    stages: list[StageRecord] = Field(default_factory=lambda: [StageRecord(name=s) for s in STAGES])
    analysis: FindingAnalysis | None = None
    mapping: InvariantMapping | None = None
    track: FindingTrack | None = None
    invariant: dict | None = None      # {id, name, selector, tier, tier_name} read from the pact
    scenario: dict | None = None       # shape only: steps, attempts. The encoded scenario is stored separately
    validation: dict | None = None
    zk_status: ZkStatus = ZkStatus.NOT_STARTED
    zk: dict | None = None             # ZkOutcome.public_view()
    remediation: RemediationReport = Field(default_factory=RemediationReport)
    report: dict | None = None
    human_review: list[str] = Field(default_factory=list)
    data_policy: dict = Field(default_factory=dict)
    llm: dict = Field(default_factory=dict)       # provider, model, usage, cost
    tool_calls: list[dict] = Field(default_factory=list)
    started_at: str = Field(default_factory=utcnow)
    finished_at: str | None = None
    error: str | None = None

    def record(self, name: str) -> StageRecord:
        return next(s for s in self.stages if s.name == name)

    def needs_human(self, reason: str) -> None:
        if reason not in self.human_review:
            self.human_review.append(reason)


class PrivateBundle(BaseModel):
    """The parts of a run that could help exploit an unpatched contract. Stored encrypted, never
    sent to a model, never shown outside the controller's private view."""

    plan: ScenarioPlan | None = None
    scenario: dict | None = None               # encoded transactions and salt (bzprove wire format)
    request: dict | None = None                # full proof request
    witness: dict | None = None
    metrics: dict | None = None
    diagnostics: dict | None = None
    artifact: dict | None = None               # proof artifact; public only at disclosure
    patch: list[dict] = Field(default_factory=list)
    regression_test: dict | None = None
    extra: dict[str, Any] = Field(default_factory=dict)
