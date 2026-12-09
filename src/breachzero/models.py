"""Shared data models for audits, findings, evidence, reports and monitoring alerts."""

from __future__ import annotations

import datetime as _dt
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


def utcnow() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "informational"

    @property
    def rank(self) -> int:
        return ["informational", "low", "medium", "high", "critical"].index(self.value)


class FindingStatus(str, Enum):
    # Reproduced by the harness: the security regression test fails on the audited version.
    CONFIRMED = "confirmed"
    # Reported by a tool or the agent, but no reproducible evidence yet.
    SUSPECTED = "suspected"
    # Agent claimed a PoC, but the harness could not reproduce it.
    UNREPRODUCED = "unreproduced"
    # Triaged as not exploitable, with a written justification.
    FALSE_POSITIVE = "false_positive"
    # Security regression test now passes on a remediated version.
    RESOLVED = "resolved"


class Category(str, Enum):
    ACCESS_CONTROL = "access-control"
    REENTRANCY = "reentrancy"
    UNSAFE_EXTERNAL_CALL = "unsafe-external-call"
    STATE_MANIPULATION = "state-manipulation"
    ECONOMIC = "economic-logic"
    BUSINESS_LOGIC = "business-logic"
    CROSS_FUNCTION = "cross-function-interaction"
    ARITHMETIC = "arithmetic"
    ORACLE = "oracle-manipulation"
    DOS = "denial-of-service"
    OTHER = "other"


class ToolRun(BaseModel):
    """One invocation of an external security tool."""

    tool: str
    command: list[str]
    ok: bool
    available: bool = True
    exit_code: int | None = None
    duration_s: float = 0.0
    summary: str = ""
    stdout_tail: str = ""
    started_at: str = Field(default_factory=utcnow)


class Evidence(BaseModel):
    kind: str  # "poc_test" | "tool_output" | "sandbox_tx" | "trace" | "note"
    description: str
    test_path: str | None = None
    test_name: str | None = None
    output_excerpt: str | None = None
    tx_hashes: list[str] = Field(default_factory=list)


class Finding(BaseModel):
    id: str
    title: str
    severity: Severity
    category: Category
    status: FindingStatus = FindingStatus.SUSPECTED
    affected: list[str] = Field(default_factory=list, description="Contract.function locations")
    description: str
    impact: str
    exploit_scenario: str = ""
    recommendation: str = ""
    evidence: list[Evidence] = Field(default_factory=list)
    # Path (relative to workspace) + test name of the security regression test.
    # Convention: the test asserts the *safe* behaviour, so it FAILS while the bug exists
    # and PASSES once it is fixed.
    regression_test: str | None = None
    regression_test_name: str | None = None
    false_positive_reason: str | None = None
    found_in_iteration: int = 0
    resolved_in_iteration: int | None = None
    source_tools: list[str] = Field(default_factory=list)


class TestOutcome(BaseModel):
    name: str
    path: str
    passed: bool
    reason: str = ""


class CriterionResult(BaseModel):
    name: str
    description: str
    passed: bool
    detail: str = ""
    required: bool = True


class IterationRecord(BaseModel):
    iteration: int
    contract_sha256: str
    deployed_address: str | None = None
    tool_runs: list[ToolRun] = Field(default_factory=list)
    findings: list[str] = Field(default_factory=list)
    test_outcomes: list[TestOutcome] = Field(default_factory=list)
    criteria: list[CriterionResult] = Field(default_factory=list)
    remediation_summary: str | None = None
    agent_summary: str | None = None
    started_at: str = Field(default_factory=utcnow)


class AuditReport(BaseModel):
    run_id: str
    target: str
    contract_names: list[str]
    started_at: str
    finished_at: str | None = None
    accepted: bool = False
    verdict: str = ""
    iterations: list[IterationRecord] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    residual_risks: list[str] = Field(default_factory=list)
    tools_available: dict[str, bool] = Field(default_factory=dict)
    llm_usage: dict[str, Any] = Field(default_factory=dict)
    final_contract_path: str | None = None
    # Layer 1 of the contract firewall (breachzero.firewall.spec.GuardSpec as JSON): how the guard
    # treats each function, its limits and invariants, and what replaying the audit's exploit tests
    # against the guarded original measured. None when the guard phase was switched off.
    guard: dict[str, Any] | None = None


class Alert(BaseModel):
    id: str
    created_at: str = Field(default_factory=utcnow)
    chain_id: int
    contract: str
    detector: str
    severity: Severity
    risk_score: int = Field(ge=0, le=100)
    title: str
    suspected_behavior: str
    transactions: list[str] = Field(default_factory=list)
    block_number: int | None = None
    evidence: dict[str, Any] = Field(default_factory=dict)
    risk_assessment: str = ""
    recommended_actions: list[str] = Field(default_factory=list)
    llm_triage: str | None = None
