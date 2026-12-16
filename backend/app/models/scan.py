"""Scan, release decision, and before/after verification schemas."""

from enum import Enum
from pydantic import BaseModel, Field

from app.models.findings import CorrelatedRisk, Finding, ModuleType, Severity


class ReleaseDecision(str, Enum):
    PASS = "PASS"
    WARNING = "WARNING"
    BLOCKED = "BLOCKED"


class ScanTelemetry(BaseModel):
    duration_ms: float = 0.0
    total_lines_scanned: int = 0
    rules_evaluated: int = 21


class RemediationAction(BaseModel):
    """Highest-leverage deterministic remediation item to unblock deployment."""

    action_id: str
    title: str
    rule_id: str
    target: str
    impact_summary: str
    blocking_resolved: int
    breaks_correlation: bool = False
    fix_diff: str | None = None


class ScanCounts(BaseModel):
    by_severity: dict[Severity, int]
    by_module: dict[ModuleType, int]
    blocking_count: int
    warning_count: int
    info_count: int
    correlated_count: int


class ScanSummary(BaseModel):
    scan_id: str
    target_name: str
    repo_digest_sha256: str
    policy_id: str
    decision: ReleaseDecision
    counts: ScanCounts
    scanned_files_count: int
    created_at: str


class ScanResult(ScanSummary):
    policy_name: str
    decision_summary: list[str] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    correlated_risks: list[CorrelatedRisk] = Field(default_factory=list)
    remediation_plan: list[RemediationAction] = Field(default_factory=list)
    suppressed_count: int = 0
    skipped_files: list[str] = Field(default_factory=list)
    telemetry: ScanTelemetry = Field(default_factory=ScanTelemetry)


class VerificationSummary(BaseModel):
    resolved_count: int
    remaining_count: int
    newly_introduced_count: int


class VerificationResult(BaseModel):
    baseline_scan_id: str
    verified_scan_id: str
    baseline_target: str
    verified_target: str
    policy_id: str
    baseline_decision: ReleaseDecision
    verified_decision: ReleaseDecision
    resolved: list[Finding] = Field(default_factory=list)
    remaining: list[Finding] = Field(default_factory=list)
    newly_introduced: list[Finding] = Field(default_factory=list)
    summary: VerificationSummary


class SampleRepoMeta(BaseModel):
    sample_id: str
    name: str
    description: str
    expected_outcome_strict: ReleaseDecision
