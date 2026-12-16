"""Unified finding and cross-layer correlation schemas."""

from enum import Enum
from typing import Any
from pydantic import BaseModel, Field


class ModuleType(str, Enum):
    SECRET = "SECRET"
    CODE = "CODE"
    CONFIG = "CONFIG"
    DEPENDENCY = "DEPENDENCY"


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


SEVERITY_ORDER: dict[Severity, int] = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


class Confidence(str, Enum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class DetectionBasis(str, Enum):
    STATIC_REGEX = "STATIC_REGEX"
    ENTROPY_HEURISTIC = "ENTROPY_HEURISTIC"
    AST_PATTERN = "AST_PATTERN"
    CONFIG_RULE = "CONFIG_RULE"
    ADVISORY_MATCH = "ADVISORY_MATCH"
    UNPINNED_DEPENDENCY = "UNPINNED_DEPENDENCY"
    OUTDATED_BASELINE = "OUTDATED_BASELINE"


class FileContext(str, Enum):
    PRODUCTION = "production"
    DEPLOYMENT = "deployment"
    CI = "ci"
    TEST = "test"
    DOCS = "docs"


class Evidence(BaseModel):
    """Concrete, redacted evidence backing a finding."""

    snippet: str
    matched_indicator: str
    fingerprint_sha256: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class Finding(BaseModel):
    """Unified schema returned by every RepoSentry scanner."""

    id: str
    match_key: str
    rule_id: str
    module: ModuleType
    title: str
    file: str
    line: int = Field(ge=1)
    column: int = Field(default=1, ge=1)
    context: FileContext
    severity: Severity
    original_severity: Severity
    confidence: Confidence
    detection_basis: DetectionBasis
    cwe_id: str = "CWE-200"
    owasp_category: str = "A05:2021-Security Misconfiguration"
    static_disclaimer: str = (
        "Static detection only; potential risk identified from source/config/manifest "
        "without executing code or confirming runtime exploitability."
    )
    evidence: Evidence
    remediation: str
    suggested_fix_diff: str | None = None
    blocks_release: bool = False
    policy_reason: str = ""


class CorrelatedRisk(BaseModel):
    """Compound security risk linking findings across multiple layers."""

    correlation_id: str
    title: str
    severity: Severity
    modules_involved: list[ModuleType]
    finding_ids: list[str]
    explanation: str
    remediation: str
    blocks_release: bool = False
