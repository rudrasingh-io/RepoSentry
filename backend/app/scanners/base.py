"""Base scanner interface and deterministic evidence helpers."""

from abc import ABC, abstractmethod
import hashlib
import math
from typing import Any

from app.ingestion.zip_guard import RepoFile
from app.models.findings import (
    Confidence,
    DetectionBasis,
    Evidence,
    Finding,
    ModuleType,
    Severity,
)


def shannon_entropy(value: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not value:
        return 0.0
    length = len(value)
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def sha256_hex(value: str) -> str:
    """Return full SHA-256 hex digest for stable fingerprinting."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def mask_secret(value: str) -> str:
    """Mask sensitive tokens so raw secrets never appear in logs, DBs, or reports."""
    cleaned = value.strip()
    if len(cleaned) <= 8:
        return "****"
    return f"{cleaned[:4]}****{cleaned[-4:]}"


RULE_STANDARDS: dict[str, tuple[str, str]] = {
    "SEC-001": ("CWE-798", "A07:2021-Identification & Auth Failures"),
    "SEC-002": ("CWE-321", "A02:2021-Cryptographic Failures"),
    "SEC-003": ("CWE-798", "A07:2021-Identification & Auth Failures"),
    "SEC-004": ("CWE-798", "A07:2021-Identification & Auth Failures"),
    "SEC-005": ("CWE-312", "A05:2021-Security Misconfiguration"),
    "CODE-001": ("CWE-94", "A03:2021-Injection"),
    "CODE-002": ("CWE-502", "A08:2021-Software & Data Integrity Failures"),
    "CODE-003": ("CWE-78", "A03:2021-Injection"),
    "CODE-004": ("CWE-89", "A03:2021-Injection"),
    "CODE-005": ("CWE-328", "A02:2021-Cryptographic Failures"),
    "CODE-006": ("CWE-295", "A02:2021-Cryptographic Failures"),
    "CODE-007": ("CWE-79", "A03:2021-Injection"),
    "CFG-001": ("CWE-250", "A05:2021-Security Misconfiguration"),
    "CFG-002": ("CWE-250", "A05:2021-Security Misconfiguration"),
    "CFG-003": ("CWE-489", "A05:2021-Security Misconfiguration"),
    "CFG-004": ("CWE-942", "A01:2021-Broken Access Control"),
    "CFG-005": ("CWE-693", "A05:2021-Security Misconfiguration"),
    "CFG-006": ("CWE-829", "A08:2021-Software & Data Integrity Failures"),
    "DEP-001": ("CWE-1395", "A06:2021-Vulnerable & Outdated Components"),
    "DEP-002": ("CWE-1104", "A06:2021-Vulnerable & Outdated Components"),
    "DEP-003": ("CWE-1104", "A06:2021-Vulnerable & Outdated Components"),
}


def build_finding(
    *,
    counter: int,
    rule_id: str,
    module: ModuleType,
    title: str,
    repo_file: RepoFile,
    line: int,
    column: int = 1,
    severity: Severity,
    confidence: Confidence,
    detection_basis: DetectionBasis,
    snippet: str,
    matched_indicator: str,
    remediation: str,
    match_token: str,
    fingerprint_sha256: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> Finding:
    """Construct a unified Finding with deterministic ID, CWE/OWASP tags, and match_key."""
    cwe_id, owasp_cat = RULE_STANDARDS.get(
        rule_id, ("CWE-200", "A05:2021-Security Misconfiguration")
    )
    match_key = f"{rule_id}::{repo_file.rel_path}::{match_token}"
    return Finding(
        id=f"fnd_{counter:04d}",
        match_key=match_key,
        rule_id=rule_id,
        module=module,
        title=title,
        file=repo_file.rel_path,
        line=max(1, line),
        column=max(1, column),
        context=repo_file.context,
        severity=severity,
        original_severity=severity,
        confidence=confidence,
        detection_basis=detection_basis,
        cwe_id=cwe_id,
        owasp_category=owasp_cat,
        evidence=Evidence(
            snippet=snippet.strip()[:240],
            matched_indicator=matched_indicator,
            fingerprint_sha256=fingerprint_sha256,
            metadata=metadata or {},
        ),
        remediation=remediation,
    )


class BaseScanner(ABC):
    """Abstract interface implemented by all RepoSentry security scanners."""

    module: ModuleType

    @abstractmethod
    def scan(self, files: list[RepoFile], start_counter: int = 1) -> list[Finding]:
        """Scan repository files and return unified Finding objects."""
        raise NotImplementedError
