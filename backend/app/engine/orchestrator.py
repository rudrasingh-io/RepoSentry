"""Pipeline orchestrator uniting scanners, correlation, policy gate, and persistence."""

from datetime import datetime, timezone
import time
import uuid

from app.engine.correlator import correlate_findings
from app.engine.ignore_rules import filter_ignored_findings
from app.engine.policy_engine import evaluate_release_gate
from app.engine.remediation import build_remediation_plan
from app.ingestion.zip_guard import LoadedRepository
from app.models.findings import Finding, SEVERITY_ORDER
from app.models.policy import PolicyConfig
from app.models.scan import ScanResult, ScanTelemetry
from app.scanners.base import BaseScanner, RULE_STANDARDS
from app.scanners.code_scanner import SourceCodeScanner
from app.scanners.config_scanner import ConfigScanner
from app.scanners.dependency_scanner import DependencyScanner
from app.scanners.secret_scanner import SecretScanner
from app.storage.sqlite_store import SQLiteStore


class ScanOrchestrator:
    """Coordinates all scanning modules and the Release Readiness Engine."""

    def __init__(self, store: SQLiteStore) -> None:
        self.store = store
        self.scanners: list[BaseScanner] = [
            SecretScanner(),
            SourceCodeScanner(),
            ConfigScanner(),
            DependencyScanner(),
        ]

    def run_scan(
        self,
        *,
        loaded_repo: LoadedRepository,
        target_name: str,
        policy: PolicyConfig,
        persist: bool = True,
    ) -> ScanResult:
        t0 = time.perf_counter()
        all_findings: list[Finding] = []
        counter = 1
        for scanner in self.scanners:
            found = scanner.scan(loaded_repo.files, start_counter=counter)
            all_findings.extend(found)
            counter += len(found)

        all_findings, suppressed_count = filter_ignored_findings(all_findings, loaded_repo.files)

        # Sort findings deterministically: severity desc, file asc, line asc
        all_findings.sort(
            key=lambda f: (-SEVERITY_ORDER[f.severity], f.file, f.line, f.rule_id)
        )

        correlated = correlate_findings(all_findings)
        decision, decision_summary, counts = evaluate_release_gate(
            findings=all_findings,
            correlated_risks=correlated,
            policy=policy,
        )

        # Re-sort after potential test-context severity downgrades
        all_findings.sort(
            key=lambda f: (-SEVERITY_ORDER[f.severity], f.file, f.line, f.rule_id)
        )

        elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
        total_lines = sum(len(rf.content.splitlines()) for rf in loaded_repo.files)
        remediation_plan = build_remediation_plan(all_findings, correlated)

        scan_id = f"scan_{uuid.uuid4().hex[:10]}"
        created_at = datetime.now(timezone.utc).isoformat()
        result = ScanResult(
            scan_id=scan_id,
            target_name=target_name,
            repo_digest_sha256=loaded_repo.repo_digest_sha256,
            policy_id=policy.policy_id,
            policy_name=policy.name,
            decision=decision,
            counts=counts,
            scanned_files_count=len(loaded_repo.files),
            created_at=created_at,
            decision_summary=decision_summary,
            findings=all_findings,
            correlated_risks=correlated,
            remediation_plan=remediation_plan,
            suppressed_count=suppressed_count,
            skipped_files=loaded_repo.skipped_files,
            telemetry=ScanTelemetry(
                duration_ms=elapsed_ms,
                total_lines_scanned=total_lines,
                rules_evaluated=len(RULE_STANDARDS),
            ),
        )
        if persist:
            self.store.save_scan(result)
        return result

    def reevaluate_scan(self, *, baseline: ScanResult, policy: PolicyConfig) -> ScanResult:
        """Re-evaluate an existing scan under a modified policy without re-scanning."""
        findings_copy = []
        for f in baseline.findings:
            restored = f.model_copy(deep=True)
            restored.severity = restored.original_severity
            restored.blocks_release = False
            restored.policy_reason = ""
            findings_copy.append(restored)

        corr_copy = [c.model_copy(deep=True) for c in baseline.correlated_risks]
        for c in corr_copy:
            c.blocks_release = False

        decision, decision_summary, counts = evaluate_release_gate(
            findings=findings_copy,
            correlated_risks=corr_copy,
            policy=policy,
        )
        findings_copy.sort(
            key=lambda f: (-SEVERITY_ORDER[f.severity], f.file, f.line, f.rule_id)
        )
        remediation_plan = build_remediation_plan(findings_copy, corr_copy)
        return ScanResult(
            scan_id=baseline.scan_id,
            target_name=baseline.target_name,
            repo_digest_sha256=baseline.repo_digest_sha256,
            policy_id=policy.policy_id,
            policy_name=policy.name,
            decision=decision,
            counts=counts,
            scanned_files_count=baseline.scanned_files_count,
            created_at=baseline.created_at,
            decision_summary=decision_summary,
            findings=findings_copy,
            correlated_risks=corr_copy,
            remediation_plan=remediation_plan,
            skipped_files=baseline.skipped_files,
            telemetry=baseline.telemetry,
        )
