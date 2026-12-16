"""SQLite persistence layer for scans, findings, correlations, and verification diffs."""

from contextlib import contextmanager
import json
from pathlib import Path
import sqlite3
from typing import Iterator

from app.engine.remediation import build_remediation_plan
from app.models.findings import CorrelatedRisk, Finding
from app.models.scan import ScanCounts, ScanResult, ScanSummary, ScanTelemetry, VerificationResult


class SQLiteStore:
    """Lightweight SQLite repository using parameterized queries."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    scan_id TEXT PRIMARY KEY,
                    target_name TEXT NOT NULL,
                    repo_digest_sha256 TEXT NOT NULL,
                    policy_id TEXT NOT NULL,
                    policy_name TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    counts_json TEXT NOT NULL,
                    decision_summary_json TEXT NOT NULL,
                    skipped_files_json TEXT NOT NULL,
                    telemetry_json TEXT NOT NULL DEFAULT '{}',
                    scanned_files_count INTEGER NOT NULL,
                    suppressed_count INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS findings (
                    id TEXT PRIMARY KEY,
                    scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
                    match_key TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    module TEXT NOT NULL,
                    file TEXT NOT NULL,
                    line INTEGER NOT NULL,
                    severity TEXT NOT NULL,
                    confidence TEXT NOT NULL,
                    context TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS correlations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
                    correlation_id TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS verifications (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    baseline_scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
                    verified_scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )
            cols = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(scans)").fetchall()
            }
            if "telemetry_json" not in cols:
                conn.execute(
                    "ALTER TABLE scans ADD COLUMN telemetry_json TEXT NOT NULL DEFAULT '{}'"
                )
            if "suppressed_count" not in cols:
                conn.execute(
                    "ALTER TABLE scans ADD COLUMN suppressed_count INTEGER NOT NULL DEFAULT 0"
                )

    def save_scan(self, result: ScanResult) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO scans (
                    scan_id, target_name, repo_digest_sha256, policy_id, policy_name,
                    decision, counts_json, decision_summary_json, skipped_files_json,
                    telemetry_json, scanned_files_count, suppressed_count, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    result.scan_id,
                    result.target_name,
                    result.repo_digest_sha256,
                    result.policy_id,
                    result.policy_name,
                    result.decision.value,
                    result.counts.model_dump_json(),
                    json.dumps(result.decision_summary),
                    json.dumps(result.skipped_files),
                    result.telemetry.model_dump_json(),
                    result.scanned_files_count,
                    result.suppressed_count,
                    result.created_at,
                ),
            )
            for finding in result.findings:
                conn.execute(
                    """
                    INSERT INTO findings (
                        id, scan_id, match_key, rule_id, module, file, line,
                        severity, confidence, context, payload_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        f"{result.scan_id}__{finding.id}",
                        result.scan_id,
                        finding.match_key,
                        finding.rule_id,
                        finding.module.value,
                        finding.file,
                        finding.line,
                        finding.severity.value,
                        finding.confidence.value,
                        finding.context.value,
                        finding.model_dump_json(),
                    ),
                )
            for corr in result.correlated_risks:
                conn.execute(
                    """
                    INSERT INTO correlations (scan_id, correlation_id, severity, payload_json)
                    VALUES (?, ?, ?, ?)
                    """,
                    (
                        result.scan_id,
                        corr.correlation_id,
                        corr.severity.value,
                        corr.model_dump_json(),
                    ),
                )

    def get_scan(self, scan_id: str) -> ScanResult | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM scans WHERE scan_id = ?",
                (scan_id,),
            ).fetchone()
            if row is None:
                return None

            finding_rows = conn.execute(
                "SELECT payload_json FROM findings WHERE scan_id = ? ORDER BY rowid ASC",
                (scan_id,),
            ).fetchall()
            corr_rows = conn.execute(
                "SELECT payload_json FROM correlations WHERE scan_id = ? ORDER BY id ASC",
                (scan_id,),
            ).fetchall()

        loaded_findings = [Finding.model_validate_json(r["payload_json"]) for r in finding_rows]
        loaded_corrs = [CorrelatedRisk.model_validate_json(r["payload_json"]) for r in corr_rows]
        return ScanResult(
            scan_id=row["scan_id"],
            target_name=row["target_name"],
            repo_digest_sha256=row["repo_digest_sha256"],
            policy_id=row["policy_id"],
            policy_name=row["policy_name"],
            decision=row["decision"],
            counts=ScanCounts.model_validate_json(row["counts_json"]),
            decision_summary=json.loads(row["decision_summary_json"]),
            skipped_files=json.loads(row["skipped_files_json"]),
            scanned_files_count=row["scanned_files_count"],
            suppressed_count=int(row["suppressed_count"] or 0),
            created_at=row["created_at"],
            findings=loaded_findings,
            correlated_risks=loaded_corrs,
            remediation_plan=build_remediation_plan(loaded_findings, loaded_corrs),
            telemetry=ScanTelemetry.model_validate_json(row["telemetry_json"] or "{}"),
        )

    def list_scans(self, limit: int = 25) -> list[ScanSummary]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT scan_id, target_name, repo_digest_sha256, policy_id, decision,
                       counts_json, scanned_files_count, created_at
                FROM scans
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [
            ScanSummary(
                scan_id=row["scan_id"],
                target_name=row["target_name"],
                repo_digest_sha256=row["repo_digest_sha256"],
                policy_id=row["policy_id"],
                decision=row["decision"],
                counts=ScanCounts.model_validate_json(row["counts_json"]),
                scanned_files_count=row["scanned_files_count"],
                created_at=row["created_at"],
            )
            for row in rows
        ]

    def save_verification(self, verification: VerificationResult, created_at: str) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO verifications (
                    baseline_scan_id, verified_scan_id, payload_json, created_at
                ) VALUES (?, ?, ?, ?)
                """,
                (
                    verification.baseline_scan_id,
                    verification.verified_scan_id,
                    verification.model_dump_json(),
                    created_at,
                ),
            )
