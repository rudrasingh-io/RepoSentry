"""Integration tests for correlation, policy gate, verifier, and report builder."""

from pathlib import Path
from app.config import SAMPLE_REPOS_DIR
from app.engine.orchestrator import ScanOrchestrator
from app.engine.policy_engine import load_policies
from app.engine.report_builder import build_json_report, build_markdown_report
from app.engine.verifier import compare_scans
from app.ingestion.zip_guard import load_local_directory
from app.models.scan import ReleaseDecision
from app.storage.sqlite_store import SQLiteStore


def test_sample_repos_produce_blocked_warning_pass_and_verify_diff(tmp_path: Path) -> None:
    store = SQLiteStore(tmp_path / "reposentry_test.db")
    orch = ScanOrchestrator(store)
    policies = load_policies()
    strict = policies["strict_prod"]

    vuln_repo = load_local_directory(SAMPLE_REPOS_DIR / "sample_01_vulnerable_app")
    warn_repo = load_local_directory(SAMPLE_REPOS_DIR / "sample_02_test_fixtures_only")
    fixed_repo = load_local_directory(SAMPLE_REPOS_DIR / "sample_03_remediated_app")

    vuln_res = orch.run_scan(loaded_repo=vuln_repo, target_name="sample_01", policy=strict)
    warn_res = orch.run_scan(loaded_repo=warn_repo, target_name="sample_02", policy=strict)
    fixed_res = orch.run_scan(loaded_repo=fixed_repo, target_name="sample_03", policy=strict)

    assert vuln_res.decision == ReleaseDecision.BLOCKED
    assert vuln_res.counts.blocking_count > 0
    assert vuln_res.counts.correlated_count >= 2
    corr_ids = {c.correlation_id for c in vuln_res.correlated_risks}
    assert {"CORR-001", "CORR-002", "CORR-003"}.issubset(corr_ids)

    assert warn_res.decision == ReleaseDecision.WARNING
    assert warn_res.counts.blocking_count == 0
    assert warn_res.counts.warning_count >= 1

    assert fixed_res.decision == ReleaseDecision.PASS
    assert fixed_res.counts.blocking_count == 0
    assert fixed_res.counts.warning_count == 0

    diff = compare_scans(vuln_res, fixed_res)
    assert diff.baseline_decision == ReleaseDecision.BLOCKED
    assert diff.verified_decision == ReleaseDecision.PASS
    assert diff.summary.resolved_count == len(vuln_res.findings)
    assert diff.summary.remaining_count == 0
    assert diff.summary.newly_introduced_count == 0

    # Ensure raw secrets never appear in generated reports
    md_report = build_markdown_report(vuln_res)
    json_report = build_json_report(vuln_res)
    assert "sk_test_51DemoSyntheticToken99887766" not in md_report
    assert "SuperSecretPass99" not in md_report
    assert "sk_test_51DemoSyntheticToken99887766" not in json_report
    assert "Report SHA-256 Integrity Digest" in md_report


def test_verifier_tracks_remaining_despite_line_shift_and_newly_introduced(tmp_path: Path) -> None:
    from app.ingestion.zip_guard import RepoFile
    from app.ingestion.zip_guard import LoadedRepository
    from app.models.findings import FileContext
    from app.scanners.base import sha256_hex

    store = SQLiteStore(tmp_path / "verify_shift.db")
    orch = ScanOrchestrator(store)
    strict = load_policies()["strict_prod"]

    v1_code = "def a():\n    eval('1')\n"
    v2_code = "# added comment 1\n# added comment 2\ndef a():\n    eval('1')\n    os.system('id')\n"

    repo1 = LoadedRepository(
        files=[RepoFile(rel_path="app/main.py", content=v1_code, context=FileContext.PRODUCTION, size_bytes=len(v1_code), sha256=sha256_hex(v1_code))],
        skipped_files=[],
        repo_digest_sha256=sha256_hex(v1_code),
    )
    repo2 = LoadedRepository(
        files=[RepoFile(rel_path="app/main.py", content=v2_code, context=FileContext.PRODUCTION, size_bytes=len(v2_code), sha256=sha256_hex(v2_code))],
        skipped_files=[],
        repo_digest_sha256=sha256_hex(v2_code),
    )

    s1 = orch.run_scan(loaded_repo=repo1, target_name="v1", policy=strict)
    s2 = orch.run_scan(loaded_repo=repo2, target_name="v2", policy=strict)
    diff = compare_scans(s1, s2)

    assert diff.summary.resolved_count == 0
    assert diff.summary.remaining_count == 1
    assert diff.remaining[0].rule_id == "CODE-001"
    assert diff.remaining[0].line == 4  # shifted down from line 2
    assert diff.summary.newly_introduced_count == 1
    assert diff.newly_introduced[0].rule_id == "CODE-003"


def test_sqlite_migrates_legacy_scans_table_without_telemetry_json(tmp_path: Path) -> None:
    import sqlite3

    db_path = tmp_path / "legacy.db"
    conn = sqlite3.connect(db_path)
    conn.execute(
        """
        CREATE TABLE scans (
            scan_id TEXT PRIMARY KEY,
            target_name TEXT NOT NULL,
            repo_digest_sha256 TEXT NOT NULL,
            policy_id TEXT NOT NULL,
            policy_name TEXT NOT NULL,
            decision TEXT NOT NULL,
            counts_json TEXT NOT NULL,
            decision_summary_json TEXT NOT NULL,
            skipped_files_json TEXT NOT NULL,
            scanned_files_count INTEGER NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.commit()
    conn.close()

    store = SQLiteStore(db_path)
    orch = ScanOrchestrator(store)
    strict = load_policies()["strict_prod"]
    loaded = load_local_directory(SAMPLE_REPOS_DIR / "sample_03_remediated_app")
    res = orch.run_scan(loaded_repo=loaded, target_name="legacy_migrated", policy=strict)
    fetched = store.get_scan(res.scan_id)
    assert fetched is not None
    assert fetched.telemetry.total_lines_scanned > 0
    assert fetched.suppressed_count == 0


def test_reposentryignore_suppresses_matching_rules_and_paths(tmp_path: Path) -> None:
    from app.ingestion.zip_guard import LoadedRepository, RepoFile
    from app.models.findings import FileContext
    from app.scanners.base import sha256_hex

    store = SQLiteStore(tmp_path / "ignore.db")
    orch = ScanOrchestrator(store)
    strict = load_policies()["strict_prod"]

    code_cli = "def run(x):\n    return eval(x)\n"
    code_legacy = "def old(x):\n    return exec(x)\n"
    ignore_txt = "rule:CODE-001:src/cli.py\nlegacy/*\n"

    repo = LoadedRepository(
        files=[
            RepoFile(rel_path="src/cli.py", content=code_cli, context=FileContext.PRODUCTION, size_bytes=len(code_cli), sha256=sha256_hex(code_cli)),
            RepoFile(rel_path="legacy/old.py", content=code_legacy, context=FileContext.PRODUCTION, size_bytes=len(code_legacy), sha256=sha256_hex(code_legacy)),
            RepoFile(rel_path=".reposentryignore", content=ignore_txt, context=FileContext.DOCS, size_bytes=len(ignore_txt), sha256=sha256_hex(ignore_txt)),
        ],
        skipped_files=[],
        repo_digest_sha256=sha256_hex(code_cli + code_legacy + ignore_txt),
    )
    res = orch.run_scan(loaded_repo=repo, target_name="ignored_demo", policy=strict)
    assert res.suppressed_count == 2
    assert res.findings == []
    assert res.decision == ReleaseDecision.PASS

    loaded_from_db = store.get_scan(res.scan_id)
    assert loaded_from_db is not None
    assert loaded_from_db.suppressed_count == 2
