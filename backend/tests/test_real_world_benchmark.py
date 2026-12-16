"""Real-world data benchmarks, RepoSentry dogfooding, and live policy/compare API tests."""

import io
from pathlib import Path
import tempfile
import zipfile
from fastapi.testclient import TestClient
import pytest

from app.config import BASE_DIR, SAMPLE_REPOS_DIR
from app.engine.orchestrator import ScanOrchestrator
from app.engine.policy_engine import load_policies
from app.ingestion.zip_guard import load_local_directory, safe_extract_zip
from app.main import app
from app.models.scan import ReleaseDecision
from app.routes import deps
from app.storage.sqlite_store import SQLiteStore


def test_dogfood_reposentry_own_backend_passes(tmp_path: Path) -> None:
    """Scan RepoSentry's actual backend/app production source code itself."""
    store = SQLiteStore(tmp_path / "dogfood.db")
    orch = ScanOrchestrator(store)
    strict = load_policies()["strict_prod"]

    loaded = load_local_directory(BASE_DIR / "app")
    result = orch.run_scan(loaded_repo=loaded, target_name="reposentry/backend/app", policy=strict)

    assert result.scanned_files_count >= 15
    assert result.telemetry.total_lines_scanned >= 1000
    assert result.telemetry.duration_ms < 5000
    assert result.counts.blocking_count == 0
    assert result.decision == ReleaseDecision.PASS


def test_polyglot_microservice_package_lock_transitive_cves(tmp_path: Path) -> None:
    """Verify Sample 04 detects package-lock.json transitive CVEs and compose risks."""
    store = SQLiteStore(tmp_path / "polyglot.db")
    orch = ScanOrchestrator(store)
    strict = load_policies()["strict_prod"]

    loaded = load_local_directory(SAMPLE_REPOS_DIR / "sample_04_polyglot_microservice")
    result = orch.run_scan(loaded_repo=loaded, target_name="sample_04", policy=strict)

    assert result.decision == ReleaseDecision.BLOCKED
    rules = {f.rule_id for f in result.findings}
    assert {"CODE-002", "CODE-006", "CFG-002", "CFG-004", "DEP-001"}.issubset(rules)
    packages_matched = {
        f.evidence.metadata.get("package")
        for f in result.findings
        if f.rule_id == "DEP-001"
    }
    assert {"axios", "minimist", "lodash"}.issubset(packages_matched)
    assert any(c.correlation_id in ("CORR-002", "CORR-003") for c in result.correlated_risks)


def test_real_scale_150_file_polyglot_zip_benchmark_and_cleanup(tmp_path: Path) -> None:
    """Benchmark scanning 150 realistic source/config files from a ZIP archive."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for i in range(140):
            zf.writestr(
                f"enterprise-svc/src/modules/mod_{i}.py",
                (
                    "import json\n"
                    f"def compute_{i}(payload: str) -> dict:\n"
                    "    data = json.loads(payload)\n"
                    f"    return {{'module': {i}, 'ok': bool(data)}}\n"
                ),
            )
        for j in range(6):
            zf.writestr(
                f"enterprise-svc/tests/test_mod_{j}.py",
                f"def test_case_{j}():\n    assert {j} == {j}\n",
            )
        zf.writestr(
            "enterprise-svc/src/payments/checkout.py",
            'STRIPE_KEY = "sk_test_BenchmarkSyntheticToken000111"\n',
        )
        zf.writestr("enterprise-svc/Dockerfile", "FROM python:3.11-slim\nUSER root\nCMD ['python']\n")
        zf.writestr("enterprise-svc/requirements.txt", "flask==2.0.1\nfastapi==0.115.0\n")
        zf.writestr("enterprise-svc/README.md", "# Enterprise Service\n")

    zip_bytes = buf.getvalue()
    before_temps = {p.name for p in Path(tempfile.gettempdir()).glob("reposentry_*")}

    store = SQLiteStore(tmp_path / "bench.db")
    orch = ScanOrchestrator(store)
    strict = load_policies()["strict_prod"]

    with safe_extract_zip(zip_bytes) as loaded:
        res = orch.run_scan(loaded_repo=loaded, target_name="enterprise-svc.zip", policy=strict)

    after_temps = {p.name for p in Path(tempfile.gettempdir()).glob("reposentry_*")}
    assert before_temps == after_temps  # Guaranteed temporary directory cleanup
    assert res.scanned_files_count == 150
    assert res.telemetry.duration_ms < 5000
    assert res.decision == ReleaseDecision.BLOCKED
    # Zero false positives in the 140 safe modules
    assert {f.file for f in res.findings} == {
        "src/payments/checkout.py",
        "Dockerfile",
        "requirements.txt",
    }


def test_live_policy_reevaluate_and_history_compare_endpoints(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    test_store = SQLiteStore(tmp_path / "eval_compare.db")
    monkeypatch.setattr(deps, "_store", test_store)
    client = TestClient(app)

    s1 = client.post(
        "/api/scans",
        data={"sample_id": "sample_01_vulnerable_app", "policy_id": "strict_prod"},
    ).json()
    s3 = client.post(
        "/api/scans",
        data={"sample_id": "sample_03_remediated_app", "policy_id": "strict_prod"},
    ).json()
    s2 = client.post(
        "/api/scans",
        data={"sample_id": "sample_02_test_fixtures_only", "policy_id": "strict_prod"},
    ).json()

    # Re-evaluate Sample 02 under custom policy blocking test context -> flips WARNING to BLOCKED
    reeval = client.post(
        f"/api/scans/{s2['scan_id']}/evaluate",
        json={
            "policy_id": "strict_prod",
            "name": "Zero-Tolerance Tests",
            "description": "Custom live check",
            "max_critical": 0,
            "max_high": 0,
            "max_medium": 0,
            "block_on_secrets": True,
            "block_on_critical_correlation": True,
            "block_on_verified_high_advisory": True,
            "block_test_context": True,
            "downgrade_test_context": False,
            "warn_on_unpinned_deps": True,
            "allow_info_on_pass": True,
        },
    )
    assert reeval.status_code == 200
    assert reeval.json()["decision"] == "BLOCKED"

    # Compare two historical scans directly via /api/verify/compare
    cmp_res = client.post(
        "/api/verify/compare",
        json={"baseline_scan_id": s1["scan_id"], "verified_scan_id": s3["scan_id"]},
    )
    assert cmp_res.status_code == 200
    cmp_data = cmp_res.json()
    assert cmp_data["baseline_decision"] == "BLOCKED"
    assert cmp_data["verified_decision"] == "PASS"
    assert cmp_data["summary"]["remaining_count"] == 0
