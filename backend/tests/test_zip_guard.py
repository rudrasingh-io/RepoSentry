"""Tests for safe ZIP ingestion, file classification, and SQLite persistence."""

import io
import stat
import zipfile
from pathlib import Path
import pytest

from app.ingestion.file_classifier import classify_file_context
from app.ingestion.zip_guard import ZipSecurityError, safe_extract_zip
from app.models.findings import (
    Confidence,
    DetectionBasis,
    Evidence,
    FileContext,
    Finding,
    ModuleType,
    Severity,
)
from app.models.scan import ReleaseDecision, ScanCounts, ScanResult
from app.storage.sqlite_store import SQLiteStore


def _make_zip(entries: list[tuple[str, bytes, int | None]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data, mode in entries:
            info = zipfile.ZipInfo(name)
            if mode is not None:
                info.external_attr = (mode & 0xFFFF) << 16
            zf.writestr(info, data)
    return buf.getvalue()


def test_safe_zip_extracts_strips_wrapper_and_cleans_up(tmp_path: Path) -> None:
    raw_zip = _make_zip([
        ("demo-repo/app/main.py", b"print('hello')\n", None),
        ("demo-repo/tests/test_main.py", b"assert True\n", None),
        ("demo-repo/.github/workflows/ci.yml", b"name: CI\n", None),
        ("demo-repo/node_modules/pkg/index.js", b"ignored\n", None),
        ("demo-repo/app/assets/vendor/lib.js", b"eval('ignored')\n", None),
        ("demo-repo/logo.png", b"\x89PNG\r\n\x1a\n\x00\x00", None),
    ])

    with safe_extract_zip(raw_zip) as loaded:
        rel_paths = [f.rel_path for f in loaded.files]
        assert rel_paths == [
            "app/main.py",
            "tests/test_main.py",
            ".github/workflows/ci.yml",
        ]
        assert loaded.files[0].context == FileContext.PRODUCTION
        assert loaded.files[1].context == FileContext.TEST
        assert loaded.files[2].context == FileContext.CI
        assert any("logo.png" in s for s in loaded.skipped_files)
        assert len(loaded.repo_digest_sha256) == 64


def test_zip_rejects_path_traversal() -> None:
    raw_zip = _make_zip([
        ("../../etc/passwd", b"root:x:0:0:", None),
    ])
    with pytest.raises(ZipSecurityError) as exc_info:
        with safe_extract_zip(raw_zip):
            pass
    assert exc_info.value.error_code == "ZIP_PATH_TRAVERSAL"


def test_zip_rejects_absolute_path() -> None:
    raw_zip = _make_zip([
        ("/etc/shadow", b"secret", None),
    ])
    with pytest.raises(ZipSecurityError) as exc_info:
        with safe_extract_zip(raw_zip):
            pass
    assert exc_info.value.error_code == "ZIP_PATH_TRAVERSAL"


def test_zip_rejects_symlink() -> None:
    raw_zip = _make_zip([
        ("link.txt", b"/etc/passwd", stat.S_IFLNK | 0o777),
    ])
    with pytest.raises(ZipSecurityError) as exc_info:
        with safe_extract_zip(raw_zip):
            pass
    assert exc_info.value.error_code == "ZIP_SYMLINK_REJECTED"


def test_zip_rejects_zip_bomb(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("app.ingestion.zip_guard.MAX_EXTRACTED_BYTES", 1024)
    raw_zip = _make_zip([
        ("big.txt", b"A" * 4096, None),
    ])
    with pytest.raises(ZipSecurityError) as exc_info:
        with safe_extract_zip(raw_zip):
            pass
    assert exc_info.value.error_code == "ZIP_BOMB_DETECTED"


def test_zip_rejects_oversized_upload(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("app.ingestion.zip_guard.MAX_ZIP_BYTES", 10)
    with pytest.raises(ZipSecurityError) as exc_info:
        with safe_extract_zip(b"0" * 11):
            pass
    assert exc_info.value.error_code == "ZIP_SIZE_EXCEEDED"


def test_zip_rejects_empty_archive() -> None:
    empty_zip = _make_zip([])
    with pytest.raises(ZipSecurityError) as exc_info:
        with safe_extract_zip(empty_zip):
            pass
    assert exc_info.value.error_code == "ZIP_EMPTY"


def test_file_context_classification() -> None:
    assert classify_file_context("src/auth.py") == FileContext.PRODUCTION
    assert classify_file_context("Dockerfile") == FileContext.DEPLOYMENT
    assert classify_file_context(".github/workflows/deploy.yml") == FileContext.CI
    assert classify_file_context("tests/test_auth.py") == FileContext.TEST
    assert classify_file_context("docs/setup.md") == FileContext.DOCS


def test_sqlite_store_roundtrip(tmp_path: Path) -> None:
    store = SQLiteStore(tmp_path / "test.db")
    finding = Finding(
        id="fnd_1",
        match_key="SEC-001::app.py::abc",
        rule_id="SEC-001",
        module=ModuleType.SECRET,
        title="Hardcoded Key",
        file="app.py",
        line=2,
        context=FileContext.PRODUCTION,
        severity=Severity.CRITICAL,
        original_severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        detection_basis=DetectionBasis.STATIC_REGEX,
        evidence=Evidence(snippet="KEY = 'sk_****12'", matched_indicator="Pattern"),
        remediation="Use env vars.",
        blocks_release=True,
        policy_reason="Critical secret",
    )
    scan = ScanResult(
        scan_id="scan_1",
        target_name="demo.zip",
        repo_digest_sha256="a" * 64,
        policy_id="strict_prod",
        policy_name="Strict Production Gate",
        decision=ReleaseDecision.BLOCKED,
        counts=ScanCounts(
            by_severity={s: (1 if s == Severity.CRITICAL else 0) for s in Severity},
            by_module={m: (1 if m == ModuleType.SECRET else 0) for m in ModuleType},
            blocking_count=1,
            warning_count=0,
            info_count=0,
            correlated_count=0,
        ),
        scanned_files_count=1,
        created_at="2026-12-16T11:40:00+05:30",
        decision_summary=["BLOCKED: 1 CRITICAL finding."],
        findings=[finding],
    )
    store.save_scan(scan)
    loaded = store.get_scan("scan_1")
    assert loaded is not None
    assert loaded.scan_id == "scan_1"
    assert len(loaded.findings) == 1
    assert loaded.findings[0].rule_id == "SEC-001"
