"""End-to-end API tests using FastAPI TestClient."""

import io
import zipfile
from pathlib import Path
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.routes import deps
from app.storage.sqlite_store import SQLiteStore


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> TestClient:
    test_store = SQLiteStore(tmp_path / "api_test.db")
    monkeypatch.setattr(deps, "_store", test_store)
    return TestClient(app)


def _zip_bytes(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def test_health_policies_and_samples(client: TestClient) -> None:
    res = client.get("/api/health")
    assert res.status_code == 200
    assert res.json()["status"] == "ok"
    assert res.json()["advisory_count"] >= 17

    pol = client.get("/api/policies")
    assert pol.status_code == 200
    assert {p["policy_id"] for p in pol.json()} == {"strict_prod", "staging_review"}

    smp = client.get("/api/samples")
    assert smp.status_code == 200
    assert len(smp.json()) == 4


def test_sample_scan_verify_and_report_export(client: TestClient) -> None:
    scan_res = client.post(
        "/api/scans",
        data={"sample_id": "sample_01_vulnerable_app", "policy_id": "strict_prod"},
    )
    assert scan_res.status_code == 201
    scan_data = scan_res.json()
    assert scan_data["decision"] == "BLOCKED"
    scan_id = scan_data["scan_id"]

    # Fetch stored scan
    get_res = client.get(f"/api/scans/{scan_id}")
    assert get_res.status_code == 200
    assert get_res.json()["scan_id"] == scan_id

    # Verify with remediated sample
    ver_res = client.post(
        f"/api/scans/{scan_id}/verify",
        data={"sample_id": "sample_03_remediated_app"},
    )
    assert ver_res.status_code == 201
    ver_data = ver_res.json()
    assert ver_data["baseline_decision"] == "BLOCKED"
    assert ver_data["verified_decision"] == "PASS"
    assert ver_data["summary"]["resolved_count"] > 0
    assert ver_data["summary"]["remaining_count"] == 0

    # Export Markdown & JSON reports
    md_res = client.get(f"/api/scans/{scan_id}/report?format=markdown")
    assert md_res.status_code == 200
    assert "BLOCKED" in md_res.text
    assert "sk_test_51DemoSyntheticToken99887766" not in md_res.text

    json_res = client.get(f"/api/scans/{scan_id}/report?format=json")
    assert json_res.status_code == 200
    assert "report_sha256" in json_res.json()


def test_zip_upload_and_traversal_rejection(client: TestClient) -> None:
    clean_zip = _zip_bytes({
        "repo/app.py": b"print('clean')\n",
        "repo/requirements.txt": b"fastapi==0.115.0\n",
    })
    res = client.post(
        "/api/scans",
        files={"file": ("clean.zip", clean_zip, "application/zip")},
        data={"policy_id": "strict_prod"},
    )
    assert res.status_code == 201
    assert res.json()["decision"] == "PASS"

    evil_zip = _zip_bytes({"../../evil.txt": b"nope"})
    bad_res = client.post(
        "/api/scans",
        files={"file": ("evil.zip", evil_zip, "application/zip")},
        data={"policy_id": "strict_prod"},
    )
    assert bad_res.status_code == 400
    assert bad_res.json()["error_code"] == "ZIP_PATH_TRAVERSAL"


def test_custom_policy_json_and_staging_preset(client: TestClient) -> None:
    staging_res = client.post(
        "/api/scans",
        data={"sample_id": "sample_02_test_fixtures_only", "policy_id": "staging_review"},
    )
    assert staging_res.status_code == 201
    assert staging_res.json()["decision"] == "WARNING"

    custom_policy = (
        '{"policy_id":"strict_tests","name":"Block Tests Too",'
        '"description":"Blocks test context","max_critical":0,"max_high":0,'
        '"max_medium":0,"block_test_context":true,"downgrade_test_context":false}'
    )
    strict_test_res = client.post(
        "/api/scans",
        data={"sample_id": "sample_02_test_fixtures_only", "custom_policy_json": custom_policy},
    )
    assert strict_test_res.status_code == 201
    assert strict_test_res.json()["decision"] == "BLOCKED"


def test_symlink_zip_rejected_by_default_and_allowed_with_skip_symlinks(client: TestClient) -> None:
    import stat

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        sym = zipfile.ZipInfo("repo/cert_link")
        sym.external_attr = ((stat.S_IFLNK | 0o777) & 0xFFFF) << 16
        zf.writestr(sym, b"real_cert.pem")
        zf.writestr("repo/app.py", b"print('ok')\n")
    sym_zip = buf.getvalue()

    rejected = client.post(
        "/api/scans",
        files={"file": ("sym.zip", sym_zip, "application/zip")},
        data={"policy_id": "strict_prod"},
    )
    assert rejected.status_code == 400
    assert rejected.json()["error_code"] == "ZIP_SYMLINK_REJECTED"

    skipped = client.post(
        "/api/scans",
        files={"file": ("sym.zip", sym_zip, "application/zip")},
        data={"policy_id": "strict_prod", "skip_symlinks": "true"},
    )
    assert skipped.status_code == 201
    assert skipped.json()["decision"] == "PASS"
    assert any("symlink skipped" in item for item in skipped.json()["skipped_files"])
