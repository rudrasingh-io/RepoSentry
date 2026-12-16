"""Before-and-after security verification endpoints."""

from datetime import datetime, timezone
from fastapi import APIRouter, Body, File, Form, HTTPException, UploadFile
from pydantic import BaseModel

from app.engine.verifier import compare_scans
from app.ingestion.zip_guard import load_local_directory, safe_extract_zip
from app.models.scan import VerificationResult
from app.routes.deps import get_orchestrator, get_sample_dir, get_store, resolve_policy

router = APIRouter(prefix="/api", tags=["verification"])


class CompareScansRequest(BaseModel):
    baseline_scan_id: str
    verified_scan_id: str


@router.post("/scans/{baseline_scan_id}/verify", response_model=VerificationResult, status_code=201)
async def verify_remediation(
    baseline_scan_id: str,
    file: UploadFile | None = File(default=None),
    sample_id: str | None = Form(default=None),
    skip_symlinks: bool = Form(default=False),
) -> VerificationResult:
    store = get_store()
    baseline = store.get_scan(baseline_scan_id)
    if baseline is None:
        raise HTTPException(status_code=404, detail=f"Baseline scan '{baseline_scan_id}' not found.")

    if (file is None and not sample_id) or (file is not None and sample_id):
        raise HTTPException(
            status_code=400,
            detail="Provide either a corrected ZIP 'file' or a 'sample_id'.",
        )

    policy = resolve_policy(baseline.policy_id)
    orch = get_orchestrator()

    if sample_id:
        loaded_repo = load_local_directory(get_sample_dir(sample_id))
        verified_scan = orch.run_scan(
            loaded_repo=loaded_repo,
            target_name=sample_id,
            policy=policy,
        )
    else:
        assert file is not None
        zip_bytes = await file.read()
        with safe_extract_zip(zip_bytes, skip_symlinks=skip_symlinks) as loaded_repo:
            verified_scan = orch.run_scan(
                loaded_repo=loaded_repo,
                target_name=file.filename or "corrected_repo.zip",
                policy=policy,
            )

    diff = compare_scans(baseline, verified_scan)
    store.save_verification(diff, datetime.now(timezone.utc).isoformat())
    return diff


@router.post("/verify/compare", response_model=VerificationResult)
def compare_existing_scans(payload: CompareScansRequest = Body(...)) -> VerificationResult:
    """Compare any two previously recorded scans from SQLite history."""
    store = get_store()
    baseline = store.get_scan(payload.baseline_scan_id)
    verified = store.get_scan(payload.verified_scan_id)
    if baseline is None:
        raise HTTPException(
            status_code=404,
            detail=f"Baseline scan '{payload.baseline_scan_id}' not found.",
        )
    if verified is None:
        raise HTTPException(
            status_code=404,
            detail=f"Verified scan '{payload.verified_scan_id}' not found.",
        )
    diff = compare_scans(baseline, verified)
    store.save_verification(diff, datetime.now(timezone.utc).isoformat())
    return diff
