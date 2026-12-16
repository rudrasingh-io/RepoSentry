"""Repository scanning and report export endpoints."""

from fastapi import APIRouter, Body, File, Form, HTTPException, Query, UploadFile
from fastapi.responses import JSONResponse, PlainTextResponse

from app.engine.report_builder import build_json_report, build_markdown_report
from app.ingestion.zip_guard import load_local_directory, safe_extract_zip
from app.models.policy import PolicyConfig
from app.models.scan import ScanResult, ScanSummary
from app.routes.deps import get_orchestrator, get_sample_dir, get_store, resolve_policy

router = APIRouter(prefix="/api/scans", tags=["scans"])


@router.post("", response_model=ScanResult, status_code=201)
async def create_scan(
    file: UploadFile | None = File(default=None),
    sample_id: str | None = Form(default=None),
    policy_id: str = Form(default="strict_prod"),
    custom_policy_json: str | None = Form(default=None),
    skip_symlinks: bool = Form(default=False),
) -> ScanResult:
    if (file is None and not sample_id) or (file is not None and sample_id):
        raise HTTPException(
            status_code=400,
            detail="Provide either a ZIP 'file' upload or a 'sample_id', not both.",
        )

    policy = resolve_policy(policy_id, custom_policy_json)
    orch = get_orchestrator()

    if sample_id:
        sample_dir = get_sample_dir(sample_id)
        loaded_repo = load_local_directory(sample_dir)
        return orch.run_scan(
            loaded_repo=loaded_repo,
            target_name=sample_id,
            policy=policy,
        )

    assert file is not None
    zip_bytes = await file.read()
    target_name = file.filename or "uploaded_repo.zip"
    with safe_extract_zip(zip_bytes, skip_symlinks=skip_symlinks) as loaded_repo:
        return orch.run_scan(
            loaded_repo=loaded_repo,
            target_name=target_name,
            policy=policy,
        )


@router.get("", response_model=list[ScanSummary])
def list_recent_scans(limit: int = Query(default=25, ge=1, le=100)) -> list[ScanSummary]:
    return get_store().list_scans(limit=limit)


@router.get("/{scan_id}", response_model=ScanResult)
def get_scan(scan_id: str) -> ScanResult:
    scan = get_store().get_scan(scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found.")
    return scan


@router.post("/{scan_id}/evaluate", response_model=ScanResult)
def evaluate_existing_scan(
    scan_id: str,
    policy: PolicyConfig = Body(...),
) -> ScanResult:
    """Re-evaluate an existing scan against custom policy thresholds in real time."""
    scan = get_store().get_scan(scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found.")
    return get_orchestrator().reevaluate_scan(baseline=scan, policy=policy)


@router.get("/{scan_id}/report")
def export_report(
    scan_id: str,
    format: str = Query(default="markdown", pattern="^(markdown|json)$"),
):
    scan = get_store().get_scan(scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found.")

    if format == "json":
        return JSONResponse(
            content=__import__("json").loads(build_json_report(scan)),
            headers={"Content-Disposition": f'attachment; filename="{scan_id}_report.json"'},
        )

    md = build_markdown_report(scan)
    return PlainTextResponse(
        content=md,
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{scan_id}_report.md"'},
    )
