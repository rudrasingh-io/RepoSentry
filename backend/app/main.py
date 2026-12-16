"""RepoSentry FastAPI application entrypoint."""

import os
from pathlib import Path
from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.config import PROJECT_ROOT
from app.engine.policy_engine import load_policies
from app.ingestion.zip_guard import ZipSecurityError
from app.routes import policies, scans, verify
from app.routes.deps import get_advisory_count

app = FastAPI(
    title="RepoSentry API",
    version="1.0.0",
    description="Deterministic pre-deployment security auditing platform and Release Readiness Gate.",
)

_DEFAULT_CORS = "http://localhost:5173,http://127.0.0.1:5173"
_CORS_ORIGINS = [
    origin.strip()
    for origin in os.getenv("REPOSENTRY_CORS_ORIGINS", _DEFAULT_CORS).split(",")
    if origin.strip()
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=_CORS_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next) -> Response:
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


@app.exception_handler(ZipSecurityError)
async def zip_security_exception_handler(_request: Request, exc: ZipSecurityError) -> JSONResponse:
    status_code = 413 if exc.error_code in ("ZIP_SIZE_EXCEEDED", "ZIP_BOMB_DETECTED") else 400
    return JSONResponse(
        status_code=status_code,
        content={"error_code": exc.error_code, "detail": exc.detail},
    )


@app.get("/api/health")
def health() -> dict:
    return {
        "status": "ok",
        "advisory_count": get_advisory_count(),
        "policies": list(load_policies().keys()),
    }


app.include_router(policies.router)
app.include_router(scans.router)
app.include_router(verify.router)

FRONTEND_DIST_DIR = (PROJECT_ROOT / "frontend" / "dist").resolve()
if (FRONTEND_DIST_DIR / "index.html").is_file():
    if (FRONTEND_DIST_DIR / "assets").is_dir():
        app.mount(
            "/assets",
            StaticFiles(directory=str(FRONTEND_DIST_DIR / "assets")),
            name="frontend-assets",
        )

    @app.get("/{full_path:path}", include_in_schema=False)
    async def serve_spa(full_path: str) -> Response:
        if full_path.startswith("api/"):
            return JSONResponse(status_code=404, content={"detail": "Not Found"})
        candidate = (FRONTEND_DIST_DIR / full_path).resolve()
        if full_path and candidate.is_relative_to(FRONTEND_DIST_DIR) and candidate.is_file():
            return FileResponse(candidate)
        return FileResponse(FRONTEND_DIST_DIR / "index.html")
