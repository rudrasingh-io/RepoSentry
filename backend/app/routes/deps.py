"""Shared application dependencies and sample repository catalog."""

import json
from fastapi import HTTPException

from app.config import ADVISORIES_PATH, DB_PATH, SAMPLE_REPOS_DIR
from app.engine.orchestrator import ScanOrchestrator
from app.engine.policy_engine import load_policies
from app.models.policy import PolicyConfig
from app.models.scan import ReleaseDecision, SampleRepoMeta
from app.storage.sqlite_store import SQLiteStore

SAMPLE_CATALOG: dict[str, SampleRepoMeta] = {
    "sample_01_vulnerable_app": SampleRepoMeta(
        sample_id="sample_01_vulnerable_app",
        name="01 · Vulnerable Pre-Deploy App (BLOCKED)",
        description="Contains exposed credentials, SQLi/eval/shell sinks, root Dockerfile, unpinned/CVE dependencies, and risky GitHub Actions.",
        expected_outcome_strict=ReleaseDecision.BLOCKED,
    ),
    "sample_02_test_fixtures_only": SampleRepoMeta(
        sample_id="sample_02_test_fixtures_only",
        name="02 · Clean App + Test Fixtures Only (WARNING)",
        description="Production code and container config are hardened; synthetic credential & md5 fixtures reside strictly inside tests/.",
        expected_outcome_strict=ReleaseDecision.WARNING,
    ),
    "sample_03_remediated_app": SampleRepoMeta(
        sample_id="sample_03_remediated_app",
        name="03 · Remediated Release Candidate (PASS)",
        description="Remediated counterpart of Sample 01 with env-based secrets, parameterized SQL, non-root Dockerfile, SHA-pinned CI, and patched dependencies.",
        expected_outcome_strict=ReleaseDecision.PASS,
    ),
    "sample_04_polyglot_microservice": SampleRepoMeta(
        sample_id="sample_04_polyglot_microservice",
        name="04 · Polyglot Cloud Microservice (BLOCKED)",
        description="Full-stack FastAPI + Node/npm service with package-lock.json transitive CVEs, Docker Compose privileged mode, unsafe YAML deserialization, and test fixtures.",
        expected_outcome_strict=ReleaseDecision.BLOCKED,
    ),
}

_store: SQLiteStore | None = None


def get_store() -> SQLiteStore:
    global _store
    if _store is None:
        _store = SQLiteStore(DB_PATH)
    return _store


def get_orchestrator() -> ScanOrchestrator:
    return ScanOrchestrator(get_store())


def resolve_policy(policy_id: str, custom_policy_json: str | None = None) -> PolicyConfig:
    if custom_policy_json:
        try:
            return PolicyConfig.model_validate_json(custom_policy_json)
        except Exception as exc:
            raise HTTPException(status_code=422, detail=f"Invalid custom_policy_json: {exc}") from exc

    policies = load_policies()
    if policy_id not in policies:
        raise HTTPException(status_code=404, detail=f"Unknown policy_id: {policy_id}")
    return policies[policy_id]


def get_advisory_count() -> int:
    data = json.loads(ADVISORIES_PATH.read_text(encoding="utf-8"))
    return len(data.get("advisories", []))


def get_sample_dir(sample_id: str):
    if sample_id not in SAMPLE_CATALOG:
        raise HTTPException(status_code=404, detail=f"Unknown sample_id: {sample_id}")
    return SAMPLE_REPOS_DIR / sample_id
