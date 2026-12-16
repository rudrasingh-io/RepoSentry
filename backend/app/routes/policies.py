"""Policy and sample repository endpoints."""

from fastapi import APIRouter

from app.engine.policy_engine import load_policies
from app.models.policy import PolicyConfig
from app.models.scan import SampleRepoMeta
from app.routes.deps import SAMPLE_CATALOG

router = APIRouter(prefix="/api", tags=["policies"])


@router.get("/policies", response_model=list[PolicyConfig])
def list_policies() -> list[PolicyConfig]:
    return list(load_policies().values())


@router.get("/samples", response_model=list[SampleRepoMeta])
def list_samples() -> list[SampleRepoMeta]:
    return list(SAMPLE_CATALOG.values())
