"""Configurable release readiness policy schema."""

from pydantic import BaseModel, Field


class PolicyConfig(BaseModel):
    """Defines blocking and warning thresholds for the Release Readiness Gate."""

    policy_id: str
    name: str
    description: str
    max_critical: int = Field(default=0, ge=0)
    max_high: int = Field(default=0, ge=0)
    max_medium: int = Field(default=0, ge=0)
    block_on_secrets: bool = True
    block_on_critical_correlation: bool = True
    block_on_verified_high_advisory: bool = True
    block_test_context: bool = False
    downgrade_test_context: bool = True
    warn_on_unpinned_deps: bool = True
    allow_info_on_pass: bool = True
