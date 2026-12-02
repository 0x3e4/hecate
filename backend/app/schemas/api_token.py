from __future__ import annotations

from typing import Annotated, Literal

from pydantic import BaseModel, Field, StringConstraints, field_validator, model_validator

from app.schemas._utc import UtcDatetime

SCOPE_SCAN_SUBMIT = "scan:submit"
SCOPE_INVENTORY_REPORT = "inventory:report"
# Push SBOMs (hosts, Kubernetes nodes, NeuVector exports) into SBOM-import targets.
SCOPE_SBOM_IMPORT = "sbom:import"
# Push server lists into the inventory's systems (static exports, Ansible, CMDB jobs).
SCOPE_INVENTORY_SYNC = "inventory:sync"

ApiTokenScope = Literal["scan:submit", "inventory:report", "sbom:import", "inventory:sync"]

# The scopes that write into a scan target, and so the ones target patterns limit.
TARGET_SCOPES = frozenset({SCOPE_SCAN_SUBMIT, SCOPE_SBOM_IMPORT})
MAX_TARGET_PATTERNS = 20
MAX_TARGET_PATTERN_LENGTH = 200


def normalize_target_patterns(patterns: list[str] | None) -> list[str] | None:
    """Trimmed, without blanks and repeats, in the given order; ``None`` when nothing is left."""
    if not patterns:
        return None
    kept: list[str] = []
    for raw in patterns:
        pattern = raw.strip()
        if not pattern or pattern in kept:
            continue
        if len(pattern) > MAX_TARGET_PATTERN_LENGTH:
            raise ValueError(f"a target pattern has at most {MAX_TARGET_PATTERN_LENGTH} characters")
        kept.append(pattern)
    return kept or None


class ApiTokenCreateRequest(BaseModel):
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=64)]
    scopes: list[ApiTokenScope] = Field(min_length=1, max_length=4)
    expires_in_days: int | None = Field(default=None, ge=1, le=3650, alias="expiresInDays")
    targets: list[str] | None = Field(
        default=None,
        max_length=MAX_TARGET_PATTERNS,
        description=(
            "Target id patterns (* and ? as wildcards, case-insensitive) the token may write with "
            "scan:submit and sbom:import. Empty or omitted: any target. A token with patterns runs no checks."
        ),
    )
    model_config = {"populate_by_name": True}

    @field_validator("targets")
    @classmethod
    def _clean_targets(cls, value: list[str] | None) -> list[str] | None:
        return normalize_target_patterns(value)

    @model_validator(mode="after")
    def _targets_need_a_target_scope(self) -> ApiTokenCreateRequest:
        if self.targets and not TARGET_SCOPES.intersection(self.scopes):
            raise ValueError("targets only limit the scan:submit and sbom:import scopes")
        return self


class ApiTokenResponse(BaseModel):
    id: str
    name: str
    token_prefix: str = Field(alias="tokenPrefix", serialization_alias="tokenPrefix")
    scopes: list[str]
    created_at: UtcDatetime = Field(alias="createdAt", serialization_alias="createdAt")
    expires_at: UtcDatetime | None = Field(default=None, alias="expiresAt", serialization_alias="expiresAt")
    last_used_at: UtcDatetime | None = Field(default=None, alias="lastUsedAt", serialization_alias="lastUsedAt")
    expired: bool = False
    targets: list[str] | None = Field(
        default=None, description="Target id patterns the token is limited to; null = any target"
    )
    model_config = {"populate_by_name": True}


class ApiTokenCreatedResponse(ApiTokenResponse):
    """The one response that carries the token itself. Only its hash is stored."""

    token: str


class ApiTokenListResponse(BaseModel):
    items: list[ApiTokenResponse]
