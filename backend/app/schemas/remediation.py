from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from app.schemas._utc import UtcDatetime

RemediationTier = Literal["kev", "critical", "high", "medium", "low"]
RemediationState = Literal["overdue", "due_soon", "open", "resolved"]


class RemediationItemResponse(BaseModel):
    id: str
    source: Literal["scan", "inventory"]
    where_id: str = Field(alias="whereId", serialization_alias="whereId")
    where_name: str = Field(alias="whereName", serialization_alias="whereName")
    group: str | None = None
    vuln_id: str = Field(alias="vulnId", serialization_alias="vulnId")
    package: str = ""
    version: str = ""
    severity: str | None = None
    cvss: float | None = None
    epss: float | None = None
    kev: bool = False
    kev_date: UtcDatetime | None = Field(default=None, alias="kevDate", serialization_alias="kevDate")
    internet: bool = False
    title: str | None = None
    fix_version: str | None = Field(default=None, alias="fixVersion", serialization_alias="fixVersion")
    detail: str | None = None
    tier: RemediationTier
    state: RemediationState
    first_seen_at: UtcDatetime = Field(alias="firstSeenAt", serialization_alias="firstSeenAt")
    due_at: UtcDatetime = Field(alias="dueAt", serialization_alias="dueAt")
    resolved_at: UtcDatetime | None = Field(default=None, alias="resolvedAt", serialization_alias="resolvedAt")

    model_config = {"populate_by_name": True}


class RemediationStats(BaseModel):
    open: int = 0
    overdue: int = 0
    due_soon: int = Field(default=0, alias="dueSoon", serialization_alias="dueSoon")
    resolved_30d: int = Field(default=0, alias="resolved30d", serialization_alias="resolved30d")

    model_config = {"populate_by_name": True}


class RemediationListResponse(BaseModel):
    total: int
    items: list[RemediationItemResponse]
    stats: RemediationStats
    last_sync_at: UtcDatetime | None = Field(default=None, alias="lastSyncAt", serialization_alias="lastSyncAt")

    model_config = {"populate_by_name": True}


class RemediationPolicy(BaseModel):
    """Days to fix per tier. KEV counts from the listing when that came later."""

    kev: int = Field(ge=1, le=3650)
    critical: int = Field(ge=1, le=3650)
    high: int = Field(ge=1, le=3650)
    medium: int = Field(ge=1, le=3650)
    low: int = Field(ge=1, le=3650)


class RemediationRefreshResponse(BaseModel):
    open: int
    written: int
    resolved: int
    seconds: float
