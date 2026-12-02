"""Systems in the inventory: servers, VMs, Kubernetes nodes and other things you run.

A system is the place; what runs on it is evidence attached to it: the
packages of its latest SBOM or scanner report (an SBOM-import scan target,
``targetId``) and the inventory products linked to it (``systemIds`` on the
item). See app/services/inventory_system_service.py.
"""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field, field_validator

from app.services.inventory_system_lists import MAX_LINK_LENGTH, clean_link

from app.schemas._utc import UtcDatetime
from app.schemas.scan import ScanSummarySchema, TargetExposure, TargetKind

# reporting: an SBOM or report arrived within the stale window; stale: the last
# one is older; never: nothing has arrived (no linked target, or no scan yet).
ReportStatus = Literal["reporting", "stale", "never"]
SystemSource = Literal["manual", "sbom-import", "list"]
ListMode = Literal["merge", "replace"]
ListFormat = Literal["csv", "text", "ansible-ini", "ansible-yaml", "ansible-json", "netbox", "json"]
_SOURCE_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,63}$"

_MAX_GROUPS = 20


def _link(value: str | None) -> str | None:
    """Blank clears it; anything but an http(s) address without credentials is refused."""
    if value is None or not value.strip():
        return None
    link = clean_link(value)
    if link is None:
        raise ValueError("link must be an http(s) address without credentials")
    return link


def _clean_groups(values: list[str] | None) -> list[str] | None:
    if values is None:
        return None
    out: list[str] = []
    for value in values:
        text = value.strip()[:60] if isinstance(value, str) else ""
        if text and text.casefold() not in {g.casefold() for g in out}:
            out.append(text)
    return out[:_MAX_GROUPS]


class InventorySystemCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=200, description="Host name or FQDN; unique, case-insensitive")
    kind: TargetKind | None = Field(default=None, description="host, kubernetes-node, container or other")
    exposure: TargetExposure | None = Field(default=None, description="internet or internal")
    environment: str | None = Field(default=None, max_length=50)
    owner: str | None = Field(default=None, max_length=200)
    notes: str | None = Field(default=None, max_length=2000)
    groups: list[str] = Field(default_factory=list, description="Free labels: cluster, site, team")
    link: str | None = Field(
        default=None, max_length=MAX_LINK_LENGTH,
        description="A page about the system elsewhere, such as its NetBox device (http or https)",
    )
    product_ids: list[str] | None = Field(
        default=None, alias="productIds", serialization_alias="productIds", max_length=1000,
        description="Inventory products that run on the system (item ids); unknown ids are ignored",
    )

    model_config = {"populate_by_name": True}

    @field_validator("name")
    @classmethod
    def _strip_name(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("name must not be blank")
        return value

    @field_validator("groups")
    @classmethod
    def _groups(cls, value: list[str]) -> list[str]:
        return _clean_groups(value) or []

    @field_validator("link")
    @classmethod
    def _check_link(cls, value: str | None) -> str | None:
        return _link(value)


class InventorySystemUpdateRequest(BaseModel):
    """Partial update. ``null`` clears kind, exposure, environment, owner and notes."""

    name: str | None = Field(default=None, min_length=1, max_length=200)
    kind: TargetKind | None = None
    exposure: TargetExposure | None = None
    environment: str | None = Field(default=None, max_length=50)
    owner: str | None = Field(default=None, max_length=200)
    notes: str | None = Field(default=None, max_length=2000)
    groups: list[str] | None = None
    link: str | None = Field(default=None, max_length=MAX_LINK_LENGTH, description="null or blank clears it")
    product_ids: list[str] | None = Field(
        default=None, alias="productIds", serialization_alias="productIds", max_length=1000,
        description="Replaces the inventory products linked to the system (item ids; [] unlinks all); "
                    "unknown ids are ignored. Omit to keep the links.",
    )

    model_config = {"populate_by_name": True}

    @field_validator("name")
    @classmethod
    def _strip_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        if not value:
            raise ValueError("name must not be blank")
        return value

    @field_validator("groups")
    @classmethod
    def _groups(cls, value: list[str] | None) -> list[str] | None:
        return _clean_groups(value)

    @field_validator("link")
    @classmethod
    def _check_link(cls, value: str | None) -> str | None:
        return _link(value)


class InventorySystemProduct(BaseModel):
    id: str
    name: str
    version: str


class InventorySystemResponse(BaseModel):
    id: str
    name: str
    kind: TargetKind | None = None
    exposure: TargetExposure | None = None
    environment: str | None = None
    owner: str | None = None
    notes: str | None = None
    groups: list[str] = Field(default_factory=list)
    link: str | None = Field(default=None, description="A page about the system elsewhere, such as its NetBox device")
    source: SystemSource = "manual"
    target_id: str | None = Field(
        default=None, alias="targetId", serialization_alias="targetId",
        description="The SBOM-import target holding the system's package list, findings and history",
    )
    last_report_at: UtcDatetime | None = Field(
        default=None, alias="lastReportAt", serialization_alias="lastReportAt",
        description="When the last SBOM or scanner report arrived",
    )
    report_status: ReportStatus = Field(default="never", alias="reportStatus", serialization_alias="reportStatus")
    latest_scan_id: str | None = Field(default=None, alias="latestScanId", serialization_alias="latestScanId")
    latest_summary: ScanSummarySchema | None = Field(
        default=None, alias="latestSummary", serialization_alias="latestSummary",
    )
    products: list[InventorySystemProduct] = Field(
        default_factory=list, description="Inventory products linked to this system",
    )
    list_sources: list[str] = Field(
        default_factory=list, alias="listSources", serialization_alias="listSources",
        description="The system lists that name this system (import source names)",
    )
    retired_at: UtcDatetime | None = Field(
        default=None, alias="retiredAt", serialization_alias="retiredAt",
        description="Set when the last list naming the system dropped it; cleared when a list or a push names it again",
    )
    created_at: UtcDatetime = Field(alias="createdAt", serialization_alias="createdAt")
    updated_at: UtcDatetime = Field(alias="updatedAt", serialization_alias="updatedAt")

    model_config = {"populate_by_name": True}


class InventorySystemListResponse(BaseModel):
    total: int
    stale_after_days: int = Field(alias="staleAfterDays", serialization_alias="staleAfterDays")
    items: list[InventorySystemResponse]

    model_config = {"populate_by_name": True}


class InventorySystemImportRequest(BaseModel):
    """A system list to apply (``POST /inventory/systems/import``)."""

    content: str = Field(min_length=1, max_length=5 * 1024 * 1024, description="The list as text")
    format: ListFormat | None = Field(default=None, description="Detected when omitted")
    source: str = Field(
        default="upload", pattern=_SOURCE_PATTERN,
        description="Name of the list (e.g. ansible-prod); replace mode only retires systems this source named",
    )
    mode: ListMode = Field(
        default="merge",
        description="merge adds and updates; replace also retires the systems this source named before and no longer does",
    )
    dry_run: bool = Field(default=False, alias="dryRun", serialization_alias="dryRun", description="Report, change nothing")
    force: bool = Field(
        default=False, description="Allow a replace that retires more than half of the source's systems",
    )

    model_config = {"populate_by_name": True}


class ListSkip(BaseModel):
    where: str
    reason: str


class InventorySystemImportResponse(BaseModel):
    format: ListFormat
    source: str
    mode: ListMode
    dry_run: bool = Field(alias="dryRun", serialization_alias="dryRun")
    listed: int = Field(description="Distinct systems the list names")
    created: list[str] = Field(description="Names of systems added (at most 200 listed)")
    updated: list[str] = Field(description="Names of systems whose fields or groups changed (at most 200)")
    retired: list[str] = Field(description="Names of systems retired: named by this source before, not now (at most 200)")
    restored: list[str] = Field(description="Names of retired systems the list names again (at most 200)")
    created_count: int = Field(alias="createdCount", serialization_alias="createdCount")
    updated_count: int = Field(alias="updatedCount", serialization_alias="updatedCount")
    unchanged_count: int = Field(alias="unchangedCount", serialization_alias="unchangedCount")
    retired_count: int = Field(alias="retiredCount", serialization_alias="retiredCount")
    restored_count: int = Field(alias="restoredCount", serialization_alias="restoredCount")
    skipped: list[ListSkip] = Field(description="Lines or values that were left out, and why (at most 200)")

    model_config = {"populate_by_name": True}


# ---------------------------------------------------------------- list sources
# System lists Hecate fetches itself on a schedule (System -> Data); see
# app/services/inventory_list_source_service.py.

ListSourceStatus = Literal["ok", "error"]
_HEADER_NAME_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9-]{0,63}$"
# Headers httpx sets itself or that would change what the request is.
_RESERVED_HEADERS = {"host", "content-length", "transfer-encoding", "connection", "cookie", "user-agent", "accept"}


def _header_name(value: str | None) -> str | None:
    if value is None:
        return None
    if value.casefold() in _RESERVED_HEADERS:
        raise ValueError(f"{value} can't be used as the credential header")
    return value


class InventoryListSourceCreateRequest(BaseModel):
    source: str = Field(
        pattern=_SOURCE_PATTERN,
        description="List name the systems carry (e.g. netbox); replace mode only retires systems this name listed",
    )
    url: str = Field(min_length=1, max_length=2048, description="http(s) URL without credentials in it")
    format: ListFormat | None = Field(default=None, description="Detected on every fetch when omitted")
    mode: ListMode = "merge"
    interval_minutes: int = Field(
        default=60, ge=15, le=10080, alias="intervalMinutes", serialization_alias="intervalMinutes",
    )
    enabled: bool = True
    auth_header_name: str | None = Field(
        default=None, pattern=_HEADER_NAME_PATTERN, alias="authHeaderName", serialization_alias="authHeaderName",
        description="Header that carries the credential, e.g. Authorization; https only",
    )
    auth_header_value: str | None = Field(
        default=None, max_length=4096, alias="authHeaderValue", serialization_alias="authHeaderValue",
        description="Its value, e.g. 'Token abc'. Stored, never returned",
    )

    model_config = {"populate_by_name": True}

    @field_validator("auth_header_name")
    @classmethod
    def _check_header(cls, value: str | None) -> str | None:
        return _header_name(value)


class InventoryListSourceUpdateRequest(BaseModel):
    """Partial update. ``authHeaderValue: ""`` removes the credential."""

    source: str | None = Field(default=None, pattern=_SOURCE_PATTERN)
    url: str | None = Field(default=None, min_length=1, max_length=2048)
    format: ListFormat | None = None
    mode: ListMode | None = None
    interval_minutes: int | None = Field(
        default=None, ge=15, le=10080, alias="intervalMinutes", serialization_alias="intervalMinutes",
    )
    enabled: bool | None = None
    auth_header_name: str | None = Field(
        default=None, pattern=_HEADER_NAME_PATTERN, alias="authHeaderName", serialization_alias="authHeaderName",
    )
    auth_header_value: str | None = Field(
        default=None, max_length=4096, alias="authHeaderValue", serialization_alias="authHeaderValue",
    )

    model_config = {"populate_by_name": True}

    @field_validator("auth_header_name")
    @classmethod
    def _check_header(cls, value: str | None) -> str | None:
        return _header_name(value)


class InventoryListSourceResult(BaseModel):
    """Counts of the last fetch that was applied."""

    format: ListFormat
    listed: int
    created_count: int = Field(alias="createdCount", serialization_alias="createdCount")
    updated_count: int = Field(alias="updatedCount", serialization_alias="updatedCount")
    unchanged_count: int = Field(alias="unchangedCount", serialization_alias="unchangedCount")
    retired_count: int = Field(alias="retiredCount", serialization_alias="retiredCount")
    restored_count: int = Field(alias="restoredCount", serialization_alias="restoredCount")
    skipped_count: int = Field(alias="skippedCount", serialization_alias="skippedCount")

    model_config = {"populate_by_name": True}


class InventoryListSourceResponse(BaseModel):
    id: str
    source: str
    url: str = Field(description="Query values named like a key or token come back masked")
    format: ListFormat | None = None
    mode: ListMode
    interval_minutes: int = Field(alias="intervalMinutes", serialization_alias="intervalMinutes")
    enabled: bool
    auth_header_name: str | None = Field(default=None, alias="authHeaderName", serialization_alias="authHeaderName")
    auth_set: bool = Field(alias="authSet", serialization_alias="authSet", description="A credential is stored")
    last_run_at: UtcDatetime | None = Field(default=None, alias="lastRunAt", serialization_alias="lastRunAt")
    last_status: ListSourceStatus | None = Field(default=None, alias="lastStatus", serialization_alias="lastStatus")
    last_error_kind: str | None = Field(default=None, alias="lastErrorKind", serialization_alias="lastErrorKind")
    last_error: str | None = Field(default=None, alias="lastError", serialization_alias="lastError")
    last_result: InventoryListSourceResult | None = Field(
        default=None, alias="lastResult", serialization_alias="lastResult",
    )
    next_run_at: UtcDatetime | None = Field(
        default=None, alias="nextRunAt", serialization_alias="nextRunAt",
        description="When the scheduler fetches it next (null while switched off)",
    )
    created_at: UtcDatetime = Field(alias="createdAt", serialization_alias="createdAt")
    updated_at: UtcDatetime = Field(alias="updatedAt", serialization_alias="updatedAt")

    model_config = {"populate_by_name": True}


class InventoryListSourceListResponse(BaseModel):
    items: list[InventoryListSourceResponse]
    allow_private_hosts: bool = Field(alias="allowPrivateHosts", serialization_alias="allowPrivateHosts")

    model_config = {"populate_by_name": True}


class InventoryListSourcePullRequest(BaseModel):
    dry_run: bool = Field(default=False, alias="dryRun", serialization_alias="dryRun", description="Fetch and report, change nothing")
    force: bool = Field(default=False, description="Apply a replace that retires more than half of the source's systems")

    model_config = {"populate_by_name": True}


class InventoryListSourcePullResponse(BaseModel):
    ok: bool
    error_kind: str | None = Field(default=None, alias="errorKind", serialization_alias="errorKind")
    error: str | None = None
    result: InventorySystemImportResponse | None = None
    source: InventoryListSourceResponse

    model_config = {"populate_by_name": True}
