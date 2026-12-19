from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from app.schemas._utc import UtcDatetime


class CsafSourceRequest(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    url: str = Field(min_length=1, max_length=500)
    enabled: bool = True
    allow_green: bool = Field(default=False, alias="allowGreen", serialization_alias="allowGreen")

    model_config = {"populate_by_name": True}


class CsafSourceUpdateRequest(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    url: str | None = Field(default=None, min_length=1, max_length=500)
    enabled: bool | None = None
    allow_green: bool | None = Field(default=None, alias="allowGreen", serialization_alias="allowGreen")

    model_config = {"populate_by_name": True}


class CsafRunResult(BaseModel):
    listed: int = 0
    new: int = 0
    updated: int = 0
    unchanged: int = 0
    skipped: int = 0
    failed: int = 0
    pending: int = 0

    model_config = {"populate_by_name": True}


class CsafSourceResponse(BaseModel):
    id: str
    name: str
    url: str
    enabled: bool
    allow_green: bool = Field(alias="allowGreen", serialization_alias="allowGreen")
    publisher: str | None = None
    documents: int = 0
    last_run_at: UtcDatetime | None = Field(default=None, alias="lastRunAt", serialization_alias="lastRunAt")
    last_status: str | None = Field(default=None, alias="lastStatus", serialization_alias="lastStatus")
    last_error_kind: str | None = Field(default=None, alias="lastErrorKind", serialization_alias="lastErrorKind")
    last_error: str | None = Field(default=None, alias="lastError", serialization_alias="lastError")
    last_result: CsafRunResult | None = Field(default=None, alias="lastResult", serialization_alias="lastResult")
    created_at: UtcDatetime | None = Field(default=None, alias="createdAt", serialization_alias="createdAt")

    model_config = {"populate_by_name": True}


class CsafSourceListResponse(BaseModel):
    items: list[CsafSourceResponse]
    enabled: bool
    initial_days: int = Field(alias="initialDays", serialization_alias="initialDays")

    model_config = {"populate_by_name": True}


class CsafPreset(BaseModel):
    id: str
    name: str
    url: str
    group: Literal["coordinator", "software", "industrial"]
    note: str | None = None


class CsafPullResponse(BaseModel):
    ok: bool
    error_kind: str | None = Field(default=None, alias="errorKind", serialization_alias="errorKind")
    error: str | None = None
    result: CsafRunResult | None = None
    source: CsafSourceResponse | None = None

    model_config = {"populate_by_name": True}


class CsafInventoryMatch(BaseModel):
    item_id: str = Field(alias="itemId", serialization_alias="itemId")
    name: str
    version: str

    model_config = {"populate_by_name": True}


class CsafStatement(BaseModel):
    """What one CSAF document says about one product for one CVE."""

    status: str
    vendor: str
    product: str
    version: str = ""
    range: str = ""
    fix: str = ""
    severity: str | None = None
    score: float | None = None
    inventory: list[CsafInventoryMatch] = Field(default_factory=list)


class CsafDocumentStatements(BaseModel):
    doc_id: str = Field(alias="docId", serialization_alias="docId")
    tracking_id: str = Field(alias="trackingId", serialization_alias="trackingId")
    title: str
    publisher: str
    source: str
    url: str | None = None
    current_release: UtcDatetime | None = Field(default=None, alias="currentRelease", serialization_alias="currentRelease")
    statements: list[CsafStatement]
    more: int = 0

    model_config = {"populate_by_name": True}


class CsafVulnerabilityResponse(BaseModel):
    vuln_id: str = Field(alias="vulnId", serialization_alias="vulnId")
    documents: list[CsafDocumentStatements]

    model_config = {"populate_by_name": True}


class CsafAdvisoryRef(BaseModel):
    """A CSAF advisory that says an inventory item's version is affected."""

    publisher: str
    title: str
    tracking_id: str = Field(alias="trackingId", serialization_alias="trackingId")
    url: str | None = None
    product: str
    fix: str = ""

    model_config = {"populate_by_name": True}
