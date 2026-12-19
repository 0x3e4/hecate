from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field, field_validator

from app.schemas._utc import UtcDatetime

StatusAdapter = Literal["statuspage", "feed", "microsoft"]
ServiceState = Literal["operational", "maintenance", "minor", "major", "critical", "unknown"]
ServiceEventKind = Literal["incident", "maintenance", "security", "mention"]


def _clean_list(values: list[str] | None, limit: int, max_len: int) -> list[str] | None:
    if values is None:
        return None
    cleaned: list[str] = []
    for value in values:
        value = " ".join(str(value).split())[:max_len]
        if value and value.casefold() not in {v.casefold() for v in cleaned}:
            cleaned.append(value)
    if len(cleaned) > limit:
        raise ValueError(f"at most {limit} entries")
    return cleaned


class ServiceSecurityFeed(BaseModel):
    url: str = Field(min_length=1, max_length=500)
    # Only items carrying this RSS/Atom category (a blog's "Security" posts).
    category: str | None = Field(default=None, max_length=100)
    model_config = {"populate_by_name": True}

    @field_validator("category")
    @classmethod
    def _category(cls, value: str | None) -> str | None:
        return value.strip() or None if value else None


class ServiceCsafLink(BaseModel):
    """A CSAF source (System → Data) read as security notices of this service."""

    source_id: str = Field(min_length=1, max_length=60, alias="sourceId", serialization_alias="sourceId")
    products: list[str] = Field(
        default_factory=list,
        description="Product names looked for in the documents' product trees, whole words; "
        "empty = the service's terms, else its name.",
    )
    model_config = {"populate_by_name": True}

    @field_validator("products")
    @classmethod
    def _products(cls, value: list[str]) -> list[str]:
        return _clean_list(value, 20, 100) or []


class ServiceCsafState(ServiceCsafLink):
    source_name: str | None = Field(
        default=None, alias="sourceName", serialization_alias="sourceName",
        description="None when the CSAF source was removed.",
    )
    checked_at: UtcDatetime | None = Field(default=None, alias="checkedAt", serialization_alias="checkedAt")
    error_kind: str | None = Field(default=None, alias="errorKind", serialization_alias="errorKind")
    items: int | None = Field(default=None, description="Documents that name the products, in the retention window.")


class _ServiceFields(BaseModel):
    catalog_id: str | None = Field(default=None, max_length=60, alias="catalogId", serialization_alias="catalogId")
    vendor: str | None = Field(default=None, max_length=100)
    status_url: str | None = Field(default=None, max_length=500, alias="statusUrl", serialization_alias="statusUrl")
    status_adapter: StatusAdapter | None = Field(
        default=None, alias="statusAdapter", serialization_alias="statusAdapter"
    )
    components: list[str] | None = Field(
        default=None, description="Components to follow; empty = every incident of the service counts."
    )
    security_feeds: list[ServiceSecurityFeed] | None = Field(
        default=None, max_length=5, alias="securityFeeds", serialization_alias="securityFeeds"
    )
    csaf_sources: list[ServiceCsafLink] | None = Field(
        default=None, max_length=3, alias="csafSources", serialization_alias="csafSources"
    )
    terms: list[str] | None = Field(
        default=None, description="Words looked for in CERT advisory titles; empty = the service name."
    )
    owner: str | None = Field(default=None, max_length=100)
    notes: str | None = Field(default=None, max_length=2000)
    critical: bool | None = Field(default=None, description="Business critical: incidents show under Needs attention.")
    model_config = {"populate_by_name": True}

    @field_validator("components")
    @classmethod
    def _components(cls, value: list[str] | None) -> list[str] | None:
        return _clean_list(value, 200, 200)

    @field_validator("terms")
    @classmethod
    def _terms(cls, value: list[str] | None) -> list[str] | None:
        return _clean_list(value, 10, 60)

    @field_validator("status_url", "vendor", "owner", "catalog_id")
    @classmethod
    def _strip(cls, value: str | None) -> str | None:
        return value.strip() or None if value is not None else None


class FollowedServiceCreateRequest(_ServiceFields):
    name: str = Field(min_length=1, max_length=100)

    @field_validator("name")
    @classmethod
    def _name(cls, value: str) -> str:
        value = " ".join(value.split())
        if not value:
            raise ValueError("name is required")
        return value


class FollowedServiceUpdateRequest(_ServiceFields):
    """Partial: fields left out stay. ``statusUrl: null`` removes the status page."""

    name: str | None = Field(default=None, min_length=1, max_length=100)


class ServiceComponentState(BaseModel):
    name: str
    status: str


class ServiceFeedState(BaseModel):
    url: str
    category: str | None = None
    checked_at: UtcDatetime | None = Field(default=None, alias="checkedAt", serialization_alias="checkedAt")
    error_kind: str | None = Field(default=None, alias="errorKind", serialization_alias="errorKind")
    error: str | None = None
    items: int | None = Field(default=None, description="Items the last read kept (after the category filter).")
    model_config = {"populate_by_name": True}


class ServiceEventResponse(BaseModel):
    id: str
    service_id: str = Field(alias="serviceId", serialization_alias="serviceId")
    service_name: str | None = Field(default=None, alias="serviceName", serialization_alias="serviceName")
    kind: ServiceEventKind
    title: str
    url: str | None = None
    status: str | None = None
    impact: str | None = None
    severity: str | None = None
    components: list[str] = Field(default_factory=list)
    cve_ids: list[str] = Field(default_factory=list, alias="cveIds", serialization_alias="cveIds")
    origin: str | None = Field(default=None, description="Feed URL of a notice, advisory feed of a mention.")
    started_at: UtcDatetime | None = Field(default=None, alias="startedAt", serialization_alias="startedAt")
    updated_at: UtcDatetime | None = Field(default=None, alias="updatedAt", serialization_alias="updatedAt")
    resolved_at: UtcDatetime | None = Field(default=None, alias="resolvedAt", serialization_alias="resolvedAt")
    latest_update: str = Field(default="", alias="latestUpdate", serialization_alias="latestUpdate")
    resolved: bool = True
    open: bool = False
    upcoming: bool = False
    affects_followed: bool = Field(default=True, alias="affectsFollowed", serialization_alias="affectsFollowed")
    first_seen_at: UtcDatetime | None = Field(default=None, alias="firstSeenAt", serialization_alias="firstSeenAt")
    model_config = {"populate_by_name": True}


class FollowedServiceResponse(BaseModel):
    id: str
    name: str
    catalog_id: str | None = Field(default=None, alias="catalogId", serialization_alias="catalogId")
    vendor: str | None = None
    status_url: str | None = Field(default=None, alias="statusUrl", serialization_alias="statusUrl")
    status_adapter: StatusAdapter | None = Field(default=None, alias="statusAdapter", serialization_alias="statusAdapter")
    components: list[str] = Field(default_factory=list)
    security_feeds: list[ServiceSecurityFeed] = Field(
        default_factory=list, alias="securityFeeds", serialization_alias="securityFeeds"
    )
    terms: list[str] = Field(default_factory=list)
    owner: str | None = None
    notes: str | None = None
    critical: bool = False
    state: ServiceState = "unknown"
    page_name: str | None = Field(default=None, alias="pageName", serialization_alias="pageName")
    status_checked_at: UtcDatetime | None = Field(
        default=None, alias="statusCheckedAt", serialization_alias="statusCheckedAt"
    )
    status_error_kind: str | None = Field(default=None, alias="statusErrorKind", serialization_alias="statusErrorKind")
    status_error: str | None = Field(default=None, alias="statusError", serialization_alias="statusError")
    feeds: list[ServiceFeedState] = Field(default_factory=list)
    csaf_sources: list[ServiceCsafState] = Field(
        default_factory=list, alias="csafSources", serialization_alias="csafSources"
    )
    open_events: list[ServiceEventResponse] = Field(
        default_factory=list, alias="openEvents", serialization_alias="openEvents"
    )
    upcoming_events: list[ServiceEventResponse] = Field(
        default_factory=list, alias="upcomingEvents", serialization_alias="upcomingEvents"
    )
    last_security: ServiceEventResponse | None = Field(
        default=None, alias="lastSecurity", serialization_alias="lastSecurity"
    )
    security_30d: int = Field(default=0, alias="security30d", serialization_alias="security30d")
    mentions_30d: int = Field(default=0, alias="mentions30d", serialization_alias="mentions30d")
    page_components: list[ServiceComponentState] | None = Field(
        default=None,
        alias="pageComponents",
        serialization_alias="pageComponents",
        description="The page's components as last read; only on GET /{id}.",
    )
    created_at: UtcDatetime | None = Field(default=None, alias="createdAt", serialization_alias="createdAt")
    updated_at: UtcDatetime | None = Field(default=None, alias="updatedAt", serialization_alias="updatedAt")
    model_config = {"populate_by_name": True}


class FollowedServiceListResponse(BaseModel):
    items: list[FollowedServiceResponse]
    watch_enabled: bool = Field(alias="watchEnabled", serialization_alias="watchEnabled")
    model_config = {"populate_by_name": True}


class ServiceCatalogStatus(BaseModel):
    url: str
    adapter: StatusAdapter


class ServiceCatalogCsaf(BaseModel):
    preset: str = Field(description="Id of a CSAF provider preset; used when that source is configured.")
    products: list[str] = Field(default_factory=list)


class ServiceCatalogEntry(BaseModel):
    id: str
    name: str
    vendor: str | None = None
    status: ServiceCatalogStatus | None = None
    security_feeds: list[ServiceSecurityFeed] = Field(
        default_factory=list, alias="securityFeeds", serialization_alias="securityFeeds"
    )
    terms: list[str] = Field(default_factory=list)
    csaf: ServiceCatalogCsaf | None = None
    note: str | None = None
    model_config = {"populate_by_name": True}


class ServiceCatalogResponse(BaseModel):
    items: list[ServiceCatalogEntry]


class ServiceDetectRequest(BaseModel):
    url: str = Field(min_length=1, max_length=500)
    kind: Literal["status", "security"] = "status"
    category: str | None = Field(default=None, max_length=100)
    model_config = {"populate_by_name": True}


class ServiceDetectResponse(BaseModel):
    ok: bool
    kind: Literal["status", "security"]
    error_kind: str | None = Field(default=None, alias="errorKind", serialization_alias="errorKind")
    error: str | None = None
    adapter: StatusAdapter | None = None
    url: str | None = Field(default=None, description="The address to save: the page's root for Statuspage.")
    provider: str | None = None
    page_name: str | None = Field(default=None, alias="pageName", serialization_alias="pageName")
    components: list[ServiceComponentState] = Field(default_factory=list)
    open_incidents: int = Field(default=0, alias="openIncidents", serialization_alias="openIncidents")
    items: int = 0
    matching_items: int = Field(default=0, alias="matchingItems", serialization_alias="matchingItems")
    categories: list[str] = Field(default_factory=list, description="Categories seen in the feed, most frequent first.")
    latest_title: str | None = Field(default=None, alias="latestTitle", serialization_alias="latestTitle")
    model_config = {"populate_by_name": True}


class ServiceEventListResponse(BaseModel):
    items: list[ServiceEventResponse]
    total: int


class ServiceCsafSourceOption(BaseModel):
    """A configured CSAF source a service can read (no address: editors only pick)."""

    id: str
    name: str
    publisher: str | None = None
    preset_id: str | None = Field(default=None, alias="presetId", serialization_alias="presetId")
    documents: int = 0
    model_config = {"populate_by_name": True}


class ServiceCsafSourceListResponse(BaseModel):
    items: list[ServiceCsafSourceOption]


class ServiceCsafCheckRequest(ServiceCsafLink):
    name: str | None = Field(default=None, max_length=100, description="The service's name, used when no products are given.")


class ServiceCsafCheckResponse(BaseModel):
    ok: bool
    error: str | None = None
    documents: int = Field(default=0, description="Stored documents of the source in the retention window.")
    matching: int = Field(default=0, description="Of those, documents that name the products.")
    products: list[str] = Field(default_factory=list, description="Product names that matched, most frequent first.")
    latest_title: str | None = Field(default=None, alias="latestTitle", serialization_alias="latestTitle")
    model_config = {"populate_by_name": True}
