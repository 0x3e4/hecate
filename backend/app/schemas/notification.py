from __future__ import annotations


from typing import Literal

from pydantic import BaseModel, Field

from app.schemas._utc import UtcDatetime


class NotificationStatusResponse(BaseModel):
    enabled: bool = Field(alias="enabled", serialization_alias="enabled")
    reachable: bool = Field(alias="reachable", serialization_alias="reachable")
    url: str = Field(alias="url", serialization_alias="url")
    tags: str | None = Field(default=None, alias="tags", serialization_alias="tags")

    model_config = {"populate_by_name": True}


class NotificationTestResponse(BaseModel):
    success: bool = Field(alias="success", serialization_alias="success")
    message: str = Field(alias="message", serialization_alias="message")

    model_config = {"populate_by_name": True}


# --- Notification Rules ---


class NotificationRuleCreate(BaseModel):
    """Payload for creating / updating a notification rule."""

    name: str = Field(min_length=1, max_length=200)
    enabled: bool = Field(default=True)
    rule_type: str = Field(
        alias="ruleType",
        serialization_alias="ruleType",
        description="event | saved_search | vendor | product | dql | scan | inventory | sca_malware_alert | system",
    )
    apprise_tag: str = Field(
        default="all",
        alias="appriseTag",
        serialization_alias="appriseTag",
    )

    # --- type-specific fields (optional, depending on rule_type) ---

    # event
    event_types: list[str] = Field(
        default_factory=list,
        alias="eventTypes",
        serialization_alias="eventTypes",
        description="event rules: scan_completed, scan_failed, sync_failed, new_vulnerabilities; "
        "system rules: system_stale, system_findings, system_retired",
    )

    # saved_search
    saved_search_id: str | None = Field(
        default=None,
        alias="savedSearchId",
        serialization_alias="savedSearchId",
    )

    # vendor / product
    vendor_slug: str | None = Field(
        default=None,
        alias="vendorSlug",
        serialization_alias="vendorSlug",
    )
    product_slug: str | None = Field(
        default=None,
        alias="productSlug",
        serialization_alias="productSlug",
    )

    # dql
    dql_query: str | None = Field(
        default=None,
        alias="dqlQuery",
        serialization_alias="dqlQuery",
    )

    # scan
    scan_severity_threshold: str | None = Field(
        default=None,
        alias="scanSeverityThreshold",
        serialization_alias="scanSeverityThreshold",
        description="Minimum severity to trigger: critical, high, medium, low",
    )
    scan_target_filter: str | None = Field(
        default=None,
        alias="scanTargetFilter",
        serialization_alias="scanTargetFilter",
        description="Target name filter (supports * wildcards)",
    )

    # inventory
    inventory_item_ids: list[str] | None = Field(
        default=None,
        alias="inventoryItemIds",
        serialization_alias="inventoryItemIds",
        description="Restrict inventory rule to specific item ids; null/empty = all items",
    )

    # system
    system_ids: list[str] | None = Field(
        default=None,
        alias="systemIds",
        serialization_alias="systemIds",
        description="Restrict a system rule to these systems; null/empty = all systems",
    )
    system_groups: list[str] | None = Field(
        default=None,
        alias="systemGroups",
        serialization_alias="systemGroups",
        description="Restrict a system rule to systems in any of these groups",
    )
    system_exposure: Literal["internet", "internal"] | None = Field(
        default=None,
        alias="systemExposure",
        serialization_alias="systemExposure",
        description="Restrict a system rule to internet-facing or internal systems",
    )

    # service (followed SaaS); event_types from SERVICE_RULE_EVENTS, the security
    # severity threshold in scan_severity_threshold
    service_ids: list[str] | None = Field(
        default=None,
        alias="serviceIds",
        serialization_alias="serviceIds",
        description="Restrict a service rule to these followed services; null/empty = all",
    )
    service_critical_only: bool | None = Field(
        default=None,
        alias="serviceCriticalOnly",
        serialization_alias="serviceCriticalOnly",
        description="Only services marked business critical",
    )
    service_min_impact: Literal["minor", "major", "critical"] | None = Field(
        default=None,
        alias="serviceMinImpact",
        serialization_alias="serviceMinImpact",
        description="Lowest incident impact that is sent; null = every incident",
    )
    service_notify_on: Literal["start_end", "every", "start"] | None = Field(
        default=None,
        alias="serviceNotifyOn",
        serialization_alias="serviceNotifyOn",
        description="Incidents and maintenances: start and end (default), every update, or only the start",
    )

    # digest: weekday (0 = Monday) and hour in the server's TZ
    digest_weekday: int | None = Field(
        default=None, ge=0, le=6, alias="digestWeekday", serialization_alias="digestWeekday",
        description="Weekly digest: day of the week, 0 = Monday",
    )
    digest_hour: int | None = Field(
        default=None, ge=0, le=23, alias="digestHour", serialization_alias="digestHour",
        description="Weekly digest: hour of the day in the server's time zone",
    )

    model_config = {"populate_by_name": True}


class NotificationRuleResponse(BaseModel):
    id: str = Field(alias="id", serialization_alias="id")
    name: str = Field(alias="name", serialization_alias="name")
    enabled: bool = Field(alias="enabled", serialization_alias="enabled")
    rule_type: str = Field(alias="ruleType", serialization_alias="ruleType")
    apprise_tag: str = Field(alias="appriseTag", serialization_alias="appriseTag")

    event_types: list[str] = Field(
        default_factory=list,
        alias="eventTypes",
        serialization_alias="eventTypes",
    )
    saved_search_id: str | None = Field(
        default=None,
        alias="savedSearchId",
        serialization_alias="savedSearchId",
    )
    vendor_slug: str | None = Field(
        default=None,
        alias="vendorSlug",
        serialization_alias="vendorSlug",
    )
    product_slug: str | None = Field(
        default=None,
        alias="productSlug",
        serialization_alias="productSlug",
    )
    dql_query: str | None = Field(
        default=None,
        alias="dqlQuery",
        serialization_alias="dqlQuery",
    )
    scan_severity_threshold: str | None = Field(
        default=None,
        alias="scanSeverityThreshold",
        serialization_alias="scanSeverityThreshold",
    )
    scan_target_filter: str | None = Field(
        default=None,
        alias="scanTargetFilter",
        serialization_alias="scanTargetFilter",
    )
    inventory_item_ids: list[str] | None = Field(
        default=None,
        alias="inventoryItemIds",
        serialization_alias="inventoryItemIds",
    )
    system_ids: list[str] | None = Field(default=None, alias="systemIds", serialization_alias="systemIds")
    service_ids: list[str] | None = Field(default=None, alias="serviceIds", serialization_alias="serviceIds")
    service_critical_only: bool | None = Field(
        default=None, alias="serviceCriticalOnly", serialization_alias="serviceCriticalOnly"
    )
    service_min_impact: str | None = Field(default=None, alias="serviceMinImpact", serialization_alias="serviceMinImpact")
    service_notify_on: str | None = Field(default=None, alias="serviceNotifyOn", serialization_alias="serviceNotifyOn")
    system_groups: list[str] | None = Field(default=None, alias="systemGroups", serialization_alias="systemGroups")
    system_exposure: str | None = Field(default=None, alias="systemExposure", serialization_alias="systemExposure")
    digest_weekday: int | None = Field(default=None, alias="digestWeekday", serialization_alias="digestWeekday")
    digest_hour: int | None = Field(default=None, alias="digestHour", serialization_alias="digestHour")

    created_at: UtcDatetime = Field(alias="createdAt", serialization_alias="createdAt")
    updated_at: UtcDatetime = Field(alias="updatedAt", serialization_alias="updatedAt")
    last_evaluated_at: UtcDatetime | None = Field(
        default=None,
        alias="lastEvaluatedAt",
        serialization_alias="lastEvaluatedAt",
    )
    last_triggered_at: UtcDatetime | None = Field(
        default=None,
        alias="lastTriggeredAt",
        serialization_alias="lastTriggeredAt",
    )

    model_config = {"populate_by_name": True}


class NotificationRuleListResponse(BaseModel):
    total: int
    items: list[NotificationRuleResponse]

    model_config = {"populate_by_name": True}


# --- Apprise Channel Management ---


class NotificationChannelResponse(BaseModel):
    id: str = Field(alias="id", serialization_alias="id")
    url: str = Field(alias="url", serialization_alias="url")
    tag: str = Field(default="all", alias="tag", serialization_alias="tag")
    created_at: UtcDatetime = Field(alias="createdAt", serialization_alias="createdAt")

    model_config = {"populate_by_name": True}


class NotificationChannelListResponse(BaseModel):
    items: list[NotificationChannelResponse] = Field(default_factory=list, alias="items", serialization_alias="items")

    model_config = {"populate_by_name": True}


class NotificationChannelAddRequest(BaseModel):
    url: str = Field(min_length=1, alias="url", serialization_alias="url")
    tag: str = Field(default="all", alias="tag", serialization_alias="tag")

    model_config = {"populate_by_name": True}


# --- Notification Message Templates ---


class NotificationTemplateCreate(BaseModel):
    """Payload for creating / updating a notification message template."""

    event_key: str = Field(
        min_length=1,
        max_length=100,
        alias="eventKey",
        serialization_alias="eventKey",
        description="Event key: new_vulnerabilities, scan_completed, scan_failed, sync_failed, watch_rule_match, "
        "inventory_match, sca_malware_alert, system_stale, system_findings, system_retired",
    )
    tag: str = Field(
        default="all",
        alias="tag",
        serialization_alias="tag",
        description="Apprise tag this template applies to, or 'all' for global default",
    )
    title_template: str = Field(
        min_length=1,
        max_length=500,
        alias="titleTemplate",
        serialization_alias="titleTemplate",
        description="Title template with {placeholders}",
    )
    body_template: str = Field(
        min_length=1,
        max_length=5000,
        alias="bodyTemplate",
        serialization_alias="bodyTemplate",
        description="Body template with {placeholders}",
    )

    model_config = {"populate_by_name": True}


class NotificationTemplateResponse(BaseModel):
    id: str = Field(alias="id", serialization_alias="id")
    event_key: str = Field(alias="eventKey", serialization_alias="eventKey")
    tag: str = Field(default="all", alias="tag", serialization_alias="tag")
    title_template: str = Field(alias="titleTemplate", serialization_alias="titleTemplate")
    body_template: str = Field(alias="bodyTemplate", serialization_alias="bodyTemplate")
    created_at: UtcDatetime = Field(alias="createdAt", serialization_alias="createdAt")
    updated_at: UtcDatetime = Field(alias="updatedAt", serialization_alias="updatedAt")

    model_config = {"populate_by_name": True}


class NotificationTemplateListResponse(BaseModel):
    items: list[NotificationTemplateResponse] = Field(
        default_factory=list,
        alias="items",
        serialization_alias="items",
    )

    model_config = {"populate_by_name": True}
