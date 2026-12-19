from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field, model_validator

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
    rule_name: str | None = Field(default=None, alias="ruleName", serialization_alias="ruleName")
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


class RemediationDays(BaseModel):
    """Days to fix per tier. KEV counts from the listing when that came later."""

    kev: int = Field(ge=1, le=3650)
    critical: int = Field(ge=1, le=3650)
    high: int = Field(ge=1, le=3650)
    medium: int = Field(ge=1, le=3650)
    low: int = Field(ge=1, le=3650)


class RemediationRuleDays(BaseModel):
    """A rule's own days; a tier left out keeps the default."""

    kev: int | None = Field(default=None, ge=1, le=3650)
    critical: int | None = Field(default=None, ge=1, le=3650)
    high: int | None = Field(default=None, ge=1, le=3650)
    medium: int | None = Field(default=None, ge=1, le=3650)
    low: int | None = Field(default=None, ge=1, le=3650)


class RemediationRule(BaseModel):
    """Deadlines for a group of targets and systems. Every condition given must hold."""

    id: str | None = Field(default=None, max_length=40)
    name: str = Field(min_length=1, max_length=80)
    groups: list[str] = Field(default_factory=list, max_length=20,
                              description="Group patterns: `prod` also covers `prod/dmz`; `*` and `?` are wildcards.")
    environments: list[str] = Field(default_factory=list, max_length=10)
    exposure: Literal["internet", "internal"] | None = None
    days: RemediationRuleDays = Field(default_factory=RemediationRuleDays)

    @model_validator(mode="after")
    def _needs_a_condition(self) -> "RemediationRule":
        if not any(g.strip() for g in self.groups) and not any(e.strip() for e in self.environments) and not self.exposure:
            raise ValueError("A rule needs a group, an environment or an exposure.")
        if not self.name.strip():
            raise ValueError("A rule needs a name.")
        return self


class RemediationPolicy(BaseModel):
    days: RemediationDays
    internet_step_up: bool = Field(default=True, alias="internetStepUp", serialization_alias="internetStepUp")
    rules: list[RemediationRule] = Field(default_factory=list, max_length=20,
                                         description="Checked in order; the first rule that fits decides.")

    model_config = {"populate_by_name": True}


class RemediationRefreshResponse(BaseModel):
    open: int
    written: int
    resolved: int
    seconds: float


class RemediationPolicyContext(BaseModel):
    """Help for the deadline editor; counts reflect the saved policy as of the last sync."""

    rule_items: dict[str, int] = Field(
        default_factory=dict, alias="ruleItems", serialization_alias="ruleItems",
        description="Open items whose deadline a rule set, by rule id.",
    )
    default_items: int = Field(default=0, alias="defaultItems", serialization_alias="defaultItems")
    groups: list[str] = Field(default_factory=list, description="Groups of targets and systems, with parent paths.")
    environments: list[str] = Field(default_factory=list)
    model_config = {"populate_by_name": True}
