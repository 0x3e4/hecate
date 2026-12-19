"""Fix first (tiers, deadlines, open/resolved bookkeeping) and the weekly digest."""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from zoneinfo import ZoneInfo

import pytest

from app.services import remediation_service as rs
from app.services.remediation_rules import (
    DEFAULT_SLA_DAYS,
    Observation,
    clean_policy,
    deadline_for,
    due_at,
    group_matches,
    item_key,
    plan_sync,
    state_of,
    tier_for,
)
from app.services.weekly_digest import DigestData, is_due, last_slot, render
from tests.fake_mongo import FakeCollection

NOW = datetime(2026, 12, 19, 12, 0, tzinfo=UTC)
POLICY = clean_policy(None)


def _obs(key: str = "k", **kw: Any) -> Observation:
    base: dict[str, Any] = dict(
        key=key, source="scan", where_id="t", where_name="api", vuln_id="CVE-2026-1", package="lodash",
        version="4.17.20", severity="high", cvss=7.5, epss=0.1, kev=False, kev_date=None, internet=False,
        title="x", fix_version="4.17.21",
    )
    base.update(kw)
    return Observation(**base)


@pytest.mark.parametrize(
    ("severity", "kev", "internet", "tier"),
    [
        ("critical", False, False, "critical"),
        ("high", True, False, "kev"),
        ("high", False, True, "critical"),
        ("medium", False, True, "high"),
        ("critical", False, True, "critical"),
        (None, False, False, "low"),
        ("negligible", False, True, "medium"),
    ],
)
def test_tier(severity: str | None, kev: bool, internet: bool, tier: str) -> None:
    assert tier_for(severity, kev=kev, internet=internet) == tier


def test_policy_and_kev_clock() -> None:
    # The flat 2.8.0 shape still reads.
    assert clean_policy({"kev": 3, "high": 0, "low": "x", "medium": True})["days"] == {**DEFAULT_SLA_DAYS, "kev": 3}
    assert POLICY == {"days": DEFAULT_SLA_DAYS, "internet_step_up": True, "rules": []}
    first = NOW - timedelta(days=60)
    listed = NOW - timedelta(days=2)
    # A finding that becomes KEV later counts from the listing, not from first seen.
    assert due_at("kev", first, listed, DEFAULT_SLA_DAYS) == listed + timedelta(days=7)
    assert due_at("kev", NOW, listed, DEFAULT_SLA_DAYS) == NOW + timedelta(days=7)
    assert due_at("high", first, None, DEFAULT_SLA_DAYS) == first + timedelta(days=30)


def test_plan_sync_new_unchanged_resolved_reopened() -> None:
    first = NOW - timedelta(days=40)
    writes, resolve = plan_sync({}, [_obs("a"), _obs("a")], {"a": first}, POLICY, NOW)
    assert len(writes) == 1 and resolve == []
    doc = writes[0]
    assert doc["first_seen_at"] == first and doc["due_at"] == first + timedelta(days=30)
    assert state_of(doc, NOW) == "overdue"

    stored = {"a": {k: v for k, v in doc.items() if k != "last_change_at"}}
    writes, resolve = plan_sync(stored, [_obs("a")], {}, POLICY, NOW + timedelta(hours=1))
    assert writes == [] and resolve == []

    # Gone from the data → resolved.
    writes, resolve = plan_sync(stored, [], {}, POLICY, NOW)
    assert resolve == ["a"]

    # Comes back after being fixed → a new occurrence with a fresh clock.
    stored["a"]["status"] = "resolved"
    later = NOW + timedelta(days=5)
    writes, _ = plan_sync(stored, [_obs("a")], {"a": first}, POLICY, later)
    assert writes[0]["first_seen_at"] == later and writes[0]["status"] == "open"

    # A KEV listing moves the tier and the deadline, but keeps first seen.
    stored["a"]["status"] = "open"
    writes, _ = plan_sync(stored, [_obs("a", kev=True, kev_date=NOW)], {}, POLICY, later)
    assert writes[0]["tier"] == "kev" and writes[0]["first_seen_at"] == first
    assert writes[0]["due_at"] == NOW + timedelta(days=7)


@pytest.mark.parametrize(
    ("pattern", "group", "expected"),
    [
        ("prod", "prod", True),
        ("prod", "prod/dmz/web", True),  # a parent group covers what is below it
        ("prod/dmz", "prod/dmz/web", True),
        ("prod/dmz", "prod/intern", False),
        ("PROD", "prod", True),
        ("kunde-*", "kunde-a/web", True),
        ("*/dmz", "prod/dmz", True),
        ("dmz", "prod/dmz", False),  # only from the top
        ("prod", "production", False),
        ("prod", "", False),
    ],
)
def test_group_matches(pattern: str, group: str, expected: bool) -> None:
    assert group_matches(pattern, group) is expected


def test_rules_first_match_partial_days_and_step_up() -> None:
    policy = clean_policy({
        "days": DEFAULT_SLA_DAYS,
        "rules": [
            {"id": "dmz", "name": "DMZ", "groups": ["prod/dmz"], "days": {"critical": 3, "high": 7}},
            {"id": "prod", "name": "Prod", "environments": ["Prod"], "days": {"high": 14}},
            {"id": "dev", "name": "Dev", "groups": ["dev"], "exposure": "internal", "days": {"high": 90}},
            {"id": "empty", "name": "No condition", "days": {"high": 1}},  # dropped: would match everything
        ],
    })
    assert [r["id"] for r in policy["rules"]] == ["dmz", "prod", "dev"]

    tier, days, rule = deadline_for(_obs(groups=("prod/dmz/web",), environment="prod"), policy)
    assert (tier, days["high"], days["medium"], rule["id"]) == ("high", 7, 90, "dmz")  # first match wins
    tier, days, rule = deadline_for(_obs(groups=("prod/intern",), environment="prod"), policy)
    assert (days["high"], rule["id"]) == (14, "prod")
    # Exposure must hold too: an unknown exposure is not "internal".
    assert deadline_for(_obs(groups=("dev",)), policy)[2] is None
    assert deadline_for(_obs(groups=("dev",), exposure="internal"), policy)[2]["id"] == "dev"

    obs = _obs(internet=True, exposure="internet")
    assert deadline_for(obs, policy)[0] == "critical"
    assert deadline_for(obs, {**policy, "internet_step_up": False})[0] == "high"


def test_plan_sync_names_the_rule_and_follows_policy_changes() -> None:
    first = NOW - timedelta(days=10)
    obs = _obs("a", groups=("prod",))
    writes, _ = plan_sync({}, [obs], {"a": first}, POLICY, NOW)
    assert writes[0]["rule_name"] is None and writes[0]["due_at"] == first + timedelta(days=30)
    stored = {"a": {k: v for k, v in writes[0].items() if k != "last_change_at"}}
    strict = clean_policy({"days": DEFAULT_SLA_DAYS, "rules": [{"id": "p", "name": "Prod", "groups": ["prod"], "days": {"high": 5}}]})
    writes, _ = plan_sync(stored, [obs], {}, strict, NOW)
    assert writes[0]["rule_name"] == "Prod" and writes[0]["due_at"] == first + timedelta(days=5)
    assert state_of(writes[0], NOW) == "overdue"


def test_item_key_is_stable_and_case_blind() -> None:
    assert item_key("scan", "t", "cve-2026-1", "p", "1") == item_key("scan", "t", "CVE-2026-1", "p", "1")
    assert item_key("scan", "t", "CVE-2026-1", "p", "1") != item_key("inventory", "t", "CVE-2026-1", "p", "1")


async def test_sync_writes_and_lists(monkeypatch: pytest.MonkeyPatch) -> None:
    collection = FakeCollection()
    service = rs.RemediationService(collection)
    observed = [_obs("a"), _obs("b", severity="low", vuln_id="CVE-2026-2", source="inventory", where_name="nginx")]

    async def fake_db() -> dict[str, Any]:
        return {}

    async def scans(self: Any, _db: Any) -> tuple[list[Observation], dict[str, datetime]]:
        return [o for o in observed if o.source == "scan"], {}

    async def inventory(self: Any, _db: Any) -> tuple[list[Observation], dict[str, datetime]]:
        return [o for o in observed if o.source == "inventory"], {"b": NOW - timedelta(days=200)}

    async def history(self: Any, _db: Any, _new: list[Observation]) -> dict[str, datetime]:
        return {}

    async def policy() -> dict[str, Any]:
        return clean_policy(None)

    monkeypatch.setattr(rs, "get_database", fake_db)
    monkeypatch.setattr(rs, "get_policy", policy)
    monkeypatch.setattr(rs.RemediationService, "_scan_observations", scans)
    monkeypatch.setattr(rs.RemediationService, "_inventory_observations", inventory)
    monkeypatch.setattr(rs.RemediationService, "_history_first_seen", history)

    result = await service.sync()
    assert (result["open"], result["written"], result["resolved"]) == (2, 2, 0)
    total, docs, stats = await service.list_items(state="overdue")
    assert total == 1 and docs[0]["vuln_id"] == "CVE-2026-2" and docs[0]["state"] == "overdue"
    assert stats["open"] == 2 and stats["overdue"] == 1

    observed.pop()  # the inventory item no longer matches
    result = await service.sync()
    assert result["resolved"] == 1
    total, docs, _ = await service.list_items(state="resolved")
    assert total == 1 and docs[0]["state"] == "resolved"


# ---------------------------------------------------------------------------
# Weekly digest
# ---------------------------------------------------------------------------

VIENNA = ZoneInfo("Europe/Vienna")


def test_last_slot_in_the_server_zone() -> None:
    # Saturday 19 Dec 2026, 13:00 in Vienna. Monday 08:00 → 14 Dec.
    assert last_slot(NOW, 0, 8, VIENNA) == datetime(2026, 12, 14, 7, 0, tzinfo=UTC)
    # Saturday 09:00 has passed today.
    assert last_slot(NOW, 5, 9, VIENNA) == datetime(2026, 12, 19, 8, 0, tzinfo=UTC)
    # Saturday 14:00 has not: the one a week before.
    assert last_slot(NOW, 5, 14, VIENNA) == datetime(2026, 12, 12, 13, 0, tzinfo=UTC)


def test_is_due_once_per_slot_and_not_late() -> None:
    rule = {"digest_weekday": 5, "digest_hour": 9, "created_at": NOW - timedelta(days=30), "last_evaluated_at": None}
    slot = is_due(rule, NOW, VIENNA)
    assert slot == datetime(2026, 12, 19, 8, 0, tzinfo=UTC)
    assert is_due({**rule, "last_evaluated_at": NOW - timedelta(hours=1)}, NOW, VIENNA) is None
    # A rule created after the slot waits for the next one.
    assert is_due({**rule, "created_at": NOW - timedelta(minutes=10)}, NOW, VIENNA) is None
    # Down for two days: that week is skipped, not sent late.
    assert is_due(rule, NOW + timedelta(days=2), VIENNA) is None


def test_render_names_the_overdue_and_says_when_quiet() -> None:
    since = NOW - timedelta(days=7)
    quiet = render(DigestData(since=since, until=NOW), lambda d: d.date().isoformat())
    assert "Nothing new this week." in quiet[1]

    item = {"vuln_id": "CVE-2026-1", "severity": "critical", "where_name": "api", "package": "lodash",
            "version": "4.17.20", "due_at": NOW - timedelta(days=1), "kev": True}
    data = DigestData(since=since, until=NOW, overdue_count=12, overdue_items=[item] * 10, new_count=1,
                      new_items=[item], silent_systems=["db-01"], incidents=[{"service_name": "GitHub",
                      "title": "Actions delayed", "impact": "major", "resolved": True}])
    title, body, variables = render(data, lambda d: d.date().isoformat(), "Weekly")
    assert "12 overdue" in title and "... and 2 more" in body
    assert "CVE-2026-1 [KEV] (CRITICAL) lodash 4.17.20 on api" in body
    assert "db-01" in body and "GitHub: Actions delayed (resolved, major)" in body
    assert variables["overdue_count"] == "12" and len(variables["overdue_list"]) == 10


def test_policy_schema_refuses_a_rule_without_condition() -> None:
    from pydantic import ValidationError

    from app.schemas.remediation import RemediationPolicy

    days = dict(DEFAULT_SLA_DAYS)
    ok = RemediationPolicy.model_validate({"days": days, "internetStepUp": False,
                                           "rules": [{"name": "DMZ", "groups": ["prod/dmz"], "days": {"critical": 3}}]})
    assert ok.internet_step_up is False and ok.rules[0].days.high is None
    with pytest.raises(ValidationError):
        RemediationPolicy.model_validate({"days": days, "rules": [{"name": "Everything", "groups": [" "]}]})
    with pytest.raises(ValidationError):
        RemediationPolicy.model_validate({"days": days, "rules": [{"name": "Bad", "exposure": "dmz"}]})


async def test_policy_route_saves_audits_and_resyncs(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.api.v1 import remediation as route
    from app.schemas.remediation import RemediationPolicy

    stored: dict[str, Any] = {}
    events: list[tuple[str, dict[str, Any]]] = []
    synced: list[bool] = []

    async def get_policy() -> dict[str, Any]:
        return clean_policy(stored.get("value"))

    async def set_policy(value: dict[str, Any]) -> dict[str, Any]:
        stored["value"] = clean_policy(value)
        return stored["value"]

    class Audit:
        async def record_event(self, job: str, *, metadata: dict[str, Any]) -> None:
            events.append((job, metadata))

    class Service:
        async def sync(self) -> dict[str, Any]:
            synced.append(True)
            return {}

    monkeypatch.setattr(route, "get_policy", get_policy)
    monkeypatch.setattr(route, "set_policy", set_policy)
    monkeypatch.setattr(route, "get_remediation_service", lambda: Service())
    payload = RemediationPolicy.model_validate({
        "days": DEFAULT_SLA_DAYS, "internetStepUp": False,
        "rules": [{"name": "DMZ", "groups": ["prod/dmz"], "days": {"critical": 3}}],
    })
    result = await route.update_policy(payload, Audit())  # type: ignore[arg-type]
    assert result.internet_step_up is False and result.rules[0].days.critical == 3 and result.rules[0].id
    assert events[0][0] == "remediation_policy_updated" and events[0][1]["after"]["rules"][0]["name"] == "DMZ"
    assert synced == [True]


async def test_policy_context_counts_rules_and_offers_groups_with_parents(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.core.config import settings

    items = FakeCollection()
    for key, rule_id, status in (("a", "r1", "open"), ("b", "r1", "open"), ("c", None, "open"), ("d", "r1", "resolved")):
        await items.insert_one({"_id": key, "rule_id": rule_id, "status": status})
    targets, systems, inventory = FakeCollection(), FakeCollection(), FakeCollection()
    await targets.insert_one({"_id": "t1", "group": "prod/dmz", "retired_at": None})
    await targets.insert_one({"_id": "t2", "group": "old", "retired_at": NOW})
    await systems.insert_one({"_id": "s1", "groups": ["Kunde-A/dmz", "PROD"], "environment": "prod", "retired_at": None})
    await inventory.insert_one({"_id": "i1", "environment": "staging"})
    database = {
        settings.mongo_scan_targets_collection: targets,
        settings.mongo_inventory_systems_collection: systems,
        settings.mongo_environment_inventory_collection: inventory,
    }

    async def fake_db() -> dict[str, Any]:
        return database

    monkeypatch.setattr(rs, "get_database", fake_db)
    context = await rs.RemediationService(items).policy_context()
    assert context["rule_items"] == {"r1": 2} and context["default_items"] == 1
    # One spelling per name; patterns match case-insensitively anyway.
    assert [g.casefold() for g in context["groups"]] == ["kunde-a", "kunde-a/dmz", "prod", "prod/dmz"]
    assert context["environments"] == ["prod", "staging"]
