"""Followed services: status page and feed parsing, detection, events, notifications.

Fixtures are trimmed real answers of 2026-12-18: GitHub (Atlassian Statuspage)
and Lovable (incident.io, Statuspage-compatible API without maintenances); of
2026-12-19: Microsoft 365 (status.cloud.microsoft posts API, all services up).
"""
from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest

from app.repositories.followed_service_repository import FollowedServiceRepository, ServiceEventRepository
from app.schemas.followed_service import FollowedServiceCreateRequest, FollowedServiceUpdateRequest
from app.services import followed_service_service as fss
from app.services.followed_service_service import FollowedServiceService, load_catalog
from app.services.ingestion.cert_feed_client import CertAdvisoryItem, parse_feed
from app.services.service_events import (
    affects_followed,
    category_matches,
    current_state,
    diff_events,
    ended_events,
    is_open,
    mentions,
    rule_matches,
    status_event_doc,
)
from app.services.service_status_sources import (
    ServiceSourceClient,
    SourceError,
    StatusComponent,
    StatusEvent,
    StatusReading,
    alternate_feed_links,
    check_url,
    feed_item_status,
    microsoft_page,
    parse_microsoft_status,
    parse_status_feed,
    parse_statuspage_events,
    parse_statuspage_summary,
)
from tests.fake_mongo import FakeCollection

FIXTURES = Path(__file__).parent / "fixtures"
NOW = datetime(2026, 12, 18, 15, 0, tzinfo=UTC)


def _json(name: str) -> Any:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def _bytes(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


# ---------------------------------------------------------------------------
# Parsing real answers
# ---------------------------------------------------------------------------


def test_github_summary_lists_components_without_groups() -> None:
    name, indicator, components = parse_statuspage_summary(_json("statuspage_github_summary.json"))
    assert name == "GitHub"
    assert indicator in ("none", "minor", "major", "critical", "maintenance")
    names = [c.name for c in components]
    assert "Actions" in names and "Git Operations" in names
    assert all(c.status for c in components)


def test_github_incidents_carry_components_impact_and_shortlink() -> None:
    events = parse_statuspage_events(_json("statuspage_github_incidents.json"), "https://www.githubstatus.com", "incident")
    assert len(events) == 8
    critical = next(e for e in events if e.impact == "critical")
    assert set(critical.components) >= {"Actions"}
    assert critical.url and critical.url.startswith("https://stspg.io/")
    assert all(e.resolved for e in events)
    assert all("<" not in e.latest_update for e in events)


def test_lovable_incidents_get_a_page_link_and_no_components() -> None:
    events = parse_statuspage_events(_json("statuspage_lovable_incidents.json"), "https://status.lovable.dev", "incident")
    assert len(events) == 6
    assert events[0].url == f"https://status.lovable.dev/incidents/{events[0].external_id}"
    assert all(e.components == () for e in events)
    assert events[0].title == "Delays in setting up a custom domain"


def test_lovable_summary_has_no_groups_and_reads() -> None:
    name, indicator, components = parse_statuspage_summary(_json("statuspage_lovable_summary.json"))
    assert name == "Lovable"
    assert indicator == "none"
    assert "Editor" in [c.name for c in components]


def test_github_maintenances_are_maintenance_with_scheduled_start() -> None:
    data = _json("statuspage_github_maintenances.json")
    events = parse_statuspage_events(data, "https://www.githubstatus.com", "maintenance")
    assert events and all(e.kind == "maintenance" and e.impact == "maintenance" for e in events)
    raw = data["scheduled_maintenances"][0]
    assert events[0].started_at.isoformat().startswith(raw["scheduled_for"][:16])


def test_lovable_feed_tells_maintenance_from_incidents() -> None:
    events = parse_status_feed(parse_feed(_bytes("status_lovable_feed.rss")))
    kinds = [(e.kind, e.status) for e in events]
    assert kinds[:2] == [("maintenance", "completed"), ("maintenance", "completed")]
    assert kinds[2:] == [("incident", "resolved"), ("incident", "resolved")]
    assert not any(e.title.lower().startswith("maintenance:") for e in events)


def test_github_history_atom_reads_status_word() -> None:
    events = parse_status_feed(parse_feed(_bytes("status_github_history.atom")))
    assert events[0].status == "resolved"
    assert events[0].title == "Incident with GitHub Services"
    assert events[0].impact is None


@pytest.mark.parametrize(
    ("title", "summary", "expected"),
    [
        ("Service is operating normally: [RESOLVED] Increased error rates", "", "resolved"),
        ("Informational message: Increased API error rates", "We are looking into it.", "unknown"),
        ("Delays", "Investigating - We are seeing delays", "investigating"),
        ("Maintenance: database", "Status: In progress (Tue)", "in_progress"),
    ],
)
def test_feed_item_status(title: str, summary: str, expected: str) -> None:
    item = CertAdvisoryItem(guid="g", title=title, url=None, published=NOW, cve_ids=[], summary=summary)
    assert feed_item_status(item) == expected


def test_feed_categories_and_filter() -> None:
    xml = b"""<?xml version="1.0"?><rss version="2.0"><channel>
      <item><title>CodeQL</title><guid>a</guid><category>Security</category></item>
      <item><title>Copilot</title><guid>b</guid><category>AI &amp; ML</category></item>
    </channel></rss>"""
    items = parse_feed(xml)
    assert items[0].categories == ("Security",)
    assert [i.guid for i in items if category_matches(i, " security ")] == ["a"]
    assert all(category_matches(i, None) for i in items)


def test_alternate_feed_links_are_absolute_and_http_only() -> None:
    html = """<html><head>
      <link rel="alternate" type="application/atom+xml" href="/history.atom">
      <link rel="alternate" type="application/rss+xml" href="javascript:alert(1)">
      <link rel="stylesheet" href="/x.css"></head></html>"""
    assert alternate_feed_links(html, "https://status.example.com/") == ["https://status.example.com/history.atom"]


@pytest.mark.parametrize("url", ["", "ftp://x.example", "https://user:pw@x.example", "https:///nohost", "x" * 600])
def test_check_url_refuses(url: str) -> None:
    with pytest.raises(SourceError):
        check_url(url)


def test_catalog_entries_are_valid_and_unique() -> None:
    entries = load_catalog()
    ids = [e.id for e in entries]
    assert len(ids) == len(set(ids))
    assert {"github", "lovable"} <= set(ids)
    for entry in entries:
        assert entry.status or entry.security_feeds
        for url in [*(f.url for f in entry.security_feeds), *([entry.status.url] if entry.status else [])]:
            assert check_url(url).startswith("https://")


# ---------------------------------------------------------------------------
# Events and state
# ---------------------------------------------------------------------------


def _event(**overrides: Any) -> StatusEvent:
    values: dict[str, Any] = dict(
        external_id="i1", kind="incident", title="Actions down", status="investigating", impact="major",
        components=("Actions",), started_at=NOW - timedelta(minutes=30), updated_at=NOW, resolved_at=None,
        url="https://stspg.io/x", latest_update="Looking into it",
    )
    values.update(overrides)
    return StatusEvent(**values)


SERVICE = {"_id": "svc", "name": "GitHub", "components": ["Actions"], "terms": ["GitHub"], "critical": True}


def test_diff_events_new_updated_resolved_and_unchanged() -> None:
    first = status_event_doc(SERVICE, _event(), NOW)
    [(doc, change)] = diff_events({}, [first], NOW)
    assert change == "new" and doc["first_seen_at"] == NOW
    stored = {doc["_id"]: doc}
    assert diff_events(stored, [first], NOW) == []
    identified = status_event_doc(SERVICE, _event(status="identified"), NOW)
    assert [c for _, c in diff_events(stored, [identified], NOW)] == ["updated"]
    resolved = status_event_doc(SERVICE, _event(status="resolved", resolved_at=NOW), NOW + timedelta(hours=1))
    [(doc, change)] = diff_events(stored, [resolved], NOW + timedelta(hours=1))
    assert change == "resolved" and doc["first_seen_at"] == NOW


def test_affects_followed() -> None:
    assert affects_followed(["Actions"], [])
    assert affects_followed([], ["Actions"])
    assert affects_followed(["actions", "Pages"], ["Actions"])
    assert not affects_followed(["Copilot"], ["Actions"])


def test_current_state_follows_components_and_open_events() -> None:
    reading = StatusReading(
        adapter="statuspage", page_name="GitHub", indicator="minor",
        components=(StatusComponent("1", "Actions", "major_outage"), StatusComponent("2", "Copilot", "degraded_performance")),
    )
    assert current_state(reading, [], ["Actions"]) == "critical"
    assert current_state(reading, [], ["Copilot"]) == "minor"
    assert current_state(reading, [], []) == "minor"
    calm = StatusReading(adapter="statuspage", page_name=None, indicator="none")
    open_doc = status_event_doc({**SERVICE, "components": []}, _event(impact="major"), NOW)
    assert current_state(calm, [open_doc], []) == "major"
    assert current_state(None, [open_doc], []) == "unknown"


def test_feed_incident_lapses_after_three_days() -> None:
    doc = status_event_doc(SERVICE, _event(impact=None, components=()), NOW)
    assert is_open(doc, NOW)
    assert not is_open(doc, NOW + timedelta(days=4))


def test_mentions_match_words_and_skip_own_feed() -> None:
    advisories = [
        {"_id": "a", "feed": "CERT-FR", "title": "Vulnérabilité dans GitHub Enterprise Server"},
        {"_id": "b", "feed": "CERT-FR", "title": "MyGitHubTool update"},
        {"_id": "c", "feed": "GitHub", "title": "GitHub security update"},
    ]
    assert [a["_id"] for a in mentions(SERVICE, advisories)] == ["a"]
    assert mentions({"_id": "s", "name": "AWS", "terms": []}, [{"_id": "x", "feed": "f", "title": "AWSome"}]) == []


def _rule(**overrides: Any) -> dict[str, Any]:
    rule = {"event_types": ["service_incident", "service_maintenance", "service_security", "service_mention"]}
    rule.update(overrides)
    return rule


def test_rule_matches_start_and_end_by_default() -> None:
    doc = status_event_doc(SERVICE, _event(), NOW)
    assert rule_matches(_rule(), SERVICE, doc, "new")
    assert not rule_matches(_rule(), SERVICE, doc, "updated")
    assert rule_matches(_rule(), SERVICE, doc, "resolved")
    assert rule_matches(_rule(service_notify_on="every"), SERVICE, doc, "updated")
    assert not rule_matches(_rule(service_notify_on="start"), SERVICE, doc, "resolved")


def test_rule_matches_scope_and_thresholds() -> None:
    doc = status_event_doc(SERVICE, _event(impact="minor"), NOW)
    assert not rule_matches(_rule(service_min_impact="major"), SERVICE, doc, "new")
    assert not rule_matches(_rule(service_ids=["other"]), SERVICE, doc, "new")
    assert not rule_matches(_rule(service_critical_only=True), {**SERVICE, "critical": False}, doc, "new")
    assert not rule_matches(_rule(event_types=["service_security"]), SERVICE, doc, "new")
    elsewhere = status_event_doc(SERVICE, _event(components=("Copilot",)), NOW)
    assert not rule_matches(_rule(), SERVICE, elsewhere, "new")
    security = {"kind": "security", "severity": "medium"}
    assert rule_matches(_rule(), SERVICE, security, "new")
    assert not rule_matches(_rule(), SERVICE, security, "updated")
    assert not rule_matches(_rule(scan_severity_threshold="high"), SERVICE, security, "new")
    assert rule_matches(_rule(scan_severity_threshold="high"), SERVICE, {**security, "severity": "critical"}, "new")


# ---------------------------------------------------------------------------
# Detection over HTTP (mocked transport)
# ---------------------------------------------------------------------------


def _client(routes: dict[str, httpx.Response]) -> ServiceSourceClient:
    def handler(request: httpx.Request) -> httpx.Response:
        return routes.get(str(request.url), httpx.Response(404))

    return ServiceSourceClient(client=httpx.AsyncClient(transport=httpx.MockTransport(handler)), allow_private=True)


async def test_detect_atlassian_statuspage() -> None:
    base = "https://www.githubstatus.com"
    client = _client({
        f"{base}/": httpx.Response(200, text="<html></html>", headers={"X-Statuspage-Version": "abc"}),
        f"{base}/api/v2/summary.json": httpx.Response(200, json=_json("statuspage_github_summary.json")),
        f"{base}/api/v2/incidents.json": httpx.Response(200, json=_json("statuspage_github_incidents.json")),
        f"{base}/api/v2/scheduled-maintenances.json": httpx.Response(200, json=_json("statuspage_github_maintenances.json")),
    })
    detection = await client.detect(f"{base}/")
    assert detection.adapter == "statuspage" and detection.provider == "Atlassian Statuspage"
    assert detection.url == base
    kinds = {e.kind for e in detection.reading.events}
    assert kinds == {"incident", "maintenance"}


async def test_detect_incident_io_takes_maintenances_from_the_feed() -> None:
    base = "https://status.lovable.dev"
    client = _client({
        base: httpx.Response(200, text="<html></html>"),
        f"{base}/api/v2/summary.json": httpx.Response(200, json=_json("statuspage_lovable_summary.json")),
        f"{base}/api/v2/incidents.json": httpx.Response(200, json=_json("statuspage_lovable_incidents.json")),
        f"{base}/feed.rss": httpx.Response(200, content=_bytes("status_lovable_feed.rss")),
    })
    detection = await client.detect(base)
    assert detection.adapter == "statuspage" and detection.provider == "Statuspage-compatible API"
    maintenances = [e for e in detection.reading.events if e.kind == "maintenance"]
    assert len(maintenances) == 2 and len(detection.reading.events) == 8


async def test_detect_feed_url_and_html_alternate() -> None:
    feed = _bytes("status_github_history.atom")
    client = _client({"https://status.example.com/history.atom": httpx.Response(200, content=feed)})
    detection = await client.detect("https://status.example.com/history.atom")
    assert detection.adapter == "feed" and detection.provider == "Atom"

    html = '<html><head><link rel="alternate" type="application/rss+xml" href="/updates.rss"></head></html>'
    client = _client({
        "https://status.example.org": httpx.Response(200, text=html),
        "https://status.example.org/updates.rss": httpx.Response(200, content=_bytes("status_lovable_feed.rss")),
    })
    detection = await client.detect("https://status.example.org")
    assert detection.adapter == "feed" and detection.url == "https://status.example.org/updates.rss"


async def test_detect_refuses_redirects_and_says_where() -> None:
    client = _client({"https://status.zoom.us": httpx.Response(302, headers={"location": "https://www.zoomstatus.com/"})})
    with pytest.raises(SourceError) as caught:
        await client.detect("https://status.zoom.us")
    assert caught.value.kind == "redirect" and "https://www.zoomstatus.com/" in caught.value.message


async def test_private_hosts_are_refused() -> None:
    client = ServiceSourceClient(client=httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(200))), allow_private=False)
    with pytest.raises(SourceError) as caught:
        await client.get("http://127.0.0.1/api/v2/summary.json")
    assert caught.value.kind == "private_host"


async def test_body_cap() -> None:
    big = b"x" * (4 * 1024 * 1024 + 10)
    client = _client({"https://s.example.com/feed": httpx.Response(200, content=big)})
    with pytest.raises(SourceError) as caught:
        await client.get("https://s.example.com/feed")
    assert caught.value.kind == "too_large"


# ---------------------------------------------------------------------------
# The service: bootstrap is silent, later changes notify
# ---------------------------------------------------------------------------


class _FakeSources:
    """Stands in for ServiceSourceClient; tests change ``reading`` and ``feed_items`` between polls."""

    reading = StatusReading(adapter="statuspage", page_name="GitHub", indicator="none",
                            components=(StatusComponent("1", "Actions", "operational"),))
    feed_items: list[CertAdvisoryItem] = []

    async def read_status(self, adapter: str, url: str) -> StatusReading:
        return _FakeSources.reading

    async def read_feed(self, url: str) -> list[CertAdvisoryItem]:
        return _FakeSources.feed_items

    async def close(self) -> None:
        return None


@pytest.fixture
def service(monkeypatch: pytest.MonkeyPatch) -> tuple[FollowedServiceService, list[Any]]:
    sent: list[Any] = []

    async def fake_notify(doc: dict[str, Any], changes: list[Any]) -> None:
        sent.extend(changes)

    async def no_advisories(_since: datetime) -> list[dict[str, Any]]:
        return []

    async def no_record(*_args: Any) -> None:
        return None

    async def no_severities(_ids: set[str]) -> dict[str, str]:
        return {"CVE-2026-1": "high"}

    async def public(_url: str) -> bool:
        return True

    monkeypatch.setattr(fss, "_notify", fake_notify)
    monkeypatch.setattr(fss, "_load_advisories", no_advisories)
    monkeypatch.setattr(fss, "_record_advisories", no_record)
    monkeypatch.setattr(fss, "_cve_severities", no_severities)
    monkeypatch.setattr("app.services.http.public_host.is_public_url", public)
    _FakeSources.reading = StatusReading(adapter="statuspage", page_name="GitHub", indicator="none",
                                         components=(StatusComponent("1", "Actions", "operational"),))
    _FakeSources.feed_items = []
    svc = FollowedServiceService(
        FollowedServiceRepository(FakeCollection(unique=("name_key",))),
        ServiceEventRepository(FakeCollection()),
        client_factory=_FakeSources,
    )
    return svc, sent


async def test_first_read_is_silent_and_later_changes_notify(service: tuple[FollowedServiceService, list[Any]]) -> None:
    svc, sent = service
    _FakeSources.reading = StatusReading(
        adapter="statuspage", page_name="GitHub", indicator="none",
        components=(StatusComponent("1", "Actions", "operational"),),
        events=(_event(status="resolved", resolved_at=NOW, external_id="old"),),
    )
    created = await svc.create_service(FollowedServiceCreateRequest(
        name="GitHub", statusUrl="https://www.githubstatus.com", statusAdapter="statuspage", components=["Actions"],
    ))
    assert created.state == "operational" and sent == []
    assert created.page_components and created.page_components[0].name == "Actions"

    _FakeSources.reading = StatusReading(
        adapter="statuspage", page_name="GitHub", indicator="major",
        components=(StatusComponent("1", "Actions", "partial_outage"),),
        events=(_event(status="resolved", resolved_at=NOW, external_id="old"), _event(external_id="new")),
    )
    changes = await svc.poll(created.id)
    assert [c for _, c in changes] == ["new"] and [c for _, c in sent] == ["new"]
    listing = await svc.list_services()
    assert listing.items[0].state == "major"
    assert [e.title for e in listing.items[0].open_events] == ["Actions down"]

    sent.clear()
    _FakeSources.reading = StatusReading(
        adapter="statuspage", page_name="GitHub", indicator="none",
        components=(StatusComponent("1", "Actions", "operational"),),
        events=(_event(external_id="new", status="resolved", resolved_at=NOW),),
    )
    await svc.poll(created.id)
    assert [c for _, c in sent] == ["resolved"]
    assert (await svc.get_service(created.id)).state == "operational"


async def test_security_feed_first_read_silent_then_new_item_notifies(
    service: tuple[FollowedServiceService, list[Any]],
) -> None:
    svc, sent = service
    item = CertAdvisoryItem(guid="a", title="Old notice", url="https://blog.example/a", published=NOW, cve_ids=[],
                            categories=("Security",))
    noise = CertAdvisoryItem(guid="b", title="Copilot", url=None, published=NOW, cve_ids=[], categories=("AI",))
    _FakeSources.feed_items = [item, noise]
    created = await svc.create_service(FollowedServiceCreateRequest(
        name="Blog", securityFeeds=[{"url": "https://blog.example/feed", "category": "Security"}],
    ))
    assert sent == [] and created.feeds[0].items == 1 and created.state == "unknown"

    fresh = CertAdvisoryItem(guid="c", title="Token leak", url=None, published=NOW, cve_ids=["CVE-2026-1"],
                             categories=("Security",))
    _FakeSources.feed_items = [fresh, item, noise]
    await svc.poll(created.id, force_feeds=True)
    assert [(d["title"], d["severity"], c) for d, c in sent] == [("Token leak", "high", "new")]
    events = await svc.list_events(days=30, kinds=["security"])
    assert {e.title for e in events} == {"Token leak", "Old notice"}


async def test_changing_the_status_page_starts_over(service: tuple[FollowedServiceService, list[Any]]) -> None:
    svc, sent = service
    _FakeSources.reading = StatusReading(adapter="statuspage", page_name="A", indicator="none",
                                         events=(_event(external_id="x"),))
    created = await svc.create_service(FollowedServiceCreateRequest(
        name="A", statusUrl="https://a.example", statusAdapter="statuspage",
    ))
    updated = await svc.update_service(created.id, FollowedServiceUpdateRequest(
        statusUrl="https://b.example", statusAdapter="statuspage",
    ))
    assert updated is not None and updated.status_url == "https://b.example"
    assert sent == []


async def test_status_url_needs_an_adapter(service: tuple[FollowedServiceService, list[Any]]) -> None:
    svc, _ = service
    with pytest.raises(SourceError):
        await svc.create_service(FollowedServiceCreateRequest(name="X", statusUrl="https://x.example"))


# ---------------------------------------------------------------------------
# Backup, rule validation, message text
# ---------------------------------------------------------------------------


async def test_inventory_backup_round_trips_services() -> None:
    from app.repositories.inventory_repository import InventoryRepository
    from app.schemas.backup import InventoryBackupPayload
    from app.services.backup_service import BackupService

    repo = (await fss.get_followed_service_service()).services
    await repo.insert({
        "_id": "s1", "name": "GitHub", "name_key": "github", "status_url": "https://www.githubstatus.com",
        "status_adapter": "statuspage", "components": ["Actions"], "terms": ["GitHub"], "critical": True,
        "security_feeds": [{"url": "https://blog.github.com/feed/", "category": "Security"}],
        "state": "major", "page_components": [{"name": "Actions", "status": "major_outage"}],
    })
    backup = BackupService(None, None, InventoryRepository(FakeCollection()))  # type: ignore[arg-type]
    payload = await backup.export_inventory()
    [row] = payload.services
    assert row["id"] == "s1" and row["components"] == ["Actions"] and "state" not in row

    await repo.delete("s1")
    row = {**row, "notes": "restored"}
    bad = {"name": "Evil", "status_url": "ftp://x", "status_adapter": "feed"}
    await backup.restore_inventory(InventoryBackupPayload(metadata=payload.metadata, items=[], services=[row, bad]))
    restored = await repo.get("s1")
    assert restored is not None and restored["notes"] == "restored" and restored["critical"] is True
    assert restored["security_feeds"] == [{"url": "https://blog.github.com/feed/", "category": "Security"}]
    assert [d["name"] for d in await repo.list_all()] == ["GitHub"]


def test_service_rules_need_service_event_types() -> None:
    from fastapi import HTTPException

    from app.api.v1.notifications import _check_rule
    from app.schemas.notification import NotificationRuleCreate

    with pytest.raises(HTTPException):
        _check_rule(NotificationRuleCreate(name="x", ruleType="service", appriseTag="all", eventTypes=["scan_completed"]))
    _check_rule(NotificationRuleCreate(
        name="x", ruleType="service", appriseTag="all", eventTypes=["service_incident"],
        serviceMinImpact="major", serviceNotifyOn="start", serviceIds=["s1"],
    ))


async def test_service_message_names_service_state_and_link(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.services.notification_service import NotificationService

    notifier = NotificationService.__new__(NotificationService)

    async def no_template(*_args: Any) -> None:
        return None

    monkeypatch.setattr(notifier, "_resolve_template", no_template)
    doc = status_event_doc(SERVICE, _event(impact="critical"), NOW)
    title, body, kind = await notifier._service_message({"name": "Plattform"}, SERVICE, doc, "new", "all")
    assert title.endswith("GitHub: Outage") and kind == "failure"
    assert "Status: investigating" in body and "Actions" in body and "https://stspg.io/x" in body
    resolved = status_event_doc(SERVICE, _event(status="resolved", resolved_at=NOW), NOW)
    title, _, kind = await notifier._service_message({"name": "Plattform"}, SERVICE, resolved, "resolved", "all")
    assert title.endswith("GitHub: Resolved") and kind == "success"


async def test_upcoming_maintenances_soonest_first(service: tuple[FollowedServiceService, list[Any]]) -> None:
    svc, _ = service
    soon = datetime.now(UTC) + timedelta(days=5)
    later = datetime.now(UTC) + timedelta(days=20)
    _FakeSources.reading = StatusReading(
        adapter="statuspage", page_name="Cloudflare", indicator="none",
        events=(
            _event(external_id="later", kind="maintenance", title="IAD", status="scheduled", impact="maintenance",
                   components=(), started_at=later),
            _event(external_id="soon", kind="maintenance", title="DFW", status="scheduled", impact="maintenance",
                   components=(), started_at=soon),
        ),
    )
    created = await svc.create_service(FollowedServiceCreateRequest(
        name="Cloudflare", statusUrl="https://www.cloudflarestatus.com", statusAdapter="statuspage",
    ))
    assert [e.title for e in created.upcoming_events] == ["DFW", "IAD"]


# ---------------------------------------------------------------------------
# Microsoft (status.cloud.microsoft)
# ---------------------------------------------------------------------------

M365 = "https://status.cloud.microsoft"


def test_microsoft_all_up_reads_components_and_no_events() -> None:
    reading = parse_microsoft_status(
        _json("microsoft_status_mac.json"), _json("microsoft_status_m365consumer.json"), "m365", f"{M365}/m365"
    )
    names = [c.name for c in reading.components]
    assert names[0] == "Microsoft 365 admin center" and "Outlook.com" in names and "OneDrive" in names
    assert len(names) == 11
    assert {c.status for c in reading.components} == {"operational"}
    assert reading.indicator == "none" and reading.events == () and reading.lists_all_open
    assert reading.page_name == "Microsoft 365"


def test_microsoft_degradation_is_an_open_incident_and_restored_resolves() -> None:
    services = _json("microsoft_status_m365consumer.json")
    services[8] = {**services[8], "Id": None, "Status": "Service degradation", "Title": "",
                   "AuthoredDateTime": "2026-12-19T07:00:00+00:00", "Message": "<p>Users can't <b>sign in</b>.</p>"}
    admin = {**_json("microsoft_status_mac.json"), "Status": "Service degradation", "Title": "Admin center down"}
    reading = parse_microsoft_status(admin, services, "m365", f"{M365}/m365")
    assert reading.indicator == "major"
    by_name = {e.components[0]: e for e in reading.events}
    outlook = by_name["Outlook.com"]
    assert outlook.title == "Service degradation on Outlook.com" and outlook.impact == "major"
    assert outlook.status == "investigating" and not outlook.resolved
    assert outlook.external_id == "Outlook.com|2026-12-19T07:00:00+00:00"
    assert outlook.latest_update.startswith("Users can't sign in") and "<" not in outlook.latest_update
    assert by_name["Microsoft 365 admin center"].external_id == "55b5ed48-149a-4fb9-b6d6-d0dafc3e59aa"
    assert by_name["Microsoft 365 admin center"].title == "Admin center down"
    assert all(e.url == f"{M365}/m365" for e in reading.events)

    services[8] = {**services[8], "Status": "Service restored"}
    restored = parse_microsoft_status(_json("microsoft_status_mac.json"), services, "m365", f"{M365}/m365")
    event = restored.events[0]
    assert event.resolved and event.resolved_at is not None and restored.indicator == "none"


def test_microsoft_refuses_other_answers_and_picks_the_page() -> None:
    with pytest.raises(SourceError):
        parse_microsoft_status({"value": []}, [], "m365", M365)
    with pytest.raises(SourceError):
        parse_microsoft_status(_json("microsoft_status_mac.json"), {"x": 1}, "m365", M365)
    assert microsoft_page(f"{M365}/m365/referrer=serviceStatusRedirect") == "m365"
    assert microsoft_page(f"{M365}/ppac") == "ppac"
    assert microsoft_page(M365) == "m365"


async def test_detect_microsoft_status_page() -> None:
    client = _client({
        f"{M365}/api/posts/mac": httpx.Response(200, json=_json("microsoft_status_mac.json")),
        f"{M365}/api/posts/m365Consumer": httpx.Response(200, json=_json("microsoft_status_m365consumer.json")),
    })
    detection = await client.detect(f"{M365}/m365/referrer=serviceStatusRedirect")
    assert detection.adapter == "microsoft" and detection.url == f"{M365}/m365"
    assert len(detection.reading.components) == 11


def test_ended_events_resolves_incidents_a_complete_reading_drops() -> None:
    doc = {"_id": "svc"}
    open_doc = status_event_doc(doc, _event(external_id="a"), NOW)
    still = status_event_doc(doc, _event(external_id="b"), NOW)
    done = {**status_event_doc(doc, _event(external_id="c"), NOW), "resolved": True}
    existing = {d["_id"]: d for d in (open_doc, still, done)}
    ended = ended_events(existing, [still], NOW)
    assert [d["_id"] for d in ended] == [open_doc["_id"]]
    assert ended[0]["resolved"] and ended[0]["status"] == "resolved" and ended[0]["resolved_at"] == NOW


async def test_microsoft_incident_ends_when_its_post_is_back_to_available(
    service: tuple[FollowedServiceService, list[Any]],
) -> None:
    svc, sent = service
    up = parse_microsoft_status(
        _json("microsoft_status_mac.json"), _json("microsoft_status_m365consumer.json"), "m365", f"{M365}/m365"
    )
    _FakeSources.reading = up
    created = await svc.create_service(FollowedServiceCreateRequest(
        name="Microsoft 365", statusUrl=f"{M365}/m365/referrer=serviceStatusRedirect", statusAdapter="statuspage",
    ))
    assert created.state == "operational" and created.status_adapter == "microsoft"
    assert created.status_url == f"{M365}/m365"

    services = _json("microsoft_status_m365consumer.json")
    services[8] = {**services[8], "Status": "Service degradation", "AuthoredDateTime": "2026-12-19T07:00:00+00:00"}
    _FakeSources.reading = parse_microsoft_status(_json("microsoft_status_mac.json"), services, "m365", f"{M365}/m365")
    await svc.poll(created.id)
    assert [c for _, c in sent] == ["new"]
    assert (await svc.get_service(created.id)).state == "major"

    sent.clear()
    _FakeSources.reading = up
    await svc.poll(created.id)
    assert [c for _, c in sent] == ["resolved"]
    assert (await svc.get_service(created.id)).state == "operational"


# ---------------------------------------------------------------------------
# CSAF sources as security notices
# ---------------------------------------------------------------------------

from app.schemas.followed_service import ServiceCsafCheckRequest  # noqa: E402
from app.services import csaf_service  # noqa: E402
from app.services.service_events import csaf_event_docs, csaf_matches  # noqa: E402


def _csaf_entry(doc_id: str, product: str, status: str = "affected", cve: str = "CVE-2026-10",
                severity: str | None = "high") -> dict[str, Any]:
    return {"doc_id": doc_id, "product": product, "status": status, "cve": cve, "severity": severity}


def test_csaf_matches_whole_words_and_skips_not_affected() -> None:
    entries = [
        _csaf_entry("d1", "Microsoft Teams for Desktop"),
        _csaf_entry("d1", "Microsoft Teams Rooms", status="not_affected"),
        _csaf_entry("d2", "Steamship Manager"),  # "Teams" inside a word does not count
        _csaf_entry("d3", "Microsoft Entra ID", status="under_investigation"),
    ]
    found = csaf_matches(entries, ["Teams", "Entra ID"])
    assert [(e["doc_id"], e["product"]) for e in found] == [
        ("d1", "Microsoft Teams for Desktop"), ("d3", "Microsoft Entra ID"),
    ]
    assert csaf_matches(entries, [""]) == []


def test_csaf_event_docs_one_notice_per_document() -> None:
    initial = NOW - timedelta(days=5)
    documents = [
        {"_id": "s1|ADV-1", "tracking_id": "ADV-1", "title": "Teams spoofing", "url": "https://msrc.example/ADV-1",
         "initial_release": initial, "current_release": NOW},
        {"_id": "s1|ADV-2", "tracking_id": "ADV-2", "title": "Windows only", "initial_release": NOW,
         "current_release": NOW},
    ]
    entries = [
        _csaf_entry("s1|ADV-1", "Microsoft Teams for Mac", severity="medium", cve="CVE-2026-2"),
        _csaf_entry("s1|ADV-1", "Microsoft Teams for Desktop", severity="critical", cve="CVE-2026-1"),
        _csaf_entry("s1|ADV-1", "Microsoft Teams Classic", status="fixed", severity="low", cve="CVE-2026-1"),
        _csaf_entry("s1|ADV-2", "Windows 11"),
    ]
    docs = csaf_event_docs({"_id": "svc"}, "s1", "MSRC", documents, entries, ["Teams"], NOW)
    assert len(docs) == 1
    doc = docs[0]
    assert doc["_id"] == "svc|csaf:s1|s1|ADV-1" and doc["source"] == "csaf:s1" and doc["kind"] == "security"
    # Severity: worst of the affected statements only.
    assert doc["severity"] == "critical"
    assert doc["components"] == ["Microsoft Teams Classic", "Microsoft Teams for Desktop", "Microsoft Teams for Mac"]
    assert doc["cve_ids"] == ["CVE-2026-1", "CVE-2026-2"]
    assert doc["origin"] == "CSAF: MSRC" and doc["sort_at"] == initial
    assert doc["latest_update"] == f"ADV-1, revised {NOW.date().isoformat()}"


def test_mentions_skip_the_services_own_csaf_feed() -> None:
    advisories = [{"_id": "a", "feed": "MSRC", "title": "Microsoft Teams spoofing"},
                  {"_id": "b", "feed": "CERT-FR", "title": "Vulnérabilité dans Microsoft Teams"}]
    found = mentions({"name": "Teams"}, advisories, own_feeds=["msrc"])
    assert [a["_id"] for a in found] == ["b"]


async def _csaf_source(name: str = "MSRC") -> str:
    repo = await csaf_service.get_csaf_service().sources()
    source_id = f"src-{name.lower()}"
    await repo.insert({"_id": source_id, "name": name, "name_key": name.casefold(),
                       "url": "https://msrc.microsoft.com/csaf/advisories/"})
    return source_id


async def _csaf_document(source_id: str, tracking: str, products: list[str], *, stored: datetime) -> None:
    repo = await csaf_service.get_csaf_service().documents()
    await repo.save(
        {"_id": f"{source_id}|{tracking}", "source_id": source_id, "tracking_id": tracking, "title": f"{tracking} advisory",
         "category": "csaf_security_advisory", "initial_release": stored, "current_release": stored,
         "updated_at": stored},
        [{"cve": "CVE-2026-1", "status": "affected", "product": p, "severity": "high"} for p in products],
    )


async def test_csaf_source_first_read_silent_then_new_document_notifies(
    service: tuple[FollowedServiceService, list[Any]],
) -> None:
    svc, sent = service
    source_id = await _csaf_source()
    await _csaf_document(source_id, "ADV-1", ["Microsoft Teams for Desktop"], stored=datetime.now(UTC) - timedelta(days=2))
    await _csaf_document(source_id, "ADV-2", ["Windows 11"], stored=datetime.now(UTC) - timedelta(days=2))
    created = await svc.create_service(FollowedServiceCreateRequest(
        name="Microsoft 365", csafSources=[{"sourceId": source_id, "products": ["Teams"]}],
    ))
    assert sent == []
    link = created.csaf_sources[0]
    assert (link.source_name, link.items, link.products) == ("MSRC", 1, ["Teams"])
    assert created.last_security is not None and created.last_security.title == "ADV-1 advisory"

    await _csaf_document(source_id, "ADV-3", ["Microsoft Teams for Mac"], stored=datetime.now(UTC))
    await svc.poll(created.id)
    assert [(d["title"], d["severity"], c) for d, c in sent] == [("ADV-3 advisory", "high", "new")]


async def test_changing_csaf_products_starts_over_silently(service: tuple[FollowedServiceService, list[Any]]) -> None:
    svc, sent = service
    source_id = await _csaf_source()
    await _csaf_document(source_id, "ADV-1", ["Microsoft Teams for Desktop"], stored=datetime.now(UTC))
    await _csaf_document(source_id, "ADV-2", ["Microsoft Entra ID"], stored=datetime.now(UTC))
    created = await svc.create_service(FollowedServiceCreateRequest(
        name="M365", csafSources=[{"sourceId": source_id, "products": ["Teams"]}],
    ))
    updated = await svc.update_service(created.id, FollowedServiceUpdateRequest(
        csafSources=[{"sourceId": source_id, "products": ["Entra ID"]}],
    ))
    assert updated is not None and sent == []
    titles = {e.title for e in await svc.list_events(service_id=created.id)}
    assert titles == {"ADV-2 advisory"}

    removed = await svc.update_service(created.id, FollowedServiceUpdateRequest(csafSources=[]))
    assert removed is not None and removed.csaf_sources == []
    assert await svc.list_events(service_id=created.id) == []


async def test_unknown_csaf_source_is_refused_and_a_removed_one_is_marked(
    service: tuple[FollowedServiceService, list[Any]],
) -> None:
    svc, _ = service
    with pytest.raises(SourceError):
        await svc.create_service(FollowedServiceCreateRequest(name="X", csafSources=[{"sourceId": "nope"}]))
    source_id = await _csaf_source()
    created = await svc.create_service(FollowedServiceCreateRequest(name="X", csafSources=[{"sourceId": source_id}]))
    await (await csaf_service.get_csaf_service().sources()).delete(source_id)
    await svc.poll(created.id)
    state = (await svc.get_service(created.id)).csaf_sources[0]
    assert state.error_kind == "missing" and state.source_name == "MSRC"


async def test_csaf_check_counts_matching_documents_and_names_products(
    service: tuple[FollowedServiceService, list[Any]],
) -> None:
    svc, _ = service
    source_id = await _csaf_source()
    await _csaf_document(source_id, "ADV-1", ["Microsoft Teams for Desktop", "Microsoft Teams for Mac"], stored=NOW)
    await _csaf_document(source_id, "ADV-2", ["Windows 11"], stored=NOW)
    result = await svc.check_csaf(ServiceCsafCheckRequest(sourceId=source_id, products=[], name="Teams"))
    assert (result.ok, result.documents, result.matching) == (True, 2, 1)
    assert set(result.products) == {"Microsoft Teams for Desktop", "Microsoft Teams for Mac"}
    assert not (await svc.check_csaf(ServiceCsafCheckRequest(sourceId="nope"))).ok
    options = await svc.csaf_source_options()
    assert [(o.name, o.preset_id) for o in options] == [("MSRC", "microsoft")]
