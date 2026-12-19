"""What happened at a followed service, and whether anyone has to hear about it.

Pure functions only: the service layer feeds them documents and readings and
writes what they return. An event is one incident, maintenance, security notice
or CERT mention; its ``_id`` is ``<service>|<source>|<external id>``, so a page
that reports the same incident again updates it instead of adding one.
"""
from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from app.services.ingestion.cert_feed_client import CertAdvisoryItem
from app.services.service_status_sources import RESOLVED_STATUSES, COMPONENT_IMPACT, StatusEvent, StatusReading

EventKind = Literal["incident", "maintenance", "security", "mention"]
EVENT_KINDS: tuple[str, ...] = ("incident", "maintenance", "security", "mention")
Change = Literal["new", "updated", "resolved"]

# Notification rule event types (``event_types`` of a ``service`` rule).
SERVICE_RULE_EVENTS: tuple[str, ...] = (
    "service_incident",
    "service_maintenance",
    "service_security",
    "service_mention",
)
NOTIFY_ON: tuple[str, ...] = ("start_end", "every", "start")
STATE_RANK = {"operational": 0, "maintenance": 1, "minor": 2, "major": 3, "critical": 4}
STATES: tuple[str, ...] = ("operational", "maintenance", "minor", "major", "critical", "unknown")
IMPACT_RANK = {"none": 0, "minor": 1, "major": 2, "critical": 3}
SEVERITY_RANK = {"unknown": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

# A feed reports no overall status, so an incident counts as open while its last
# item is younger than this and names no resolution.
FEED_OPEN_WINDOW = timedelta(days=3)
# What the first mention scan of a new service looks back over (written silently).
MENTION_BOOTSTRAP = timedelta(days=30)
_FINGERPRINT = ("title", "status", "impact", "components", "latest_update", "resolved_at", "url", "severity", "cve_ids")


def event_id(service_id: str, source: str, external_id: str) -> str:
    key = external_id if len(external_id) <= 200 else hashlib.sha256(external_id.encode()).hexdigest()
    return f"{service_id}|{source}|{key}"


def affects_followed(components: Iterable[str], followed: Iterable[str]) -> bool:
    """An event touches the followed part of a service: no filter, or no components named, or an overlap."""
    wanted = {name.casefold() for name in followed if name}
    named = {name.casefold() for name in components if name}
    return not wanted or not named or bool(wanted & named)


def status_event_doc(service: dict[str, Any], event: StatusEvent, now: datetime) -> dict[str, Any]:
    started = event.started_at or event.updated_at or now
    return {
        "_id": event_id(str(service["_id"]), "status", event.external_id),
        "service_id": str(service["_id"]),
        "source": "status",
        "kind": event.kind,
        "title": event.title,
        "url": event.url,
        "status": event.status,
        "impact": event.impact,
        "severity": None,
        "components": list(event.components),
        "cve_ids": [],
        "origin": None,
        "started_at": started,
        "updated_at": event.updated_at or started,
        "resolved_at": event.resolved_at,
        "sort_at": started,
        "latest_update": event.latest_update,
        "resolved": event.resolved,
        "affects_followed": affects_followed(event.components, service.get("components") or []),
    }


def security_event_doc(
    service: dict[str, Any], feed_url: str, item: CertAdvisoryItem, now: datetime, severity: str | None = None
) -> dict[str, Any]:
    published = item.published or now
    return {
        "_id": event_id(str(service["_id"]), f"feed:{hashlib.sha256(feed_url.encode()).hexdigest()[:12]}", item.guid),
        "service_id": str(service["_id"]),
        "source": "feed",
        "kind": "security",
        "title": item.title or "Untitled",
        "url": item.url,
        "status": None,
        "impact": None,
        "severity": severity,
        "components": [],
        "cve_ids": list(item.cve_ids)[:50],
        "origin": feed_url,
        "started_at": published,
        "updated_at": published,
        "resolved_at": None,
        "sort_at": published,
        "latest_update": item.summary[:500],
        "resolved": True,
        "affects_followed": True,
    }


def mention_event_doc(service: dict[str, Any], advisory: dict[str, Any], now: datetime) -> dict[str, Any]:
    published = advisory.get("published") or now
    return {
        "_id": event_id(str(service["_id"]), "mention", str(advisory["_id"])),
        "service_id": str(service["_id"]),
        "source": "mention",
        "kind": "mention",
        "title": advisory.get("title") or advisory.get("feed") or "Untitled",
        "url": advisory.get("url"),
        "status": None,
        "impact": None,
        "severity": None,
        "components": [],
        "cve_ids": list(advisory.get("cve_ids") or [])[:50],
        "origin": advisory.get("feed"),
        "started_at": published,
        "updated_at": published,
        "resolved_at": None,
        "sort_at": published,
        "latest_update": "",
        "resolved": True,
        "affects_followed": True,
    }


CSAF_MAX_PRODUCTS = 10
_CSAF_SEVERITIES = ("critical", "high", "medium", "low")


def csaf_terms(link: dict[str, Any], service: dict[str, Any]) -> list[str]:
    """What a CSAF link looks for in product names: its own products, else the service's terms or name."""
    return list(link.get("products") or service.get("terms") or [service.get("name") or ""])


def csaf_matches(entries: Iterable[dict[str, Any]], terms: Iterable[str]) -> list[dict[str, Any]]:
    """Statements about a product whose name contains one of the terms as whole words.

    A product listed as not affected is no news; affected, fixed and under
    investigation are.
    """
    patterns = term_patterns(terms)
    if not patterns:
        return []
    return [
        entry
        for entry in entries
        if entry.get("status") != "not_affected" and any(p.search(str(entry.get("product") or "")) for p in patterns)
    ]


def csaf_event_docs(
    service: dict[str, Any],
    source_id: str,
    source_name: str,
    documents: Iterable[dict[str, Any]],
    entries: Iterable[dict[str, Any]],
    terms: Iterable[str],
    now: datetime,
) -> list[dict[str, Any]]:
    """One security notice per CSAF document that makes a statement about the service's products."""
    by_document: dict[str, list[dict[str, Any]]] = {}
    for entry in csaf_matches(entries, terms):
        by_document.setdefault(str(entry.get("doc_id")), []).append(entry)
    docs: list[dict[str, Any]] = []
    for document in documents:
        matched = by_document.get(str(document["_id"]))
        if not matched:
            continue
        initial = document.get("initial_release") or document.get("current_release") or now
        current = document.get("current_release") or initial
        products = sorted({str(e.get("product") or "") for e in matched} - {""}, key=str.casefold)
        severities = {e.get("severity") for e in matched if e.get("status") == "affected"}
        tracking = str(document.get("tracking_id") or "")
        revised = current.date() != initial.date() if isinstance(current, datetime) and isinstance(initial, datetime) else False
        docs.append({
            "_id": event_id(str(service["_id"]), f"csaf:{source_id}", str(document["_id"])),
            "service_id": str(service["_id"]),
            "source": f"csaf:{source_id}",
            "kind": "security",
            "title": document.get("title") or tracking or "Untitled",
            "url": document.get("url") or document.get("json_url"),
            "status": None,
            "impact": None,
            "severity": next((s for s in _CSAF_SEVERITIES if s in severities), None),
            "components": products[:CSAF_MAX_PRODUCTS],
            "cve_ids": sorted({str(e.get("cve")) for e in matched if e.get("cve")})[:50],
            "origin": f"CSAF: {source_name}",
            "started_at": initial,
            "updated_at": current,
            "resolved_at": None,
            "sort_at": initial,
            "latest_update": f"{tracking}, revised {current.date().isoformat()}" if revised else tracking,
            "resolved": True,
            "affects_followed": True,
        })
    return docs


def _fingerprint(doc: dict[str, Any]) -> tuple[Any, ...]:
    return tuple(str(doc.get(key)) for key in _FINGERPRINT)


def diff_events(
    existing: dict[str, dict[str, Any]], incoming: Iterable[dict[str, Any]], now: datetime
) -> list[tuple[dict[str, Any], Change]]:
    """The incoming documents that are new or differ from what is stored, with what changed."""
    changes: list[tuple[dict[str, Any], Change]] = []
    for doc in incoming:
        old = existing.get(doc["_id"])
        if old is None:
            changes.append(({**doc, "first_seen_at": now, "changed_at": now}, "new"))
            continue
        if _fingerprint(old) == _fingerprint(doc):
            continue
        change: Change = "resolved" if doc.get("resolved") and not old.get("resolved") else "updated"
        changes.append(({**doc, "first_seen_at": old.get("first_seen_at") or now, "changed_at": now}, change))
    return changes


def ended_events(
    existing: dict[str, dict[str, Any]], incoming: Iterable[dict[str, Any]], now: datetime
) -> list[dict[str, Any]]:
    """Stored open incidents a complete reading no longer lists, marked resolved now.

    Only for sources that list every open event and keep no history (Microsoft's
    posts go back to "Available" and the incident is gone).
    """
    listed = {doc["_id"] for doc in incoming}
    ended: list[dict[str, Any]] = []
    for doc in existing.values():
        if doc["_id"] in listed or doc.get("kind") != "incident" or doc.get("resolved"):
            continue
        ended.append({**doc, "status": "resolved", "resolved": True, "resolved_at": now, "updated_at": now})
    return ended


def is_open(event: dict[str, Any], now: datetime) -> bool:
    """An incident or maintenance still going on. Feed incidents lapse after ``FEED_OPEN_WINDOW``."""
    if event.get("kind") not in ("incident", "maintenance") or event.get("resolved"):
        return False
    if event.get("kind") == "maintenance" and event.get("status") == "scheduled":
        start = _aware(event.get("started_at"))
        return start is not None and start <= now
    if event.get("impact") is None:
        updated = _aware(event.get("updated_at"))
        return updated is not None and now - updated <= FEED_OPEN_WINDOW
    return True


def is_upcoming(event: dict[str, Any], now: datetime) -> bool:
    start = _aware(event.get("started_at"))
    return (
        event.get("kind") == "maintenance"
        and event.get("status") == "scheduled"
        and start is not None
        and start > now
    )


def _aware(value: Any) -> datetime | None:
    if not isinstance(value, datetime):
        return None
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def _worse(a: str, b: str) -> str:
    return a if STATE_RANK.get(a, -1) >= STATE_RANK.get(b, -1) else b


def _event_state(event: dict[str, Any]) -> str:
    if event.get("kind") == "maintenance":
        return "maintenance"
    impact = event.get("impact")
    if impact in ("major", "critical"):
        return impact
    # "none" incidents still say something is wrong; unknown (feed) impact too.
    return "minor"


def current_state(
    reading: StatusReading | None,
    open_events: Iterable[dict[str, Any]],
    followed: Iterable[str],
) -> str:
    """The service's state now: the worst of its followed components and its open events."""
    if reading is None:
        return "unknown"
    followed = [name for name in followed if name]
    state = "operational"
    if followed and reading.components:
        wanted = {name.casefold() for name in followed}
        for component in reading.components:
            if component.name.casefold() in wanted:
                impact = COMPONENT_IMPACT.get(component.status, "none")
                state = _worse(state, _impact_state(impact))
    elif reading.indicator:
        state = _worse(state, _impact_state(reading.indicator))
    for event in open_events:
        if event.get("affects_followed", True):
            state = _worse(state, _event_state(event))
    return state


def _impact_state(impact: str) -> str:
    return {"none": "operational", "maintenance": "maintenance"}.get(impact, impact if impact in STATE_RANK else "operational")


def term_patterns(terms: Iterable[str]) -> list[re.Pattern[str]]:
    patterns = []
    for term in terms:
        term = term.strip()
        if len(term) >= 2:
            patterns.append(re.compile(rf"(?<![\w.-]){re.escape(term)}(?![\w-])", re.IGNORECASE))
    return patterns


def mentions(
    service: dict[str, Any], advisories: Iterable[dict[str, Any]], own_feeds: Iterable[str] = ()
) -> list[dict[str, Any]]:
    """CERT, vendor and community advisories whose title names one of the service's terms.

    ``own_feeds``: feeds the service already reads as security notices (its CSAF
    sources), so the same advisory is not reported twice.
    """
    patterns = term_patterns(service.get("terms") or [service.get("name") or ""])
    if not patterns:
        return []
    own = {str(service.get("name") or "").casefold(), *(str(f).casefold() for f in own_feeds)}
    return [
        advisory
        for advisory in advisories
        if str(advisory.get("feed") or "").casefold() not in own
        and any(p.search(str(advisory.get("title") or "")) for p in patterns)
    ]


def category_matches(item: CertAdvisoryItem, category: str | None) -> bool:
    if not category:
        return True
    wanted = category.strip().casefold()
    return any(c.strip().casefold() == wanted for c in item.categories)


def rule_matches(rule: dict[str, Any], service: dict[str, Any], event: dict[str, Any], change: Change) -> bool:
    """Whether a ``service`` notification rule sends this change."""
    kind = event.get("kind")
    if f"service_{kind}" not in (rule.get("event_types") or []):
        return False
    if rule.get("service_ids") and str(service.get("_id")) not in rule["service_ids"]:
        return False
    if rule.get("service_critical_only") and not service.get("critical"):
        return False
    if kind in ("security", "mention"):
        if change != "new":
            return False
        threshold = rule.get("scan_severity_threshold") if kind == "security" else None
        if threshold:
            return SEVERITY_RANK.get(event.get("severity") or "unknown", 0) >= SEVERITY_RANK.get(threshold, 0)
        return True
    if not event.get("affects_followed", True):
        return False
    if kind == "incident" and rule.get("service_min_impact"):
        impact = event.get("impact") or "minor"
        if IMPACT_RANK.get(impact, 1) < IMPACT_RANK.get(rule["service_min_impact"], 0):
            return False
    notify_on = rule.get("service_notify_on") or "start_end"
    if notify_on == "every":
        return True
    if notify_on == "start":
        return change == "new"
    return change in ("new", "resolved")


def resolved_word(status: str | None) -> bool:
    return (status or "") in RESOLVED_STATUSES
