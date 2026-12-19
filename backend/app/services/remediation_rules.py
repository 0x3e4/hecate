"""Fix first: tiers, deadlines and the open/resolved bookkeeping. Pure functions.

A *remediation item* is one vulnerability where it hits you: a package version
in a scan target's latest scan, or an inventory product. Its tier decides the
deadline, counted from when Hecate first saw it there:

* ``kev``: listed in CISA's KEV catalogue or VulnCheck KEV. The clock starts at
  the later of first seen and the listing.
* ``critical`` / ``high`` / ``medium`` / ``low``: the severity (unknown counts
  as low).
* An internet-facing target or system moves the item one tier up.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

TIERS: tuple[str, ...] = ("kev", "critical", "high", "medium", "low")
DEFAULT_SLA_DAYS: dict[str, int] = {"kev": 7, "critical": 15, "high": 30, "medium": 90, "low": 180}
SLA_MAX_DAYS = 3650
DUE_SOON = timedelta(days=7)
# severity_score of the findings rollup: unknown 0, negligible 1, low 2 … critical 5.
SCORE_SEVERITY = {5: "critical", 4: "high", 3: "medium", 2: "low"}


def item_key(source: str, where: str, vuln_id: str, package: str = "", version: str = "") -> str:
    raw = "|".join((source, where, vuln_id.upper(), package, version))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def clean_policy(value: Any) -> dict[str, int]:
    """A stored policy merged over the defaults; anything out of range is ignored."""
    policy = dict(DEFAULT_SLA_DAYS)
    if isinstance(value, dict):
        for tier in TIERS:
            days = value.get(tier)
            if isinstance(days, int) and not isinstance(days, bool) and 1 <= days <= SLA_MAX_DAYS:
                policy[tier] = days
    return policy


def tier_for(severity: str | None, *, kev: bool, internet: bool) -> str:
    if kev:
        return "kev"
    base = severity if severity in ("critical", "high", "medium", "low") else "low"
    if internet:
        return TIERS[max(0, TIERS.index(base) - 1)] if base != "critical" else "critical"
    return base


def _aware(value: Any) -> datetime | None:
    if not isinstance(value, datetime):
        return None
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def due_at(tier: str, first_seen: datetime, kev_date: datetime | None, policy: dict[str, int]) -> datetime:
    start = first_seen
    if tier == "kev" and kev_date and kev_date > first_seen:
        start = kev_date
    return start + timedelta(days=policy.get(tier, DEFAULT_SLA_DAYS[tier]))


@dataclass(frozen=True)
class Observation:
    """One item as the current data shows it."""

    key: str
    source: str  # "scan" | "inventory"
    where_id: str
    where_name: str
    vuln_id: str
    package: str
    version: str
    severity: str | None
    cvss: float | None
    epss: float | None
    kev: bool
    kev_date: datetime | None
    internet: bool
    title: str | None
    fix_version: str | None
    group: str | None = None
    detail: str | None = None  # e.g. the CSAF advisory that named an inventory match


_SIGNATURE_FIELDS = ("severity", "cvss", "epss", "kev", "internet", "title", "fix_version", "where_name", "group",
                     "detail", "tier", "due_at")


def plan_sync(
    stored: dict[str, dict[str, Any]],
    observed: list[Observation],
    first_seen: dict[str, datetime],
    policy: dict[str, int],
    now: datetime,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Documents to write and keys to resolve.

    ``stored`` holds the existing items (open and resolved) by key; ``first_seen``
    the first sighting of new keys where history knows it (else now). A resolved
    item that shows up again is a new occurrence and starts over.
    """
    writes: list[dict[str, Any]] = []
    seen_keys: set[str] = set()
    for obs in observed:
        if obs.key in seen_keys:
            continue
        seen_keys.add(obs.key)
        old = stored.get(obs.key)
        reopened = old is not None and old.get("status") == "resolved"
        if old is None or reopened:
            start = now if reopened else min(first_seen.get(obs.key, now), now)
        else:
            start = _aware(old.get("first_seen_at")) or now
        tier = tier_for(obs.severity, kev=obs.kev, internet=obs.internet)
        doc = {
            "_id": obs.key,
            "source": obs.source,
            "where_id": obs.where_id,
            "where_name": obs.where_name,
            "group": obs.group,
            "vuln_id": obs.vuln_id,
            "package": obs.package,
            "version": obs.version,
            "severity": obs.severity,
            "cvss": obs.cvss,
            "epss": obs.epss,
            "kev": obs.kev,
            "kev_date": obs.kev_date,
            "internet": obs.internet,
            "title": obs.title,
            "fix_version": obs.fix_version,
            "detail": obs.detail,
            "tier": tier,
            "first_seen_at": start,
            "due_at": due_at(tier, start, obs.kev_date, policy),
            "status": "open",
            "resolved_at": None,
        }
        if old is None or reopened or any(_norm(old.get(f)) != _norm(doc.get(f)) for f in _SIGNATURE_FIELDS):
            writes.append({**doc, "last_change_at": now})
    resolve = [key for key, doc in stored.items() if doc.get("status") == "open" and key not in seen_keys]
    return writes, resolve


def _norm(value: Any) -> Any:
    if isinstance(value, datetime):
        return _aware(value)
    if isinstance(value, float):
        return round(value, 4)
    return value


def state_of(doc: dict[str, Any], now: datetime) -> str:
    if doc.get("status") == "resolved":
        return "resolved"
    due = _aware(doc.get("due_at"))
    if due and due < now:
        return "overdue"
    if due and due - now <= DUE_SOON:
        return "due_soon"
    return "open"
