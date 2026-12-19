"""Fix first: tiers, deadlines and the open/resolved bookkeeping. Pure functions.

A *remediation item* is one vulnerability where it hits you: a package version
in a scan target's latest scan, or an inventory product. Its tier decides the
deadline, counted from when Hecate first saw it there:

* ``kev``: listed in CISA's KEV catalogue or VulnCheck KEV. The clock starts at
  the later of first seen and the listing.
* ``critical`` / ``high`` / ``medium`` / ``low``: the severity (unknown counts
  as low).
* An internet-facing target or system moves the item one tier up (switchable).

Rules give groups of targets and systems their own days: the first rule whose
conditions all hold decides, tiers it leaves empty keep the default days.
"""
from __future__ import annotations

import hashlib
import re
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

TIERS: tuple[str, ...] = ("kev", "critical", "high", "medium", "low")
DEFAULT_SLA_DAYS: dict[str, int] = {"kev": 7, "critical": 15, "high": 30, "medium": 90, "low": 180}
SLA_MAX_DAYS = 3650
DUE_SOON = timedelta(days=7)
MAX_RULES = 20
MAX_PATTERNS = 20
EXPOSURES = ("internet", "internal")
# severity_score of the findings rollup: unknown 0, negligible 1, low 2 … critical 5.
SCORE_SEVERITY = {5: "critical", 4: "high", 3: "medium", 2: "low"}


def item_key(source: str, where: str, vuln_id: str, package: str = "", version: str = "") -> str:
    raw = "|".join((source, where, vuln_id.upper(), package, version))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def _days(value: Any, *, partial: bool) -> dict[str, int]:
    """Days per tier; out-of-range values are dropped (``partial``) or replaced by the default."""
    days: dict[str, int] = {} if partial else dict(DEFAULT_SLA_DAYS)
    if isinstance(value, dict):
        for tier in TIERS:
            raw = value.get(tier)
            if isinstance(raw, int) and not isinstance(raw, bool) and 1 <= raw <= SLA_MAX_DAYS:
                days[tier] = raw
    return days


def _strings(value: Any, limit: int, length: int) -> list[str]:
    if not isinstance(value, list):
        return []
    out: list[str] = []
    for raw in value:
        text = str(raw or "").strip()[:length]
        if text and text.casefold() not in {o.casefold() for o in out}:
            out.append(text)
    return out[:limit]


def clean_rule(value: Any) -> dict[str, Any] | None:
    """One rule, or None when it has no name or no condition (a rule without conditions would match everything)."""
    if not isinstance(value, dict):
        return None
    name = str(value.get("name") or "").strip()[:80]
    groups = [g.strip("/") for g in _strings(value.get("groups"), MAX_PATTERNS, 200) if g.strip("/")]
    environments = _strings(value.get("environments"), 10, 40)
    exposure = value.get("exposure") if value.get("exposure") in EXPOSURES else None
    if not name or not (groups or environments or exposure):
        return None
    rule_id = str(value.get("id") or "").strip()[:40] or uuid.uuid4().hex[:12]
    return {"id": rule_id, "name": name, "groups": groups, "environments": environments, "exposure": exposure,
            "days": _days(value.get("days"), partial=True)}


def clean_policy(value: Any) -> dict[str, Any]:
    """A stored policy merged over the defaults. A flat ``{tier: days}`` (2.8.0 before rules) still reads."""
    if not isinstance(value, dict):
        value = {}
    flat = not isinstance(value.get("days"), dict) and any(tier in value for tier in TIERS)
    rules: list[dict[str, Any]] = []
    for raw in value.get("rules") or []:
        rule = clean_rule(raw)
        if rule and rule["id"] not in {r["id"] for r in rules}:
            rules.append(rule)
    return {
        "days": _days(value if flat else value.get("days"), partial=False),
        "internet_step_up": value.get("internet_step_up") is not False,
        "rules": rules[:MAX_RULES],
    }


def _glob(pattern: str, text: str) -> bool:
    regex = "".join(".*" if ch == "*" else "." if ch == "?" else re.escape(ch) for ch in pattern.casefold())
    return re.fullmatch(regex, text.casefold()) is not None


def group_matches(pattern: str, group: str) -> bool:
    """``prod`` covers ``prod/dmz/web`` too; ``*`` and ``?`` are wildcards (``*`` crosses ``/``)."""
    parts = [p for p in (group or "").split("/") if p]
    return any(_glob(pattern, "/".join(parts[:depth])) for depth in range(1, len(parts) + 1))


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


def due_at(tier: str, first_seen: datetime, kev_date: datetime | None, days: dict[str, int]) -> datetime:
    start = first_seen
    if tier == "kev" and kev_date and kev_date > first_seen:
        start = kev_date
    return start + timedelta(days=days.get(tier, DEFAULT_SLA_DAYS[tier]))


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
    groups: tuple[str, ...] = ()  # scan target group, groups of linked inventory systems
    environment: str | None = None
    exposure: str | None = None  # "internet" | "internal" | None (unknown)


def rule_matches(rule: dict[str, Any], obs: Observation) -> bool:
    """Every condition the rule sets must hold; a rule without conditions never matches."""
    if not (rule.get("groups") or rule.get("environments") or rule.get("exposure")):
        return False
    if rule.get("groups") and not any(group_matches(p, g) for p in rule["groups"] for g in obs.groups):
        return False
    if rule.get("environments") and (obs.environment or "").casefold() not in {e.casefold() for e in rule["environments"]}:
        return False
    return not rule.get("exposure") or rule["exposure"] == obs.exposure


def deadline_for(obs: Observation, policy: dict[str, Any]) -> tuple[str, dict[str, int], dict[str, Any] | None]:
    """Tier, days per tier and the rule that decided (None = the default days)."""
    rule = next((r for r in policy.get("rules") or [] if rule_matches(r, obs)), None)
    days = {**(policy.get("days") or DEFAULT_SLA_DAYS), **((rule or {}).get("days") or {})}
    internet = obs.internet and policy.get("internet_step_up", True) is not False
    return tier_for(obs.severity, kev=obs.kev, internet=internet), days, rule


_SIGNATURE_FIELDS = ("severity", "cvss", "epss", "kev", "internet", "title", "fix_version", "where_name", "group",
                     "detail", "tier", "due_at", "rule_id", "rule_name")


def plan_sync(
    stored: dict[str, dict[str, Any]],
    observed: list[Observation],
    first_seen: dict[str, datetime],
    policy: dict[str, Any],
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
        tier, days, rule = deadline_for(obs, policy)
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
            "due_at": due_at(tier, start, obs.kev_date, days),
            "rule_id": rule["id"] if rule else None,
            "rule_name": rule["name"] if rule else None,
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
