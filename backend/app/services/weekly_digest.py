"""Weekly digest: one message a week with what changed in your stack.

A ``digest`` notification rule names a weekday (0 = Monday) and an hour in the
container's ``TZ``. The hourly job sends each rule once per slot: due when the
latest slot is later than the rule's last evaluation (or its creation, so a new
rule waits for its first slot). The message covers the seven days before.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any
from zoneinfo import ZoneInfo

import structlog

log = structlog.get_logger()

WEEK = timedelta(days=7)
DIGEST_TOP = 10
WEEKDAYS = ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")


def zone() -> ZoneInfo:
    try:
        return ZoneInfo(os.environ.get("TZ") or "UTC")
    except Exception:  # noqa: BLE001 - an unknown zone falls back to UTC
        return ZoneInfo("UTC")


def last_slot(now: datetime, weekday: int, hour: int, tz: ZoneInfo | None = None) -> datetime:
    """The latest ``weekday`` at ``hour`` in ``tz`` that is not after ``now``."""
    tz = tz or zone()
    local = now.astimezone(tz)
    slot = local.replace(hour=hour, minute=0, second=0, microsecond=0) - timedelta(days=(local.weekday() - weekday) % 7)
    if slot > local:
        slot -= WEEK
    return slot.astimezone(UTC)


def is_due(rule: dict[str, Any], now: datetime, tz: ZoneInfo | None = None) -> datetime | None:
    """The slot to send for, or None."""
    weekday, hour = rule.get("digest_weekday"), rule.get("digest_hour")
    if not isinstance(weekday, int) or not isinstance(hour, int):
        weekday, hour = 0, 8
    slot = last_slot(now, weekday, hour, tz)
    since = rule.get("last_evaluated_at") or rule.get("created_at")
    if isinstance(since, datetime):
        since = since if since.tzinfo else since.replace(tzinfo=UTC)
        if since >= slot:
            return None
    # A slot missed by more than a day (backend down) is not sent late.
    if now - slot > timedelta(days=1):
        return None
    return slot


@dataclass
class DigestData:
    since: datetime
    until: datetime
    new_count: int = 0
    new_items: list[dict[str, Any]] = field(default_factory=list)
    kev_items: list[dict[str, Any]] = field(default_factory=list)
    overdue_count: int = 0
    overdue_items: list[dict[str, Any]] = field(default_factory=list)
    resolved_count: int = 0
    open_count: int = 0
    csaf_documents: int = 0
    silent_systems: list[str] = field(default_factory=list)
    incidents: list[dict[str, Any]] = field(default_factory=list)

    @property
    def empty(self) -> bool:
        return not (self.new_count or self.kev_items or self.overdue_count or self.resolved_count
                    or self.silent_systems or self.incidents)


def _item_line(doc: dict[str, Any], fmt: Any) -> dict[str, str]:
    where = doc.get("where_name") or ""
    package = doc.get("package") or ""
    version = doc.get("version") or ""
    what = f"{package} {version}".strip()
    return {
        "id": doc.get("vuln_id") or "",
        "severity": (doc.get("severity") or "unknown").upper(),
        "where": where,
        "package": what,
        "due": fmt(doc["due_at"]) if isinstance(doc.get("due_at"), datetime) else "",
        "kev": "KEV" if doc.get("kev") else "",
    }


def render(data: DigestData, fmt_date: Any, rule_name: str = "") -> tuple[str, str, dict[str, Any]]:
    """Default title, body and template variables."""
    new_lines = [_item_line(d, fmt_date) for d in data.new_items[:DIGEST_TOP]]
    kev_lines = [_item_line(d, fmt_date) for d in data.kev_items[:DIGEST_TOP]]
    overdue_lines = [_item_line(d, fmt_date) for d in data.overdue_items[:DIGEST_TOP]]
    incident_lines = [
        {"service": e.get("service_name") or "", "title": e.get("title") or "",
         "impact": e.get("impact") if e.get("impact") not in (None, "", "none") else "",
         "status": "resolved" if e.get("resolved") else "open"}
        for e in data.incidents[:DIGEST_TOP]
    ]
    period = f"{fmt_date(data.since)} \u2013 {fmt_date(data.until)}"
    variables: dict[str, Any] = {
        "icon": "\U0001f4c5",
        "rule_name": rule_name,
        "period": period,
        "new_count": str(data.new_count),
        "kev_count": str(len(data.kev_items)),
        "overdue_count": str(data.overdue_count),
        "resolved_count": str(data.resolved_count),
        "open_count": str(data.open_count),
        "csaf_documents": str(data.csaf_documents),
        "silent_count": str(len(data.silent_systems)),
        "incident_count": str(len(data.incidents)),
        "new_list": new_lines,
        "kev_list": kev_lines,
        "overdue_list": overdue_lines,
        "silent_list": [{"name": n} for n in data.silent_systems[:DIGEST_TOP]],
        "incident_list": incident_lines,
    }
    title = f"\U0001f4c5 Hecate weekly digest \u2014 {data.overdue_count} overdue, {data.new_count} new"
    lines = [f"Week {period}", ""]
    lines.append(f"Open to fix: {data.open_count} \u00b7 overdue: {data.overdue_count} \u00b7 fixed this week: {data.resolved_count}")
    if data.csaf_documents:
        lines.append(f"Vendor advisories (CSAF) read this week: {data.csaf_documents}")

    def section(heading: str, rows: list[dict[str, str]], more: int, with_due: bool) -> None:
        if not rows:
            return
        lines.extend(["", heading])
        for row in rows:
            tail = f" \u2014 due {row['due']}" if with_due and row["due"] else ""
            kev = " [KEV]" if row["kev"] else ""
            lines.append(f"  \u2022 {row['id']}{kev} ({row['severity']}) {row['package']} on {row['where']}{tail}")
        if more > 0:
            lines.append(f"  ... and {more} more")

    section("Overdue:", overdue_lines, data.overdue_count - len(overdue_lines), True)
    section("Newly listed as exploited (KEV):", kev_lines, len(data.kev_items) - len(kev_lines), True)
    section("New in your stack:", new_lines, data.new_count - len(new_lines), True)
    if data.silent_systems:
        lines.extend(["", "Systems that stopped reporting:"])
        lines += [f"  \u2022 {name}" for name in data.silent_systems[:DIGEST_TOP]]
        if len(data.silent_systems) > DIGEST_TOP:
            lines.append(f"  ... and {len(data.silent_systems) - DIGEST_TOP} more")
    if incident_lines:
        lines.extend(["", "Service incidents:"])
        for row in incident_lines:
            impact = f", {row['impact']}" if row["impact"] else ""
            lines.append(f"  \u2022 {row['service']}: {row['title']} ({row['status']}{impact})")
        if len(data.incidents) > len(incident_lines):
            lines.append(f"  ... and {len(data.incidents) - len(incident_lines)} more")
    if data.empty:
        lines.extend(["", "Nothing new this week."])
    return title, "\n".join(lines), variables


async def collect(until: datetime) -> DigestData:
    """Everything the digest names. Each part is fail-soft."""
    from app.core.config import settings
    from app.db.mongo import get_database
    from app.services.remediation_service import get_remediation_service

    since = until - WEEK
    data = DigestData(since=since, until=until)
    remediation = get_remediation_service()
    try:
        collection = await remediation.collection()
        data.new_count = await remediation.count_new_since(since)
        data.new_items = await remediation.new_since(since, limit=DIGEST_TOP)
        data.kev_items = [
            doc async for doc in collection.find({"status": "open", "kev": True, "kev_date": {"$gte": since}})
            .sort([("due_at", 1)]).limit(DIGEST_TOP * 3)
        ]
        stats = await remediation.stats()
        data.overdue_count, data.open_count = stats["overdue"], stats["open"]
        data.overdue_items = await remediation.overdue(limit=DIGEST_TOP)
        data.resolved_count = await remediation.count_resolved_since(since)
    except Exception:  # noqa: BLE001
        log.warning("digest.remediation_failed", exc_info=True)
    try:
        database = await get_database()
        data.csaf_documents = await database[settings.mongo_csaf_documents_collection].count_documents(
            {"updated_at": {"$gte": since}}
        )
    except Exception:  # noqa: BLE001
        log.warning("digest.csaf_failed", exc_info=True)
    try:
        from app.services.inventory_system_service import get_inventory_system_service

        listing = await get_inventory_system_service().list_systems()
        stale_after = timedelta(days=listing.stale_after_days)
        for system in listing.items:
            last = system.last_report_at
            if system.retired_at or last is None:
                continue
            went_silent = last + stale_after
            if since <= went_silent < until:
                data.silent_systems.append(system.name)
    except Exception:  # noqa: BLE001
        log.warning("digest.systems_failed", exc_info=True)
    try:
        from app.services.followed_service_service import get_followed_service_service

        events = await (await get_followed_service_service()).list_events(days=7, kinds=["incident"], limit=200)
        data.incidents = [
            e.model_dump() for e in events
            if e.affects_followed and e.started_at and e.started_at >= since
        ]
    except Exception:  # noqa: BLE001
        log.warning("digest.services_failed", exc_info=True)
    return data
