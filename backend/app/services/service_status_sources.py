"""Reading what a followed service publishes: its status page and its security feeds.

Two status adapters cover the services checked so far:

* ``statuspage``: Atlassian Statuspage's ``/api/v2`` (``summary.json``,
  ``incidents.json``, ``scheduled-maintenances.json``). incident.io pages answer
  the same API without maintenances; their maintenances come from ``/feed.rss``.
* ``feed``: an RSS or Atom history (Datadog, AWS, Azure, Slack, Zscaler). Status
  is read from the text of each item, impact is unknown.

Everything that leaves this module is plain text. A status page and a feed are
remote input: URLs are checked against private addresses before every request,
redirects are refused, bodies are capped, and no HTML survives.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from html.parser import HTMLParser
from typing import Any, Literal
from urllib.parse import urljoin, urlsplit

import httpx
import structlog
from dateutil import parser as date_parser

from app.core.config import settings
from app.services.http.public_host import is_public_url
from app.services.http.ssl import get_http_verify
from app.services.ingestion.cert_feed_client import CertAdvisoryItem, parse_feed, plain_text, safe_url
from app.utils.strings import has_control_chars

log = structlog.get_logger()

StatusAdapter = Literal["statuspage", "feed"]
STATUS_ADAPTERS: tuple[str, ...] = ("statuspage", "feed")

# Statuspage summaries of large services (Cloudflare: hundreds of PoPs) reach 200 KB,
# Zscaler's trust feed 800 KB, Datadog's config 1.8 MB.
MAX_BODY_BYTES = 4 * 1024 * 1024
MAX_URL_CHARS = 500
MAX_UPDATE_CHARS = 500
MAX_TITLE_CHARS = 300
MAX_COMPONENTS = 1000

IMPACTS: tuple[str, ...] = ("none", "minor", "major", "critical")
COMPONENT_IMPACT = {
    "operational": "none",
    "degraded_performance": "minor",
    "partial_outage": "major",
    "major_outage": "critical",
    "under_maintenance": "maintenance",
}
RESOLVED_STATUSES = frozenset({"resolved", "completed", "postmortem"})
# Paths a status page publishes its history under, tried in this order when the
# page names no feed itself (Statuspage, Datadog, incident.io, Instatus, Better Stack).
FEED_PATHS: tuple[str, ...] = ("/history.atom", "/history.rss", "/feed.rss", "/feed.atom", "/feed")

# A feed item's status word. Statuspage writes "<strong>Resolved</strong> - ...",
# incident.io "Status: Complete (...)", AWS "[RESOLVED]" or "Service is operating normally".
_STATUS_WORDS = re.compile(
    r"\b(resolved|completed?|monitoring|identified|investigating|in progress|scheduled|verifying|"
    r"postmortem|operating normally)\b",
    re.IGNORECASE,
)
_STATUS_NORMAL = {
    "complete": "completed",
    "completed": "completed",
    "operating normally": "resolved",
    "in progress": "in_progress",
}


class SourceError(Exception):
    """A status page or feed could not be read. ``kind`` is stable, ``message`` is for people."""

    def __init__(self, kind: str, message: str) -> None:
        super().__init__(message)
        self.kind = kind
        self.message = message


@dataclass(frozen=True)
class StatusComponent:
    id: str
    name: str
    status: str


@dataclass(frozen=True)
class StatusEvent:
    """One incident or maintenance as the page reports it now."""

    external_id: str
    kind: Literal["incident", "maintenance"]
    title: str
    status: str
    impact: str | None
    components: tuple[str, ...]
    started_at: datetime | None
    updated_at: datetime | None
    resolved_at: datetime | None
    url: str | None
    latest_update: str = ""

    @property
    def resolved(self) -> bool:
        return self.status in RESOLVED_STATUSES


@dataclass(frozen=True)
class StatusReading:
    adapter: str
    page_name: str | None
    # none / minor / major / critical / maintenance from the page; None when the
    # source has no overall status (a feed).
    indicator: str | None
    components: tuple[StatusComponent, ...] = ()
    events: tuple[StatusEvent, ...] = ()


@dataclass(frozen=True)
class Detection:
    adapter: str
    url: str
    provider: str
    reading: StatusReading
    notes: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# URLs
# ---------------------------------------------------------------------------


def check_url(value: str) -> str:
    """A URL a user enters for a status page or feed: http(s), a host, no credentials."""
    candidate = (value or "").strip()
    if not candidate or len(candidate) > MAX_URL_CHARS or has_control_chars(candidate):
        raise SourceError("invalid_url", "Enter an http(s) address of at most 500 characters.")
    try:
        parts = urlsplit(candidate)
    except ValueError as exc:
        raise SourceError("invalid_url", "This is not a valid address.") from exc
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        raise SourceError("invalid_url", "Only http and https addresses with a host name work.")
    if parts.username or parts.password:
        raise SourceError("invalid_url", "Leave user name and password out of the address.")
    return candidate


def origin(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"


# ---------------------------------------------------------------------------
# Parsing (pure)
# ---------------------------------------------------------------------------


def _date(value: Any) -> datetime | None:
    if not value or not isinstance(value, str):
        return None
    try:
        parsed = date_parser.isoparse(value)
    except (ValueError, OverflowError):
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _text(value: Any, limit: int) -> str:
    if not isinstance(value, str):
        return ""
    return plain_text(value)[:limit]


def parse_statuspage_summary(data: Any) -> tuple[str | None, str | None, tuple[StatusComponent, ...]]:
    """Page name, overall indicator and the components (groups left out) of a ``summary.json``."""
    if not isinstance(data, dict) or not isinstance(data.get("components"), list):
        raise SourceError("invalid", "The status page did not answer with a Statuspage summary.")
    page = data.get("page") if isinstance(data.get("page"), dict) else {}
    status = data.get("status") if isinstance(data.get("status"), dict) else {}
    indicator = status.get("indicator") if isinstance(status.get("indicator"), str) else None
    components: list[StatusComponent] = []
    for raw in data["components"]:
        if not isinstance(raw, dict) or raw.get("group") is True:
            continue
        name = _text(raw.get("name"), 200)
        if not name:
            continue
        components.append(
            StatusComponent(id=str(raw.get("id") or name)[:100], name=name, status=str(raw.get("status") or "")[:40])
        )
        if len(components) >= MAX_COMPONENTS:
            break
    return _text(page.get("name"), 200) or None, indicator, tuple(components)


def parse_statuspage_events(data: Any, base: str, kind: Literal["incident", "maintenance"]) -> list[StatusEvent]:
    """``incidents.json`` or ``scheduled-maintenances.json``: the newest 50 entries of each."""
    key = "incidents" if kind == "incident" else "scheduled_maintenances"
    if not isinstance(data, dict) or not isinstance(data.get(key), list):
        raise SourceError("invalid", f"The status page did not list {key.replace('_', ' ')}.")
    events: list[StatusEvent] = []
    for raw in data[key]:
        if not isinstance(raw, dict) or not raw.get("id"):
            continue
        updates = raw.get("incident_updates") if isinstance(raw.get("incident_updates"), list) else []
        latest = next((u for u in updates if isinstance(u, dict)), {})
        components = tuple(
            _text(c.get("name"), 200) for c in raw.get("components") or [] if isinstance(c, dict) and c.get("name")
        )
        impact = raw.get("impact") if raw.get("impact") in (*IMPACTS, "maintenance") else None
        url = safe_url(raw.get("shortlink")) or f"{base}/incidents/{str(raw['id'])[:100]}"
        events.append(
            StatusEvent(
                external_id=str(raw["id"])[:100],
                kind=kind,
                title=_text(raw.get("name"), MAX_TITLE_CHARS) or "Untitled",
                status=str(raw.get("status") or "unknown").lower()[:40],
                impact="maintenance" if kind == "maintenance" else impact,
                components=components,
                started_at=_date(raw.get("scheduled_for") if kind == "maintenance" else None)
                or _date(raw.get("started_at"))
                or _date(raw.get("created_at")),
                updated_at=_date(raw.get("updated_at")),
                resolved_at=_date(raw.get("resolved_at")),
                url=url,
                latest_update=_text(latest.get("body"), MAX_UPDATE_CHARS),
            )
        )
    return events


def feed_item_status(item: CertAdvisoryItem) -> str:
    """The status word an item of a status feed leads with, ``unknown`` when it has none."""
    for text in (item.summary, item.title, " ".join(item.categories)):
        match = _STATUS_WORDS.search(text or "")
        if match:
            word = match.group(1).lower()
            return _STATUS_NORMAL.get(word, word)
    return "unknown"


_MAINTENANCE_PREFIX = re.compile(r"^\s*(?:scheduled\s+)?maintenance\s*:\s*(?=\S)", re.IGNORECASE)


def _feed_item_kind(item: CertAdvisoryItem, status: str) -> Literal["incident", "maintenance"]:
    text = f"{item.title} {' '.join(item.categories)}".lower()
    if "maintenance" in text or status in ("scheduled", "in_progress"):
        return "maintenance"
    return "incident"


def parse_status_feed(items: list[CertAdvisoryItem]) -> list[StatusEvent]:
    events: list[StatusEvent] = []
    for item in items:
        status = feed_item_status(item)
        kind = _feed_item_kind(item, status)
        events.append(
            StatusEvent(
                external_id=item.guid[:200],
                kind=kind,
                # incident.io titles maintenances "Maintenance: <name>"; the kind already says so.
                title=_MAINTENANCE_PREFIX.sub("", item.title)[:MAX_TITLE_CHARS] or "Untitled",
                status=status,
                impact="maintenance" if kind == "maintenance" else None,
                components=(),
                started_at=item.published,
                updated_at=item.published,
                resolved_at=item.published if status in RESOLVED_STATUSES else None,
                url=item.url,
                latest_update=item.summary[:MAX_UPDATE_CHARS],
            )
        )
    return events


class _AlternateLinks(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag != "link":
            return
        values = {k.lower(): (v or "") for k, v in attrs}
        if "alternate" in values.get("rel", "").lower().split() and values.get("type", "").lower() in (
            "application/rss+xml",
            "application/atom+xml",
        ) and values.get("href"):
            self.links.append(values["href"])


def alternate_feed_links(html: str, base: str) -> list[str]:
    """``<link rel="alternate">`` feeds of an HTML page, absolute, http(s) only."""
    collector = _AlternateLinks()
    try:
        collector.feed(html[:500_000])
        collector.close()
    except Exception:  # noqa: BLE001 - a broken page has no links
        return []
    found: list[str] = []
    for href in collector.links:
        absolute = safe_url(urljoin(base, href))
        if absolute and absolute not in found:
            found.append(absolute)
    return found


def looks_like_feed(body: bytes) -> bool:
    head = body[:600].lstrip().lower()
    return head.startswith(b"<?xml") or b"<rss" in head or b"<feed" in head or b"<rdf:rdf" in head


def feed_provider(body: bytes) -> str:
    return "Atom" if b"<feed" in body[:2000].lower() else "RSS"


# ---------------------------------------------------------------------------
# Fetching
# ---------------------------------------------------------------------------


class ServiceSourceClient:
    """Fetches status pages and feeds of followed services. One instance per run."""

    def __init__(self, *, client: httpx.AsyncClient | None = None, allow_private: bool | None = None) -> None:
        self._client = client or httpx.AsyncClient(
            timeout=httpx.Timeout(settings.services_timeout_seconds, connect=10.0),
            headers={"User-Agent": settings.ingestion_user_agent},
            verify=get_http_verify(),
            follow_redirects=False,
        )
        self._allow_private = settings.services_allow_private_hosts if allow_private is None else allow_private

    async def close(self) -> None:
        await self._client.aclose()

    async def get(self, url: str) -> tuple[httpx.Headers, bytes]:
        """GET ``url`` once: public hosts only, no redirects, at most ``MAX_BODY_BYTES``."""
        if not self._allow_private and not await is_public_url(url):
            raise SourceError("private_host", "The host resolves to a private address.")
        try:
            async with self._client.stream("GET", url) as response:
                if response.is_redirect:
                    location = safe_url(urljoin(url, response.headers.get("location", "")))
                    hint = f" Use {location} instead." if location else ""
                    raise SourceError("redirect", f"The address redirects.{hint}")
                if response.status_code in (401, 403):
                    raise SourceError("http_status", f"HTTP {response.status_code}: the page needs a sign-in.")
                if response.status_code != 200:
                    raise SourceError("http_status", f"HTTP {response.status_code}.")
                chunks: list[bytes] = []
                total = 0
                async for chunk in response.aiter_bytes():
                    total += len(chunk)
                    if total > MAX_BODY_BYTES:
                        raise SourceError("too_large", "The answer is larger than 4 MB.")
                    chunks.append(chunk)
                return response.headers, b"".join(chunks)
        except httpx.TimeoutException as exc:
            raise SourceError("timeout", "No answer in time.") from exc
        except httpx.HTTPError as exc:
            raise SourceError("unreachable", "The host could not be reached.") from exc

    async def get_json(self, url: str) -> Any:
        _, body = await self.get(url)
        try:
            return json.loads(body)
        except ValueError as exc:
            raise SourceError("invalid", "The answer is not JSON.") from exc

    async def read_feed(self, url: str) -> list[CertAdvisoryItem]:
        _, body = await self.get(url)
        try:
            return parse_feed(body)
        except ValueError as exc:
            raise SourceError("invalid", "The answer is not an RSS or Atom feed.") from exc

    async def read_status(self, adapter: str, url: str) -> StatusReading:
        if adapter == "feed":
            return StatusReading(adapter="feed", page_name=None, indicator=None, events=tuple(
                parse_status_feed(await self.read_feed(url))
            ))
        if adapter != "statuspage":
            raise SourceError("invalid", f"Unknown status adapter {adapter!r}.")
        base = origin(url)
        page_name, indicator, components = parse_statuspage_summary(await self.get_json(f"{base}/api/v2/summary.json"))
        events = parse_statuspage_events(await self.get_json(f"{base}/api/v2/incidents.json"), base, "incident")
        events += await self._maintenances(base)
        return StatusReading(
            adapter="statuspage", page_name=page_name, indicator=indicator, components=components, events=tuple(events)
        )

    async def _maintenances(self, base: str) -> list[StatusEvent]:
        """Statuspage lists maintenances in the API; incident.io only in its feed. Fail-soft either way."""
        try:
            data = await self.get_json(f"{base}/api/v2/scheduled-maintenances.json")
            return parse_statuspage_events(data, base, "maintenance")
        except SourceError as exc:
            if exc.kind != "http_status":
                return []
        try:
            items = await self.read_feed(f"{base}/feed.rss")
        except SourceError:
            return []
        return [event for event in parse_status_feed(items) if event.kind == "maintenance"]

    async def detect(self, url: str) -> Detection:
        """Find out which adapter reads ``url`` and read it once."""
        url = check_url(url)
        headers, body = await self.get(url)
        if looks_like_feed(body):
            try:
                items = parse_feed(body)
            except ValueError as exc:
                raise SourceError("invalid", "The address returns XML that is not an RSS or Atom feed.") from exc
            return Detection("feed", url, feed_provider(body), StatusReading(
                adapter="feed", page_name=None, indicator=None, events=tuple(parse_status_feed(items))
            ))

        base = origin(url)
        atlassian = "x-statuspage-version" in headers
        try:
            reading = await self.read_status("statuspage", base)
            provider = "Atlassian Statuspage" if atlassian else "Statuspage-compatible API"
            return Detection("statuspage", base, provider, reading)
        except SourceError as exc:
            if atlassian:
                raise
            log.debug("service_status.not_statuspage", url=url, kind=exc.kind)

        candidates = alternate_feed_links(body.decode("utf-8", "replace"), url)
        candidates += [f"{base}{path}" for path in FEED_PATHS if f"{base}{path}" not in candidates]
        for candidate in candidates[:8]:
            try:
                _, feed_body = await self.get(candidate)
                if not looks_like_feed(feed_body):
                    continue
                items = parse_feed(feed_body)
            except (SourceError, ValueError):
                continue
            return Detection("feed", candidate, feed_provider(feed_body), StatusReading(
                adapter="feed", page_name=None, indicator=None, events=tuple(parse_status_feed(items))
            ))
        raise SourceError(
            "no_status_source",
            "No Statuspage API and no RSS or Atom feed found. Enter the address of the page's feed.",
        )
