"""Reading what a followed service publishes: its status page and its security feeds.

Two status adapters cover the services checked so far:

* ``statuspage``: Atlassian Statuspage's ``/api/v2`` (``summary.json``,
  ``incidents.json``, ``scheduled-maintenances.json``). incident.io pages answer
  the same API without maintenances; their maintenances come from ``/feed.rss``.
* ``feed``: an RSS or Atom history (Datadog, AWS, Azure, Slack, Zscaler). Status
  is read from the text of each item, impact is unknown.
* ``microsoft``: Microsoft's public status pages on ``status.cloud.microsoft``
  (Microsoft 365, Power Platform). Their ``/api/posts`` JSON holds one post per
  page and one per consumer service, each with a status word; there is no
  history, so an incident ends when its post is back to "Available".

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

StatusAdapter = Literal["statuspage", "feed", "microsoft"]
STATUS_ADAPTERS: tuple[str, ...] = ("statuspage", "feed", "microsoft")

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
    # The source lists every open event and keeps no history (Microsoft): a stored
    # open incident missing from the reading is over.
    lists_all_open: bool = False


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


# ---------------------------------------------------------------------------
# Microsoft (status.cloud.microsoft)
# ---------------------------------------------------------------------------

MICROSOFT_HOST = "status.cloud.microsoft"
# Page path -> (admin-center post, admin-center component name, page name, consumer list).
MICROSOFT_PAGES: dict[str, tuple[str, str, str, bool]] = {
    "m365": ("mac", "Microsoft 365 admin center", "Microsoft 365", True),
    "ppac": ("ppac", "Power Platform admin center", "Power Platform", False),
}
# Status words of the page's own script; anything else reads as a disruption.
_MICROSOFT_OK = frozenset({"available", "operational"})
_MICROSOFT_RESTORED = "service restored"
_MICROSOFT_UNKNOWN = "unknown"


def is_microsoft_status_url(url: str) -> bool:
    host = (urlsplit(url).hostname or "").lower()
    return host == MICROSOFT_HOST


def microsoft_page(url: str) -> str:
    """The page a status.cloud.microsoft address shows: ``m365`` unless the path names another."""
    segments = [s for s in urlsplit(url).path.lower().split("/") if s]
    return segments[0] if segments and segments[0] in MICROSOFT_PAGES else "m365"


def _microsoft_date(value: Any) -> datetime | None:
    parsed = _date(value)
    # Posts without an incident carry 0001-01-01.
    return parsed if parsed and parsed.year > 2000 else None


def _microsoft_component_status(word: str) -> str:
    if word in _MICROSOFT_OK or word == _MICROSOFT_RESTORED:
        return "operational"
    if word == _MICROSOFT_UNKNOWN or not word:
        return ""
    # "Service degradation" is the only other word the page knows. It is posted when
    # admins cannot reach Service health at all, so it counts as a partial outage.
    return "partial_outage"


def _microsoft_post(
    raw: Any, name: str, page_url: str
) -> tuple[StatusComponent, StatusEvent | None] | None:
    if not isinstance(raw, dict):
        return None
    word = str(raw.get("Status") or "").strip().lower()[:40]
    component = StatusComponent(id=name[:100], name=name, status=_microsoft_component_status(word))
    if word in _MICROSOFT_OK or word == _MICROSOFT_UNKNOWN or not word:
        return component, None
    restored = word == _MICROSOFT_RESTORED
    updated = _microsoft_date(raw.get("LastUpdatedTime"))
    started = _microsoft_date(raw.get("AuthoredDateTime")) or _microsoft_date(raw.get("InternalDateTime")) or updated
    workload = _text(raw.get("ServiceWorkloadName"), 100) or name
    external = str(raw.get("Id") or "")[:100] or f"{workload}|{started.isoformat() if started else 'open'}"
    title = _text(raw.get("Title"), MAX_TITLE_CHARS) or f"{raw.get('Status') or 'Disruption'} on {name}"
    event = StatusEvent(
        external_id=external,
        kind="incident",
        title=title[:MAX_TITLE_CHARS],
        status="resolved" if restored else "investigating",
        impact="major",
        components=(name,),
        started_at=started,
        updated_at=updated,
        resolved_at=updated if restored else None,
        url=page_url,
        latest_update=_text(raw.get("Message"), MAX_UPDATE_CHARS),
    )
    return component, event


def parse_microsoft_status(
    admin_post: Any, consumer: Any, page: str, page_url: str
) -> StatusReading:
    """The admin-center post and, for Microsoft 365, the consumer services as one reading."""
    if page not in MICROSOFT_PAGES:
        raise SourceError("invalid", f"Unknown Microsoft status page {page!r}.")
    _, admin_name, page_name, _ = MICROSOFT_PAGES[page]
    if not isinstance(admin_post, dict) or "Status" not in admin_post:
        raise SourceError("invalid", "The Microsoft status page did not answer with a status post.")
    entries: list[tuple[StatusComponent, StatusEvent | None]] = []
    first = _microsoft_post(admin_post, admin_name, page_url)
    if first:
        entries.append(first)
    if consumer is not None:
        if not isinstance(consumer, list):
            raise SourceError("invalid", "The Microsoft status page did not list its services.")
        for raw in consumer[:MAX_COMPONENTS]:
            name = _text(raw.get("ServiceDisplayName"), 200) if isinstance(raw, dict) else ""
            parsed = _microsoft_post(raw, name, page_url) if name else None
            if parsed:
                entries.append(parsed)
    components = tuple(c for c, _ in entries)
    impacts = [COMPONENT_IMPACT.get(c.status) for c in components if c.status]
    indicator = next((level for level in reversed(IMPACTS) if level in impacts), "none" if impacts else None)
    return StatusReading(
        adapter="microsoft",
        page_name=page_name,
        indicator=indicator,
        components=components,
        events=tuple(e for _, e in entries if e is not None),
        lists_all_open=True,
    )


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
        if adapter == "microsoft":
            return await self._read_microsoft(url)
        if adapter != "statuspage":
            raise SourceError("invalid", f"Unknown status adapter {adapter!r}.")
        base = origin(url)
        page_name, indicator, components = parse_statuspage_summary(await self.get_json(f"{base}/api/v2/summary.json"))
        events = parse_statuspage_events(await self.get_json(f"{base}/api/v2/incidents.json"), base, "incident")
        events += await self._maintenances(base)
        return StatusReading(
            adapter="statuspage", page_name=page_name, indicator=indicator, components=components, events=tuple(events)
        )

    async def _read_microsoft(self, url: str) -> StatusReading:
        if not is_microsoft_status_url(url):
            raise SourceError("invalid", f"Only {MICROSOFT_HOST} pages are read this way.")
        page = microsoft_page(url)
        post, _, _, consumer = MICROSOFT_PAGES[page]
        base = origin(url)
        page_url = f"{base}/{page}"
        admin_post = await self.get_json(f"{base}/api/posts/{post}")
        services = await self.get_json(f"{base}/api/posts/m365Consumer") if consumer else None
        return parse_microsoft_status(admin_post, services, page, page_url)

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
        if is_microsoft_status_url(url):
            # The page is a script; its posts API is what it shows.
            page_url = f"{origin(url)}/{microsoft_page(url)}"
            reading = await self.read_status("microsoft", page_url)
            return Detection("microsoft", page_url, "Microsoft status page", reading)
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
