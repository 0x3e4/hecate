"""Followed services: SaaS whose status page, security feeds and CERT mentions Hecate watches.

``poll`` reads one service and writes what changed as ``service_events``. The
first read of a status page, of each security feed and of the mentions is
recorded silently (no notification for history), like the watch-rule bootstrap.
Every source fails soft: an unreachable page leaves an error on the service and
the others are still read.
"""
from __future__ import annotations

import asyncio
import json
from collections import Counter
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from pathlib import Path
from typing import Any
from uuid import uuid4

import structlog

from app.core.config import settings
from app.repositories.followed_service_repository import (
    FollowedServiceRepository,
    ServiceEventRepository,
    ServiceNameTaken,
    name_key,
)
from app.schemas.followed_service import (
    FollowedServiceCreateRequest,
    FollowedServiceListResponse,
    FollowedServiceResponse,
    FollowedServiceUpdateRequest,
    ServiceCatalogEntry,
    ServiceComponentState,
    ServiceCsafCheckRequest,
    ServiceCsafCheckResponse,
    ServiceCsafSourceOption,
    ServiceCsafState,
    ServiceDetectRequest,
    ServiceDetectResponse,
    ServiceEventResponse,
    ServiceFeedState,
    ServiceSecurityFeed,
)
from app.services.event_bus import JobEvent, get_event_bus
from app.services.ingestion.cert_feed_client import CertAdvisoryItem, CertFeed
from app.services.service_events import (
    MENTION_BOOTSTRAP,
    Change,
    category_matches,
    csaf_event_docs,
    csaf_matches,
    csaf_terms,
    current_state,
    diff_events,
    ended_events,
    is_open,
    is_upcoming,
    mention_event_doc,
    mentions,
    security_event_doc,
    status_event_doc,
)
from app.services.service_status_sources import (
    ServiceSourceClient,
    SourceError,
    StatusReading,
    check_url,
    is_microsoft_status_url,
    microsoft_page,
    origin,
)

log = structlog.get_logger()

CATALOG_PATH = Path(__file__).resolve().parent.parent / "data" / "saas_catalog.json"
WINDOW = timedelta(days=30)
_SEVERITY_ORDER = ("critical", "high", "medium", "low")
# A CSAF document stored while a read ran is picked up by the next one.
_CSAF_OVERLAP = timedelta(minutes=10)

__all__ = ["FollowedServiceService", "ServiceNameTaken", "get_followed_service_service", "load_catalog"]


@lru_cache(maxsize=1)
def load_catalog() -> tuple[ServiceCatalogEntry, ...]:
    data = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
    return tuple(ServiceCatalogEntry.model_validate(entry) for entry in data["services"])


def _aware(value: Any) -> datetime | None:
    if not isinstance(value, datetime):
        return None
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def _event_response(doc: dict[str, Any], names: dict[str, str], now: datetime) -> ServiceEventResponse:
    return ServiceEventResponse(
        id=str(doc["_id"]),
        service_id=str(doc.get("service_id")),
        service_name=names.get(str(doc.get("service_id"))),
        kind=doc.get("kind", "incident"),
        title=doc.get("title") or "",
        url=doc.get("url"),
        status=doc.get("status"),
        impact=doc.get("impact"),
        severity=doc.get("severity"),
        components=doc.get("components") or [],
        cve_ids=doc.get("cve_ids") or [],
        origin=doc.get("origin"),
        started_at=doc.get("started_at"),
        updated_at=doc.get("updated_at"),
        resolved_at=doc.get("resolved_at"),
        latest_update=doc.get("latest_update") or "",
        resolved=bool(doc.get("resolved", True)),
        open=is_open(doc, now),
        upcoming=is_upcoming(doc, now),
        affects_followed=bool(doc.get("affects_followed", True)),
        first_seen_at=doc.get("first_seen_at"),
    )


class FollowedServiceService:
    def __init__(
        self,
        services: FollowedServiceRepository,
        events: ServiceEventRepository,
        *,
        client_factory: Any = None,
    ) -> None:
        self.services = services
        self.events = events
        self._client_factory = client_factory or ServiceSourceClient
        self._locks: dict[str, asyncio.Lock] = {}

    # ------------------------------------------------------------------
    # Reads
    # ------------------------------------------------------------------

    async def list_services(self) -> FollowedServiceListResponse:
        now = datetime.now(UTC)
        docs = await self.services.list_all()
        names = {str(d["_id"]): d["name"] for d in docs}
        recent = await self.events.recent(now - WINDOW, service_ids=list(names))
        unresolved = await self.events.unresolved()
        by_service: dict[str, dict[str, dict[str, Any]]] = {sid: {} for sid in names}
        for doc in [*recent, *unresolved]:
            if doc.get("service_id") in by_service:
                by_service[doc["service_id"]][doc["_id"]] = doc
        items = [self._response(doc, list(by_service[str(doc["_id"])].values()), names, now) for doc in docs]
        return FollowedServiceListResponse(items=items, watch_enabled=settings.services_watch_enabled)

    async def get_service(self, service_id: str) -> FollowedServiceResponse | None:
        doc = await self.services.get(service_id)
        if doc is None:
            return None
        now = datetime.now(UTC)
        events = list((await self.events.by_service(service_id)).values())
        response = self._response(doc, events, {service_id: doc["name"]}, now)
        response.page_components = [ServiceComponentState(**c) for c in doc.get("page_components") or []]
        return response

    async def list_events(
        self, *, days: int = 30, service_id: str | None = None, kinds: list[str] | None = None, limit: int = 500
    ) -> list[ServiceEventResponse]:
        now = datetime.now(UTC)
        docs = await self.services.list_all()
        names = {str(d["_id"]): d["name"] for d in docs}
        ids = [service_id] if service_id else list(names)
        events = await self.events.recent(now - timedelta(days=days), service_ids=ids, limit=limit)
        known = {e["_id"] for e in events}
        # A long incident that started before the window is still news.
        events += [e for e in await self.events.unresolved() if e["_id"] not in known and e.get("service_id") in ids]
        if kinds:
            events = [e for e in events if e.get("kind") in kinds]
        events.sort(key=lambda e: _aware(e.get("sort_at")) or now, reverse=True)
        return [_event_response(e, names, now) for e in events if e.get("service_id") in names]

    def _response(
        self, doc: dict[str, Any], events: list[dict[str, Any]], names: dict[str, str], now: datetime
    ) -> FollowedServiceResponse:
        since = now - WINDOW
        ordered = sorted(events, key=lambda e: _aware(e.get("sort_at")) or now, reverse=True)
        security = [e for e in ordered if e.get("kind") == "security"]
        feeds_state = doc.get("feeds_state") or {}
        return FollowedServiceResponse(
            id=str(doc["_id"]),
            name=doc["name"],
            catalog_id=doc.get("catalog_id"),
            vendor=doc.get("vendor"),
            status_url=doc.get("status_url"),
            status_adapter=doc.get("status_adapter"),
            components=doc.get("components") or [],
            security_feeds=[ServiceSecurityFeed(**f) for f in doc.get("security_feeds") or []],
            terms=doc.get("terms") or [],
            owner=doc.get("owner"),
            notes=doc.get("notes"),
            critical=bool(doc.get("critical")),
            state=doc.get("state") or "unknown",
            page_name=doc.get("page_name"),
            status_checked_at=doc.get("status_checked_at"),
            status_error_kind=doc.get("status_error_kind"),
            status_error=doc.get("status_error"),
            feeds=[
                ServiceFeedState(url=f["url"], category=f.get("category"), **_feed_state(feeds_state.get(f["url"])))
                for f in doc.get("security_feeds") or []
            ],
            csaf_sources=[
                ServiceCsafState(
                    source_id=link["source_id"],
                    products=link.get("products") or [],
                    **_csaf_state((doc.get("csaf_state") or {}).get(link["source_id"])),
                )
                for link in doc.get("csaf_sources") or []
            ],
            open_events=[_event_response(e, names, now) for e in ordered if is_open(e, now) and e.get("affects_followed", True)],
            # Soonest first: the next maintenance is the one to plan for.
            upcoming_events=[
                _event_response(e, names, now)
                for e in sorted(
                    (e for e in ordered if is_upcoming(e, now) and e.get("affects_followed", True)),
                    key=lambda e: _aware(e.get("started_at")) or now,
                )
            ],
            last_security=_event_response(security[0], names, now) if security else None,
            security_30d=sum(1 for e in security if (_aware(e.get("sort_at")) or now) >= since),
            mentions_30d=sum(
                1 for e in ordered if e.get("kind") == "mention" and (_aware(e.get("sort_at")) or now) >= since
            ),
            created_at=doc.get("created_at"),
            updated_at=doc.get("updated_at"),
        )

    # ------------------------------------------------------------------
    # Writes
    # ------------------------------------------------------------------

    async def create_service(self, payload: FollowedServiceCreateRequest) -> FollowedServiceResponse:
        fields = await self._checked_fields(payload, partial=False)
        now = datetime.now(UTC)
        doc = {
            "_id": str(uuid4()),
            "name": payload.name,
            "name_key": name_key(payload.name),
            "components": [],
            "security_feeds": [],
            "csaf_sources": [],
            "terms": [],
            "critical": False,
            **fields,
            "state": "unknown",
            "created_at": now,
            "updated_at": now,
        }
        await self.services.insert(doc)
        await self._poll_quietly(doc["_id"])
        return await self.get_service(doc["_id"])  # type: ignore[return-value]

    async def update_service(
        self, service_id: str, payload: FollowedServiceUpdateRequest
    ) -> FollowedServiceResponse | None:
        existing = await self.services.get(service_id)
        if existing is None:
            return None
        fields = await self._checked_fields(payload, partial=True)
        unset: list[str] = []
        if "name" in payload.model_fields_set and payload.name:
            fields["name"] = " ".join(payload.name.split())
            fields["name_key"] = name_key(fields["name"])
        source_changed = (
            "status_url" in fields
            and (fields.get("status_url"), fields.get("status_adapter"))
            != (existing.get("status_url"), existing.get("status_adapter"))
        )
        if source_changed:
            # Another page: its history is read again from scratch, silently.
            await self.events.delete_for_service(service_id, "status")
            unset += ["status_checked_at", "status_error_kind", "status_error", "page_name", "page_components"]
            fields["state"] = "unknown"
        if "components" in fields:
            await self._refresh_affects(service_id, fields["components"])
        csaf_changed = False
        if "csaf_sources" in fields:
            # A link that is gone or looks for other products is read again from scratch, silently.
            before = {link["source_id"]: link.get("products") or [] for link in existing.get("csaf_sources") or []}
            after = {link["source_id"]: link.get("products") or [] for link in fields["csaf_sources"]}
            state = dict(existing.get("csaf_state") or {})
            for source_id, products in before.items():
                if after.get(source_id) != products:
                    await self.events.delete_for_service(service_id, f"csaf:{source_id}")
                    state.pop(source_id, None)
            fields["csaf_state"] = {sid: value for sid, value in state.items() if sid in after}
            csaf_changed = before != after
        fields["updated_at"] = datetime.now(UTC)
        await self.services.update(service_id, fields, unset)
        if source_changed or "security_feeds" in fields or csaf_changed:
            await self._poll_quietly(service_id)
        return await self.get_service(service_id)

    async def delete_service(self, service_id: str) -> bool:
        if not await self.services.delete(service_id):
            return False
        await self.events.delete_for_service(service_id)
        return True

    async def _checked_fields(self, payload: Any, *, partial: bool) -> dict[str, Any]:
        sent = payload.model_fields_set
        fields: dict[str, Any] = {}
        for attr in ("catalog_id", "vendor", "owner", "notes", "components", "terms", "critical"):
            if attr in sent or not partial:
                value = getattr(payload, attr)
                if value is not None or attr in sent:
                    fields[attr] = value if value is not None else ([] if attr in ("components", "terms") else None)
        if fields.get("notes") is not None:
            fields["notes"] = fields["notes"].strip() or None
        if "critical" in fields:
            fields["critical"] = bool(fields["critical"])
        if "status_url" in sent or "status_adapter" in sent or not partial:
            url = payload.status_url
            if url:
                if not payload.status_adapter:
                    raise SourceError("invalid", "Choose how the status page is read (detect it first).")
                fields["status_url"] = check_url(url)
                # Microsoft's pages are scripts: only their posts API reads them, whatever was sent.
                fields["status_adapter"] = payload.status_adapter
                if is_microsoft_status_url(fields["status_url"]):
                    fields["status_url"] = f"{origin(fields['status_url'])}/{microsoft_page(fields['status_url'])}"
                    fields["status_adapter"] = "microsoft"
                await self._guard(fields["status_url"])
            elif "status_url" in sent or not partial:
                fields["status_url"] = None
                fields["status_adapter"] = None
        if "security_feeds" in sent or not partial:
            feeds: list[dict[str, Any]] = []
            for feed in payload.security_feeds or []:
                url = check_url(feed.url)
                await self._guard(url)
                if url not in {f["url"] for f in feeds}:
                    feeds.append({"url": url, "category": feed.category})
            fields["security_feeds"] = feeds
        if "csaf_sources" in sent or not partial:
            links: list[dict[str, Any]] = []
            wanted = payload.csaf_sources or []
            known = await _csaf_source_names() if wanted else {}
            for link in wanted:
                if link.source_id not in known:
                    raise SourceError("invalid", "That CSAF source does not exist (any more).")
                if link.source_id not in {entry["source_id"] for entry in links}:
                    links.append({"source_id": link.source_id, "products": link.products})
            fields["csaf_sources"] = links
        return fields

    async def _guard(self, url: str) -> None:
        from app.services.http.public_host import is_public_url

        if not settings.services_allow_private_hosts and not await is_public_url(url):
            raise SourceError("private_host", "The host resolves to a private address.")

    async def _refresh_affects(self, service_id: str, components: list[str]) -> None:
        from app.services.service_events import affects_followed

        docs = list((await self.events.by_service(service_id, "status")).values())
        changed = []
        for doc in docs:
            value = affects_followed(doc.get("components") or [], components)
            if value != doc.get("affects_followed", True):
                changed.append({**doc, "affects_followed": value})
        await self.events.save(changed)

    async def detect(self, payload: ServiceDetectRequest) -> ServiceDetectResponse:
        client = self._client_factory()
        try:
            if payload.kind == "security":
                url = check_url(payload.url)
                items = await client.read_feed(url)
                kept = [i for i in items if category_matches(i, payload.category)]
                counts = Counter(c for i in items for c in i.categories)
                return ServiceDetectResponse(
                    ok=True, kind="security", adapter="feed", url=url, provider="RSS/Atom",
                    items=len(items), matching_items=len(kept),
                    categories=[name for name, _ in counts.most_common(20)],
                    latest_title=kept[0].title if kept else None,
                )
            detection = await client.detect(payload.url)
            reading = detection.reading
            now = datetime.now(UTC)
            open_count = sum(
                1 for e in reading.events
                if is_open(status_event_doc({"_id": "x"}, e, now), now) and e.kind == "incident"
            )
            return ServiceDetectResponse(
                ok=True, kind="status", adapter=detection.adapter, url=detection.url, provider=detection.provider,
                page_name=reading.page_name,
                components=[ServiceComponentState(name=c.name, status=c.status) for c in reading.components],
                open_incidents=open_count, items=len(reading.events),
                latest_title=reading.events[0].title if reading.events else None,
            )
        except SourceError as exc:
            return ServiceDetectResponse(ok=False, kind=payload.kind, error_kind=exc.kind, error=exc.message)
        finally:
            await client.close()

    async def csaf_source_options(self) -> list[ServiceCsafSourceOption]:
        from app.services.csaf_service import PRESETS, get_csaf_service

        csaf = get_csaf_service()
        presets = {_bare_url(p.url): p.id for p in PRESETS}
        return [
            ServiceCsafSourceOption(
                id=source.id, name=source.name, publisher=source.publisher,
                preset_id=presets.get(_bare_url(source.url)), documents=source.documents,
            )
            for source in await csaf.list_sources()
        ]

    async def check_csaf(self, payload: ServiceCsafCheckRequest) -> ServiceCsafCheckResponse:
        """How many stored documents of the source name the products. Reads nothing from the network."""
        from app.services.csaf_service import get_csaf_service

        names = await _csaf_source_names()
        if payload.source_id not in names:
            return ServiceCsafCheckResponse(ok=False, error="That CSAF source does not exist (any more).")
        repository = await get_csaf_service().documents()
        documents = await _csaf_window(repository, payload.source_id, None, datetime.now(UTC))
        entries = await repository.entries_of(d["_id"] for d in documents)
        matched = csaf_matches(entries, csaf_terms({"products": payload.products}, {"name": payload.name or ""}))
        hit = {str(e.get("doc_id")) for e in matched}
        counts = Counter(str(e.get("product") or "") for e in matched)
        counts.pop("", None)
        latest = next((d for d in documents if str(d["_id"]) in hit), None)
        return ServiceCsafCheckResponse(
            ok=True,
            documents=len(documents),
            matching=len(hit),
            products=[name for name, _ in counts.most_common(15)],
            latest_title=latest.get("title") if latest else None,
        )

    # ------------------------------------------------------------------
    # Watching
    # ------------------------------------------------------------------

    async def _poll_quietly(self, service_id: str) -> None:
        try:
            await asyncio.wait_for(self.poll(service_id, force_feeds=True), timeout=45)
        except Exception:  # noqa: BLE001 - the scheduler reads it again
            log.warning("followed_services.initial_poll_failed", service_id=service_id, exc_info=True)

    async def poll_all(self) -> dict[str, int]:
        docs = await self.services.list_all()
        advisories = await self._advisories_since(docs)
        totals: Counter[str] = Counter()
        client = self._client_factory()
        try:
            for doc in docs:
                try:
                    changes = await self.poll(str(doc["_id"]), client=client, advisories=advisories)
                except Exception:  # noqa: BLE001 - one service never stops the rest
                    log.warning("followed_services.poll_failed", service=doc.get("name"), exc_info=True)
                    totals["failed"] += 1
                    continue
                totals["services"] += 1
                totals["changes"] += len(changes)
        finally:
            await client.close()
        try:
            totals["pruned"] = await self.events.prune(
                datetime.now(UTC) - timedelta(days=settings.services_event_retention_days)
            )
        except Exception:  # noqa: BLE001
            log.warning("followed_services.prune_failed", exc_info=True)
        return dict(totals)

    async def poll(
        self,
        service_id: str,
        *,
        client: ServiceSourceClient | None = None,
        advisories: list[dict[str, Any]] | None = None,
        force_feeds: bool = False,
    ) -> list[tuple[dict[str, Any], Change]]:
        lock = self._locks.setdefault(service_id, asyncio.Lock())
        async with lock:
            own_client = client is None
            client = client or self._client_factory()
            try:
                return await self._poll(service_id, client, advisories, force_feeds)
            finally:
                if own_client:
                    await client.close()

    async def _poll(
        self,
        service_id: str,
        client: ServiceSourceClient,
        advisories: list[dict[str, Any]] | None,
        force_feeds: bool,
    ) -> list[tuple[dict[str, Any], Change]]:
        doc = await self.services.get(service_id)
        if doc is None:
            return []
        now = datetime.now(UTC)
        fields: dict[str, Any] = {}
        notify: list[tuple[dict[str, Any], Change]] = []
        written: list[tuple[dict[str, Any], Change]] = []

        reading: StatusReading | None = None
        if doc.get("status_url") and doc.get("status_adapter"):
            bootstrap = doc.get("status_checked_at") is None
            try:
                reading = await client.read_status(doc["status_adapter"], doc["status_url"])
            except SourceError as exc:
                fields.update(status_error_kind=exc.kind, status_error=exc.message, state="unknown")
                log.info("followed_services.status_failed", service=doc["name"], kind=exc.kind)
            else:
                existing = await self.events.by_service(service_id, "status")
                incoming = [status_event_doc(doc, event, now) for event in reading.events]
                if reading.lists_all_open:
                    incoming += ended_events(existing, incoming, now)
                changes = diff_events(existing, incoming, now)
                await self.events.save([d for d, _ in changes])
                written += changes
                if not bootstrap:
                    notify += changes
                stored = {**existing, **{d["_id"]: d for d, _ in changes}}
                open_events = [e for e in stored.values() if is_open(e, now)]
                fields.update(
                    status_checked_at=now,
                    status_error_kind=None,
                    status_error=None,
                    page_name=reading.page_name,
                    page_components=[{"name": c.name, "status": c.status} for c in reading.components],
                    state=current_state(reading, open_events, doc.get("components") or []),
                )

        feeds_state = dict(doc.get("feeds_state") or {})
        due = now - timedelta(minutes=settings.services_security_feed_minutes)
        for feed in doc.get("security_feeds") or []:
            state = dict(feeds_state.get(feed["url"]) or {})
            checked = _aware(state.get("checked_at"))
            if not force_feeds and checked and checked > due:
                continue
            bootstrap = checked is None
            try:
                items = await client.read_feed(feed["url"])
            except SourceError as exc:
                state.update(checked_at=now, error_kind=exc.kind, error=exc.message)
                feeds_state[feed["url"]] = state
                continue
            horizon = now - timedelta(days=settings.services_event_retention_days)
            kept = [
                i for i in items
                if category_matches(i, feed.get("category")) and (i.published is None or i.published >= horizon)
            ]
            existing = await self.events.by_service(service_id, "feed")
            severities = await _cve_severities({c for i in kept for c in i.cve_ids})
            incoming = [
                security_event_doc(doc, feed["url"], i, now, _worst_severity(i.cve_ids, severities)) for i in kept
            ]
            changes = diff_events(existing, incoming, now)
            await self.events.save([d for d, _ in changes])
            written += changes
            if not bootstrap:
                notify += changes
            await _record_advisories(doc["name"], feed["url"], [i for i in kept if i.cve_ids])
            state.update(checked_at=now, error_kind=None, error=None, items=len(kept))
            feeds_state[feed["url"]] = state
        fields["feeds_state"] = feeds_state

        csaf_state = await self._read_csaf(doc, now, written, notify)
        if csaf_state is not None:
            fields["csaf_state"] = csaf_state

        mention_changes = await self._mentions(doc, advisories, now, {**doc, **fields})
        written += mention_changes
        if doc.get("mentions_checked_at") is not None:
            notify += mention_changes
        fields["mentions_checked_at"] = now

        await self.services.update(service_id, fields)
        if written:
            _publish(doc, written)
        if notify:
            await _notify({**doc, **fields}, notify)
        return written

    async def _advisories_since(self, docs: list[dict[str, Any]]) -> list[dict[str, Any]]:
        if not docs:
            return []
        now = datetime.now(UTC)
        marks = [_aware(d.get("mentions_checked_at")) or now - MENTION_BOOTSTRAP for d in docs]
        return await _load_advisories(min(marks))

    async def _read_csaf(
        self,
        doc: dict[str, Any],
        now: datetime,
        written: list[tuple[dict[str, Any], Change]],
        notify: list[tuple[dict[str, Any], Change]],
    ) -> dict[str, Any] | None:
        """Turn the service's CSAF sources into security notices. Local reads only, fail-soft per source."""
        links = doc.get("csaf_sources") or []
        if not links:
            return None
        from app.services.csaf_service import get_csaf_service

        service_id = str(doc["_id"])
        state_all = dict(doc.get("csaf_state") or {})
        try:
            names = await _csaf_source_names()
            repository = await get_csaf_service().documents()
        except Exception:  # noqa: BLE001 - read again next round
            log.warning("followed_services.csaf_unavailable", service=doc.get("name"), exc_info=True)
            return state_all
        for link in links:
            source_id = link["source_id"]
            state = dict(state_all.get(source_id) or {})
            if source_id not in names:
                state.update(error_kind="missing", source_name=state.get("source_name"))
                state_all[source_id] = state
                continue
            checked = _aware(state.get("checked_at"))
            bootstrap = checked is None
            try:
                documents = await _csaf_window(repository, source_id, None if bootstrap else checked - _CSAF_OVERLAP, now)
                entries = await repository.entries_of(d["_id"] for d in documents)
            except Exception:  # noqa: BLE001
                log.warning("followed_services.csaf_read_failed", service=doc.get("name"), exc_info=True)
                state.update(error_kind="unavailable")
                state_all[source_id] = state
                continue
            incoming = csaf_event_docs(doc, source_id, names[source_id], documents, entries, csaf_terms(link, doc), now)
            unknown = {c for d in incoming if not d.get("severity") for c in d["cve_ids"]}
            if unknown:
                severities = await _cve_severities(unknown)
                for event in incoming:
                    if not event.get("severity"):
                        event["severity"] = _worst_severity(event["cve_ids"], severities)
            existing = await self.events.by_service(service_id, f"csaf:{source_id}")
            changes = diff_events(existing, incoming, now)
            await self.events.save([d for d, _ in changes])
            written += changes
            if not bootstrap:
                notify += changes
            state.update(
                checked_at=now, error_kind=None, source_name=names[source_id],
                items=len({*existing, *(d["_id"] for d, _ in changes)}),
            )
            state_all[source_id] = state
        return state_all

    async def _mentions(
        self,
        doc: dict[str, Any],
        advisories: list[dict[str, Any]] | None,
        now: datetime,
        current: dict[str, Any] | None = None,
    ) -> list[tuple[dict[str, Any], Change]]:
        since = _aware(doc.get("mentions_checked_at")) or now - MENTION_BOOTSTRAP
        if advisories is None:
            advisories = await _load_advisories(since)
        fresh = [a for a in advisories if (_aware(a.get("first_seen_at")) or now) > since]
        # A CSAF source the service reads is its own: those documents are notices, not mentions.
        own = [
            str(value.get("source_name"))
            for value in ((current or doc).get("csaf_state") or {}).values()
            if value.get("source_name")
        ]
        found = mentions(doc, fresh, own)
        if not found:
            return []
        existing = await self.events.by_service(str(doc["_id"]), "mention")
        changes = diff_events(existing, [mention_event_doc(doc, a, now) for a in found], now)
        await self.events.save([d for d, _ in changes])
        return changes


def _feed_state(state: dict[str, Any] | None) -> dict[str, Any]:
    state = state or {}
    return {
        "checked_at": state.get("checked_at"),
        "error_kind": state.get("error_kind"),
        "error": state.get("error"),
        "items": state.get("items"),
    }


def _csaf_state(state: dict[str, Any] | None) -> dict[str, Any]:
    state = state or {}
    return {
        "source_name": state.get("source_name"),
        "checked_at": state.get("checked_at"),
        "error_kind": state.get("error_kind"),
        "items": state.get("items"),
    }


def _bare_url(url: str | None) -> str:
    return (url or "").strip().rstrip("/").casefold()


async def _csaf_source_names() -> dict[str, str]:
    from app.services.csaf_service import get_csaf_service

    return {str(s["_id"]): s["name"] for s in await (await get_csaf_service().sources()).list_all()}


async def _csaf_window(repository: Any, source_id: str, stored_after: datetime | None, now: datetime) -> list[dict[str, Any]]:
    """Documents of a source released within the event retention, stored after ``stored_after`` if given."""
    horizon = now - timedelta(days=settings.services_event_retention_days)
    documents = await repository.stored_since(source_id, stored_after or datetime(1970, 1, 1, tzinfo=UTC))
    return [
        d for d in documents
        if (_aware(d.get("current_release")) or _aware(d.get("updated_at")) or now) >= horizon
        and d.get("category") != "csaf_vex"
    ]


async def _load_advisories(since: datetime) -> list[dict[str, Any]]:
    """Advisories of the configured feeds that arrived since ``since`` (by first sight)."""
    try:
        from app.repositories.cert_advisory_repository import CertAdvisoryRepository

        repository = await CertAdvisoryRepository.create()
        cursor = repository.collection.find(
            {"first_seen_at": {"$gt": since}},
            {"feed": 1, "kind": 1, "title": 1, "url": 1, "published": 1, "cve_ids": 1, "first_seen_at": 1},
        ).limit(5000)
        return [doc async for doc in cursor]
    except Exception:  # noqa: BLE001 - no mentions this round
        log.warning("followed_services.advisories_unavailable", exc_info=True)
        return []


async def _record_advisories(service_name: str, feed_url: str, items: list[CertAdvisoryItem]) -> None:
    """A security notice that names CVEs joins the Advisories topics as a vendor advisory."""
    if not items:
        return
    try:
        from app.repositories.cert_advisory_repository import CertAdvisoryRepository

        repository = await CertAdvisoryRepository.create()
        feed = CertFeed(name=service_name, url=feed_url, kind="vendor")
        for item in items:
            await repository.insert(feed, item, list(item.cve_ids))
    except Exception:  # noqa: BLE001
        log.warning("followed_services.advisory_record_failed", service=service_name, exc_info=True)


async def _cve_severities(cve_ids: set[str]) -> dict[str, str]:
    if not cve_ids:
        return {}
    try:
        from app.db.mongo import get_database

        database = await get_database()
        cursor = database[settings.mongo_vulnerabilities_collection].find(
            {"_id": {"$in": sorted(cve_ids)[:500]}}, {"cvss.severity": 1}
        ).max_time_ms(3000)
        return {
            doc["_id"]: str(((doc.get("cvss") or {}).get("severity") or "")).lower()
            async for doc in cursor
        }
    except Exception:  # noqa: BLE001 - severity stays unknown
        log.warning("followed_services.severity_lookup_failed", exc_info=True)
        return {}


def _worst_severity(cve_ids: list[str], severities: dict[str, str]) -> str | None:
    found = {severities.get(c) for c in cve_ids}
    return next((s for s in _SEVERITY_ORDER if s in found), None)


def _publish(doc: dict[str, Any], changes: list[tuple[dict[str, Any], Change]]) -> None:
    get_event_bus().publish(
        JobEvent(
            event_type="service_event",
            job_name=f"service_{doc['_id']}",
            status="completed",
            started_at=datetime.now(UTC),
            metadata={
                "serviceId": str(doc["_id"]),
                "service": doc.get("name"),
                "changes": len(changes),
                "kinds": sorted({d.get("kind") for d, _ in changes}),
            },
        )
    )


async def _notify(service: dict[str, Any], changes: list[tuple[dict[str, Any], Change]]) -> None:
    try:
        from app.services.notification_service import get_notification_service

        await get_notification_service().notify_service_events(service, changes)
    except Exception:  # noqa: BLE001 - fire-and-forget
        log.warning("followed_services.notify_failed", service=service.get("name"), exc_info=True)


_service: FollowedServiceService | None = None


async def get_followed_service_service() -> FollowedServiceService:
    global _service
    if _service is None:
        _service = FollowedServiceService(
            await FollowedServiceRepository.create(), await ServiceEventRepository.create()
        )
    return _service
