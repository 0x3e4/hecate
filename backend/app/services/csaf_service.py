"""CSAF sources: reading vendor and CERT advisories with their product tree, and
matching them against the inventory version by version.

``sync_all`` (scheduler job ``csaf_sync``) reads every enabled source: the
provider metadata names ROLIE feeds or directories, each lists its documents
with a date, and only documents newer than the source's cursor are fetched,
oldest first, at most ``CSAF_MAX_DOCUMENTS_PER_RUN`` per source. The first read
goes back ``CSAF_INITIAL_DAYS``. Documents are stored with one entry per CVE,
product and status (``csaf_entries``); advisories that name CVEs also join the
Advisories page as vendor (or CERT) advisories.
"""
from __future__ import annotations

import asyncio
import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import structlog

from app.core.config import settings
from app.repositories.csaf_repository import CsafDocumentRepository, CsafSourceRepository, name_key
from app.schemas.csaf import (
    CsafAdvisoryRef,
    CsafDocumentStatements,
    CsafInventoryMatch,
    CsafPreset,
    CsafRunResult,
    CsafSourceRequest,
    CsafSourceResponse,
    CsafSourceUpdateRequest,
    CsafStatement,
    CsafVulnerabilityResponse,
)
from app.services.csaf_documents import (
    affected_cves,
    entry_matches_item,
    item_keys,
    parse_document,
    tlp_allowed,
)
from app.services.ingestion.csaf_client import CsafClient, CsafError, Distribution, Listed, check_url

log = structlog.get_logger()

# Checked live on 2026-12-19: each one lists documents that Hecate parses into entries.
# Not available as CSAF (BSI's WID covers most of them, in German): Citrix NetScaler,
# Oracle, SAP, VMware/Broadcom, Juniper, Ivanti, F5, Check Point, SonicWall.
# SUSE publishes CSAF, but only as "recommended" package updates without an
# affected or fixed status, which says nothing about an inventory version.
PRESETS: tuple[CsafPreset, ...] = (
    CsafPreset(id="bsi-wid", group="coordinator", name="BSI (WID)",
               url="https://wid.cert-bund.de/.well-known/csaf/provider-metadata.json",
               note="German CERT-Bund advisories for products of many vendors (Citrix NetScaler, Fortinet, Oracle, "
                    "SAP, VMware and more), in German."),
    CsafPreset(id="cisa", group="coordinator", name="CISA",
               url="https://www.cisa.gov/sites/default/files/csaf/provider-metadata.json",
               note="ICS advisories of the US Cybersecurity and Infrastructure Security Agency."),
    CsafPreset(id="ncsc-nl", group="coordinator", name="NCSC-NL",
               url="https://advisories.ncsc.nl/.well-known/csaf/provider-metadata.json",
               note="Advisories of the Dutch National Cyber Security Centre for products of many vendors."),
    CsafPreset(id="microsoft", group="software", name="Microsoft (MSRC)",
               url="https://msrc.microsoft.com/csaf/advisories/",
               note="One document per CVE with the fixed build per product. Advisories only; "
                    "Microsoft's VEX directory is left out."),
    CsafPreset(id="cisco", group="software", name="Cisco PSIRT",
               url="https://www.cisco.com/.well-known/csaf/provider-metadata.json"),
    CsafPreset(id="fortinet", group="software", name="Fortinet PSIRT",
               url="https://filestore.fortinet.com/fortiguard/rss/ir.xml",
               note="Read through Fortinet's PSIRT feed, which links a CSAF document per advisory; "
                    "the feed holds the recent advisories."),
    CsafPreset(id="palo-alto", group="software", name="Palo Alto Networks",
               url="https://security.paloaltonetworks.com/.well-known/csaf/provider-metadata.json"),
    CsafPreset(id="red-hat", group="software", name="Red Hat",
               url="https://security.access.redhat.com/data/csaf/v2/advisories/",
               note="Advisories only; Red Hat's VEX directories list every CVE and are left out."),
    CsafPreset(id="trend-micro", group="software", name="Trend Micro",
               url="https://www.trendmicro.com/.well-known/csaf/provider-metadata.json"),
    CsafPreset(id="siemens", group="industrial", name="Siemens ProductCERT",
               url="https://cert-portal.siemens.com/productcert/csaf/provider-metadata.json"),
    CsafPreset(id="schneider", group="industrial", name="Schneider Electric",
               url="https://www.se.com/.well-known/csaf/provider-metadata.json"),
    CsafPreset(id="abb", group="industrial", name="ABB", url="https://psirt.abb.com/.well-known/csaf/provider-metadata.json"),
    CsafPreset(id="sick", group="industrial", name="SICK", url="https://www.sick.com/.well-known/csaf/provider-metadata.json"),
    CsafPreset(id="phoenix-contact", group="industrial", name="Phoenix Contact",
               url="https://phoenixcontact.csaf-tp.certvde.com/.well-known/csaf/provider-metadata.json",
               note="Published through CERT@VDE."),
    CsafPreset(id="beckhoff", group="industrial", name="Beckhoff",
               url="https://beckhoff.csaf-tp.certvde.com/.well-known/csaf/provider-metadata.json",
               note="Published through CERT@VDE."),
    CsafPreset(id="wago", group="industrial", name="WAGO",
               url="https://wago.csaf-tp.certvde.com/.well-known/csaf/provider-metadata.json",
               note="Published through CERT@VDE."),
    CsafPreset(id="endress-hauser", group="industrial", name="Endress+Hauser",
               url="https://endress-hauser.csaf-tp.certvde.com/.well-known/csaf/provider-metadata.json",
               note="Published through CERT@VDE."),
    CsafPreset(id="festo", group="industrial", name="Festo",
               url="https://festo.csaf-tp.certvde.com/.well-known/csaf/provider-metadata.json",
               note="Published through CERT@VDE."),
    CsafPreset(id="weidmueller", group="industrial", name="Weidmüller",
               url="https://weidmueller.csaf-tp.certvde.com/.well-known/csaf/provider-metadata.json",
               note="Published through CERT@VDE."),
    CsafPreset(id="pepperl-fuchs", group="industrial", name="Pepperl+Fuchs",
               url="https://pepperl-fuchs.csaf-tp.certvde.com/.well-known/csaf/provider-metadata.json",
               note="Published through CERT@VDE."),
    CsafPreset(id="nozomi", group="industrial", name="Nozomi Networks",
               url="https://csaf.data.security.nozominetworks.com/provider-metadata.json"),
)

_FETCH_CONCURRENCY = 4
_HITS_TTL_SECONDS = 120.0
_hits_cache: dict[str, Any] = {"at": 0.0, "key": None, "value": None}


def invalidate_hits() -> None:
    _hits_cache["at"] = 0.0


class CsafSourceNotFound(LookupError):
    pass


def _response(doc: dict[str, Any], documents: int = 0) -> CsafSourceResponse:
    return CsafSourceResponse(
        id=doc["_id"],
        name=doc["name"],
        url=doc["url"],
        enabled=bool(doc.get("enabled", True)),
        allowGreen=bool(doc.get("allow_green")),
        publisher=doc.get("publisher"),
        documents=documents,
        lastRunAt=doc.get("last_run_at"),
        lastStatus=doc.get("last_status"),
        lastErrorKind=doc.get("last_error_kind"),
        lastError=doc.get("last_error"),
        lastResult=CsafRunResult(**doc["last_result"]) if isinstance(doc.get("last_result"), dict) else None,
        createdAt=doc.get("created_at"),
    )


def _cursor_start() -> datetime:
    return datetime.now(UTC) - timedelta(days=settings.csaf_initial_days)


def _aware(value: Any) -> datetime | None:
    if not isinstance(value, datetime):
        return None
    return value if value.tzinfo else value.replace(tzinfo=UTC)


class CsafService:
    def __init__(
        self,
        sources: CsafSourceRepository | None = None,
        documents: CsafDocumentRepository | None = None,
        *,
        client_factory: Any = CsafClient,
    ) -> None:
        self._sources = sources
        self._documents = documents
        self._client_factory = client_factory
        self._locks: dict[str, asyncio.Lock] = {}

    async def sources(self) -> CsafSourceRepository:
        if self._sources is None:
            self._sources = await CsafSourceRepository.create()
        return self._sources

    async def documents(self) -> CsafDocumentRepository:
        if self._documents is None:
            self._documents = await CsafDocumentRepository.create()
        return self._documents

    # -- sources -------------------------------------------------------------

    async def list_sources(self) -> list[CsafSourceResponse]:
        docs = await (await self.sources()).list_all()
        counts = await (await self.documents()).count_by_source(d["_id"] for d in docs)
        return [_response(doc, counts.get(doc["_id"], 0)) for doc in docs]

    async def get_source(self, source_id: str) -> CsafSourceResponse:
        doc = await (await self.sources()).get(source_id)
        if doc is None:
            raise CsafSourceNotFound(source_id)
        counts = await (await self.documents()).count_by_source([source_id])
        return _response(doc, counts.get(source_id, 0))

    async def _guard(self, url: str) -> None:
        from app.services.http.public_host import is_public_url

        if not settings.csaf_allow_private_hosts and not await is_public_url(url):
            raise CsafError("private_host", "The host resolves to a private address.")

    async def create_source(self, payload: CsafSourceRequest) -> CsafSourceResponse:
        url = check_url(payload.url)
        await self._guard(url)
        now = datetime.now(UTC)
        doc = {
            "_id": str(uuid.uuid4()),
            "name": payload.name.strip(),
            "name_key": name_key(payload.name),
            "url": url,
            "enabled": payload.enabled,
            "allow_green": payload.allow_green,
            "cursors": {},
            "created_at": now,
            "updated_at": now,
        }
        await (await self.sources()).insert(doc)
        return _response(doc)

    async def update_source(self, source_id: str, payload: CsafSourceUpdateRequest) -> CsafSourceResponse:
        repo = await self.sources()
        existing = await repo.get(source_id)
        if existing is None:
            raise CsafSourceNotFound(source_id)
        fields: dict[str, Any] = {"updated_at": datetime.now(UTC)}
        if payload.name is not None:
            fields["name"] = payload.name.strip()
            fields["name_key"] = name_key(payload.name)
        if payload.url is not None:
            url = check_url(payload.url)
            if url != existing["url"]:
                await self._guard(url)
                fields["url"] = url
                fields["cursors"] = {}
        if payload.enabled is not None:
            fields["enabled"] = payload.enabled
        if payload.allow_green is not None:
            fields["allow_green"] = payload.allow_green
        await repo.update(source_id, fields)
        return await self.get_source(source_id)

    async def delete_source(self, source_id: str) -> bool:
        deleted = await (await self.sources()).delete(source_id)
        if deleted:
            await (await self.documents()).delete_source(source_id)
            invalidate_hits()
        return deleted

    # -- reading -------------------------------------------------------------

    async def pull(self, source_id: str) -> tuple[CsafRunResult | None, CsafError | None]:
        repo = await self.sources()
        source = await repo.get(source_id)
        if source is None:
            raise CsafSourceNotFound(source_id)
        client = self._client_factory()
        try:
            return await self._pull(source, client)
        finally:
            await client.close()

    async def sync_all(self) -> dict[str, Any]:
        """Every enabled source once (scheduler job ``csaf_sync``)."""
        sources = [s for s in await (await self.sources()).list_all() if s.get("enabled", True)]
        if not sources:
            return {"sources": 0}
        from app.repositories.ingestion_state_repository import IngestionStateRepository
        from app.services.ingestion.job_tracker import JobTracker

        tracker = JobTracker(await IngestionStateRepository.create())
        ctx = await tracker.start("csaf_sync", label="CSAF Sync", sources=len(sources))
        totals = CsafRunResult()
        failed: list[str] = []
        client = self._client_factory()
        try:
            for source in sources:
                result, error = await self._pull(source, client)
                if error:
                    failed.append(source["name"])
                if result:
                    for key in totals.model_fields:
                        setattr(totals, key, getattr(totals, key) + getattr(result, key))
            pruned = await (await self.documents()).prune(datetime.now(UTC) - timedelta(days=settings.csaf_retention_days))
        except Exception as exc:
            await tracker.fail(ctx, str(exc))
            raise
        finally:
            await client.close()
        summary = {"sources": len(sources), "failedSources": failed, "pruned": pruned, **totals.model_dump(by_alias=True)}
        if len(failed) == len(sources):
            await tracker.fail(ctx, "all_sources_failed")
        else:
            await tracker.finish(ctx, **summary)
        return summary

    async def _pull(self, source: dict[str, Any], client: Any) -> tuple[CsafRunResult | None, CsafError | None]:
        lock = self._locks.setdefault(source["_id"], asyncio.Lock())
        async with lock:
            repo = await self.sources()
            now = datetime.now(UTC)
            result = CsafRunResult()
            try:
                await self._guard(source["url"])
                distributions = await client.distributions(source["url"])
                # A provider that offers ROLIE feeds lists the same documents in its directory.
                rolie = [d for d in distributions if d.kind == "rolie"]
                distributions = rolie or distributions
                cursors = dict(source.get("cursors") or {})
                publisher: str | None = source.get("publisher")
                readable = [
                    d for d in distributions
                    if d.kind != "rolie" or tlp_allowed(d.tlp, allow_green=bool(source.get("allow_green")))
                ]
                # One closed feed (BSI's TLP:GREEN ones answer 404 without a login) must not
                # stop the open ones; the source fails only when none could be read.
                first_error: CsafError | None = None
                for distribution in readable:
                    try:
                        publisher = await self._read_distribution(source, client, distribution, cursors, result) or publisher
                    except CsafError as exc:
                        first_error = first_error or exc
                        log.info("csaf.distribution_failed", source=source["name"], url=distribution.url, kind=exc.kind)
                if first_error and (len(readable) == 1 or result.listed == 0):
                    raise first_error
            except CsafError as exc:
                await repo.update(source["_id"], {
                    "last_run_at": now, "last_status": "error", "last_error_kind": exc.kind, "last_error": exc.message,
                })
                log.info("csaf.source_failed", source=source["name"], kind=exc.kind)
                return None, exc
            await repo.update(source["_id"], {
                "last_run_at": now, "last_status": "ok", "last_error_kind": None, "last_error": None,
                "last_result": result.model_dump(), "cursors": cursors, "publisher": publisher,
            })
            if result.new or result.updated:
                invalidate_hits()
                _invalidate_stack()
            return result, None

    async def _read_distribution(
        self,
        source: dict[str, Any],
        client: Any,
        distribution: Distribution,
        cursors: dict[str, str],
        result: CsafRunResult,
    ) -> str | None:
        await self._guard(distribution.url)
        listed = await client.list_documents(distribution)
        result.listed += len(listed)
        stored = cursors.get(distribution.url)
        cursor = _aware(datetime.fromisoformat(stored)) if stored else _cursor_start()
        pending = sorted((item for item in listed if cursor is None or item.updated > cursor), key=lambda i: i.updated)
        batch = pending[: settings.csaf_max_documents_per_run]
        result.pending += max(0, len(pending) - len(batch))
        publisher: str | None = None
        semaphore = asyncio.Semaphore(_FETCH_CONCURRENCY)

        async def fetch(item: Listed) -> tuple[Listed, Any, CsafError | None]:
            async with semaphore:
                try:
                    await self._guard(item.url)
                    return item, await client.document(item.url), None
                except CsafError as exc:
                    return item, None, exc

        fetched = await asyncio.gather(*(fetch(item) for item in batch))
        docs_repo = await self.documents()
        for item, data, error in fetched:
            if error is not None:
                result.failed += 1
                log.info("csaf.document_failed", source=source["name"], url=item.url, kind=error.kind)
                continue
            try:
                parsed = parse_document(data, source_url=item.url)
            except ValueError:
                result.skipped += 1
                continue
            if not tlp_allowed(parsed.tlp or item.tlp, allow_green=bool(source.get("allow_green"))):
                result.skipped += 1
                continue
            publisher = parsed.publisher or publisher
            doc_id = f"{source['_id']}|{parsed.tracking_id}"
            known = (await docs_repo.get_meta([doc_id])).get(doc_id)
            if known and _aware(known.get("current_release")) == parsed.current_release:
                result.unchanged += 1
                continue
            await docs_repo.save(
                {
                    "_id": doc_id,
                    "source_id": source["_id"],
                    "source_name": source["name"],
                    "tracking_id": parsed.tracking_id,
                    "title": parsed.title,
                    "category": parsed.category,
                    "publisher": parsed.publisher,
                    "publisher_category": parsed.publisher_category,
                    "tlp": parsed.tlp or item.tlp,
                    "url": parsed.url,
                    "json_url": item.url,
                    "initial_release": parsed.initial_release,
                    "current_release": parsed.current_release,
                    "severity": parsed.severity,
                    "cve_ids": parsed.cve_ids,
                    "entry_count": len(parsed.entries),
                    "truncated": parsed.truncated,
                    "updated_at": datetime.now(UTC),
                },
                parsed.entries,
            )
            if known:
                result.updated += 1
            else:
                result.new += 1
            if parsed.cve_ids and parsed.category != "csaf_vex":
                await _record_advisory(source["name"], parsed)
        if batch:
            cut = batch[-1].updated
            if len(pending) > len(batch) and pending[len(batch)].updated == cut:
                # Documents of the same second lie on both sides of the cap: stop before that second.
                earlier = [i.updated for i in batch if i.updated < cut]
                cut = earlier[-1] if earlier else cut
            cursors[distribution.url] = cut.isoformat()
        elif distribution.url not in cursors:
            cursors[distribution.url] = (cursor or _cursor_start()).isoformat()
        return publisher

    # -- matching ------------------------------------------------------------

    async def inventory_hits(self, items: list[dict[str, Any]]) -> dict[str, dict[str, list[dict[str, Any]]]]:
        """Item id -> CVE -> the entries (with their document) that say the item's version is affected."""
        if not items:
            return {}
        cache_key = tuple(sorted((str(i.get("_id")), str(i.get("version")), str(i.get("updated_at"))) for i in items))
        if _hits_cache["key"] == cache_key and time.monotonic() - _hits_cache["at"] < _HITS_TTL_SECONDS:
            return _hits_cache["value"]
        docs = await self.documents()
        keys = {k for item in items for k in item_keys(item)}
        entries = await docs.entries_for_keys(keys)
        meta = await docs.documents_by_id(e["doc_id"] for e in entries)
        hits: dict[str, dict[str, list[dict[str, Any]]]] = {}
        for item in items:
            found = affected_cves(entries, item)
            if found:
                hits[str(item["_id"])] = {
                    cve: [{**e, "document": meta.get(e["doc_id"], {})} for e in matched] for cve, matched in found.items()
                }
        _hits_cache.update(at=time.monotonic(), key=cache_key, value=hits)
        return hits

    async def statements_for_vulnerability(self, vuln_ids: list[str], items: list[dict[str, Any]]) -> CsafVulnerabilityResponse:
        docs = await self.documents()
        entries: list[dict[str, Any]] = []
        for vuln_id in vuln_ids:
            if vuln_id.upper().startswith("CVE-"):
                entries += await docs.entries_for_cve(vuln_id)
        meta = await docs.documents_by_id(e["doc_id"] for e in entries)
        grouped: dict[str, list[dict[str, Any]]] = {}
        for entry in entries:
            grouped.setdefault(entry["doc_id"], []).append(entry)
        order = {"affected": 0, "under_investigation": 1, "fixed": 2, "not_affected": 3}
        result: list[CsafDocumentStatements] = []
        for doc_id, rows in grouped.items():
            doc = meta.get(doc_id)
            if not doc:
                continue
            rows.sort(key=lambda e: (order.get(e.get("status"), 9), e.get("product") or "", e.get("version") or ""))
            statements = []
            # Cisco lists one build under several product families: one line each.
            seen: set[tuple[str, ...]] = set()
            for entry in rows:
                key = tuple(str(entry.get(f) or "") for f in ("status", "product", "version", "range", "fix"))
                if key in seen:
                    continue
                seen.add(key)
                matches = [
                    CsafInventoryMatch(itemId=str(i["_id"]), name=str(i.get("name") or i.get("product_name") or ""), version=str(i.get("version") or ""))
                    for i in items if entry_matches_item(entry, i)
                ]
                statements.append(CsafStatement(
                    status=entry.get("status") or "", vendor=entry.get("vendor") or "", product=entry.get("product") or "",
                    version=entry.get("version") or "", range=entry.get("range") or "", fix=entry.get("fix") or "",
                    severity=entry.get("severity"), score=entry.get("score"), inventory=matches,
                ))
            # Statements that touch your inventory first, then the first 50 of the rest.
            statements.sort(key=lambda s: 0 if s.inventory else 1)
            shown = statements[:50]
            result.append(CsafDocumentStatements(
                docId=doc_id, trackingId=doc.get("tracking_id") or "", title=doc.get("title") or "",
                publisher=doc.get("publisher") or "", source=doc.get("source_name") or "", url=doc.get("url"),
                currentRelease=doc.get("current_release"), statements=shown, more=len(statements) - len(shown),
            ))
        result.sort(key=lambda d: (0 if any(s.inventory for s in d.statements) else 1,
                                   -(d.current_release.timestamp() if d.current_release else 0)))
        return CsafVulnerabilityResponse(vulnId=vuln_ids[0] if vuln_ids else "", documents=result)


def advisory_refs(entries: list[dict[str, Any]]) -> list[CsafAdvisoryRef]:
    """One reference per document, for an inventory row."""
    seen: set[str] = set()
    refs: list[CsafAdvisoryRef] = []
    for entry in entries:
        doc = entry.get("document") or {}
        if entry["doc_id"] in seen:
            continue
        seen.add(entry["doc_id"])
        refs.append(CsafAdvisoryRef(
            publisher=doc.get("publisher") or doc.get("source_name") or "",
            title=doc.get("title") or "",
            trackingId=doc.get("tracking_id") or "",
            url=doc.get("url"),
            product=entry.get("product") or "",
            fix=entry.get("fix") or "",
        ))
    return refs


async def _record_advisory(source_name: str, parsed: Any) -> None:
    """A CSAF advisory naming CVEs joins the Advisories topics (vendor, or CERT for a coordinator)."""
    try:
        from app.repositories.cert_advisory_repository import CertAdvisoryRepository
        from app.services.ingestion.cert_feed_client import CertAdvisoryItem, CertFeed

        repository = await CertAdvisoryRepository.create()
        kind = "cert" if parsed.publisher_category == "coordinator" else "vendor"
        item = CertAdvisoryItem(
            guid=parsed.tracking_id, title=parsed.title, url=parsed.url,
            published=parsed.initial_release or parsed.current_release, cve_ids=list(parsed.cve_ids),
        )
        await repository.insert(CertFeed(name=source_name, url=parsed.url or "", kind=kind), item, list(parsed.cve_ids))
    except Exception:  # noqa: BLE001 - the Advisories page is extra
        log.warning("csaf.advisory_record_failed", source=source_name, exc_info=True)


def _invalidate_stack() -> None:
    try:
        from app.services.stack_index import invalidate_stack_index

        invalidate_stack_index()
    except Exception:  # noqa: BLE001
        pass


_service: CsafService | None = None


def get_csaf_service() -> CsafService:
    global _service
    if _service is None:
        _service = CsafService()
    return _service
