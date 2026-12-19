from __future__ import annotations

import asyncio
import time
from datetime import datetime
from typing import Any
from uuid import uuid4

import structlog

from app.repositories.inventory_history_repository import (
    InventoryHistoryRepository,
    diff_tracked_fields,
)
from app.repositories.inventory_repository import InventoryRepository
from app.repositories.vulnerability_repository import VulnerabilityRepository
from app.schemas.inventory import (
    AffectedInventoryItem,
    AffectedVulnerabilityItem,
    EolStatusResponse,
    InventoryHistoryEntry,
    InventoryItemCreateRequest,
    InventoryItemResponse,
    InventoryItemUpdateRequest,
    InventoryReportEntry,
    InventoryReportResult,
)
from app.services.csaf_service import advisory_refs, get_csaf_service
from app.services.enrichment.endoflife_service import get_endoflife_service
from app.services.inventory_matcher import (
    InventoryKey,
    edition_base_products,
    items_for_vuln,
    vulns_for_item,
)

log = structlog.get_logger()


def _vuln_ids(vuln: Any) -> set[str]:
    """The id and aliases of a vulnerability (model or document), upper-cased."""
    def get(name: str) -> Any:
        return vuln.get(name) if isinstance(vuln, dict) else getattr(vuln, name, None)

    ids = {get("vuln_id"), get("_id"), get("id")}
    ids.update(get("aliases") or [])
    return {str(i).upper() for i in ids if isinstance(i, str) and i}


_CACHE_TTL_SECONDS = 30.0


class InventoryCache:
    """Process-local cache of the full inventory list.

    The per-CVE affected-inventory lookup runs on every vulnerability detail
    load, so we amortize the MongoDB read with a short TTL. Mutation paths
    (create/update/delete) invalidate the cache directly, so the TTL only
    bounds the staleness when another process updates inventory.
    """

    def __init__(self, ttl_seconds: float = _CACHE_TTL_SECONDS) -> None:
        self._ttl = ttl_seconds
        self._expires_at: float = 0.0
        self._items: list[dict[str, Any]] = []
        self._lock = asyncio.Lock()

    async def get(self, repo: InventoryRepository) -> list[dict[str, Any]]:
        now = time.monotonic()
        if now < self._expires_at:
            return self._items
        async with self._lock:
            if time.monotonic() < self._expires_at:
                return self._items
            items = await repo.list_all()
            self._items = items
            self._expires_at = time.monotonic() + self._ttl
            return items

    def invalidate(self) -> None:
        self._expires_at = 0.0
        self._items = []
        # The vulnerability list's Only my stack filter reads the inventory too.
        from app.services.stack_index import invalidate_stack_index

        invalidate_stack_index()


_inventory_cache = InventoryCache()


def _map_item(doc: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": str(doc["_id"]),
        "name": doc.get("name", ""),
        "vendorSlug": doc.get("vendor_slug", ""),
        "productSlug": doc.get("product_slug", ""),
        "vendorName": doc.get("vendor_name"),
        "productName": doc.get("product_name"),
        "version": doc.get("version", ""),
        "deployment": doc.get("deployment", "onprem"),
        "environment": doc.get("environment", "prod"),
        "instanceCount": int(doc.get("instance_count", 1) or 1),
        "owner": doc.get("owner"),
        "notes": doc.get("notes"),
        "eolProduct": doc.get("eol_product"),
        "systemIds": [s for s in doc.get("system_ids") or [] if isinstance(s, str)],
        "createdAt": doc.get("created_at"),
        "updatedAt": doc.get("updated_at"),
    }


async def _known_system_ids(values: list[str] | None) -> list[str]:
    """The given system ids that exist, in order, once each."""
    wanted = list(dict.fromkeys(v for v in values or [] if isinstance(v, str) and v))
    if not wanted:
        return []
    from app.services.inventory_system_service import get_inventory_system_service

    known = await get_inventory_system_service().system_ids()
    return [v for v in wanted if v in known]


def _clean_note(value: str | None) -> str | None:
    """A change note as stored: trimmed, and None when blank."""
    value = (value or "").strip()
    return value or None


def _map_history_entry(doc: dict[str, Any]) -> InventoryHistoryEntry:
    return InventoryHistoryEntry.model_validate(
        {
            "id": str(doc["_id"]),
            "itemId": doc.get("item_id", ""),
            "itemName": doc.get("item_name", ""),
            "action": doc.get("action", "updated"),
            "source": doc.get("source", "web"),
            "actor": doc.get("actor"),
            "changes": doc.get("changes") or [],
            "note": doc.get("note"),
            "createdAt": doc.get("created_at"),
            "editedAt": doc.get("edited_at"),
            "editedBy": doc.get("edited_by"),
        }
    )


def match_report_entry(
    entry: InventoryReportEntry, docs: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Find the inventory items a deployment report means.

    Every given field has to fit. The caller only acts on exactly one hit: two
    nginx items in different environments must not both jump to one version.
    """
    if entry.item_id:
        return [doc for doc in docs if str(doc.get("_id")) == entry.item_id]
    wanted = {
        "product_slug": (entry.product_slug or "").strip().lower(),
        "vendor_slug": (entry.vendor_slug or "").strip().lower(),
        "environment": (entry.environment or "").strip().lower(),
        "name": (entry.name or "").strip().lower(),
    }
    return [
        doc
        for doc in docs
        if all(not value or str(doc.get(field) or "").strip().lower() == value for field, value in wanted.items())
    ]


def to_affected_inventory_item(doc: dict[str, Any]) -> AffectedInventoryItem:
    return AffectedInventoryItem.model_validate(
        {
            "id": str(doc["_id"]) if "_id" in doc else str(doc.get("id", "")),
            "name": doc.get("name", ""),
            "vendorName": doc.get("vendor_name") or doc.get("vendorName"),
            "productName": doc.get("product_name") or doc.get("productName"),
            "version": doc.get("version", ""),
            "deployment": doc.get("deployment", "onprem"),
            "environment": doc.get("environment", "prod"),
            "instanceCount": int(doc.get("instance_count", doc.get("instanceCount", 1)) or 1),
            "owner": doc.get("owner"),
        }
    )


class InventoryService:
    """High-level CRUD + matching operations over ``InventoryRepository``.

    The service owns the process-local cache so endpoints and notification
    evaluators can share a single hot copy of the inventory list.
    """

    def __init__(
        self,
        repo: InventoryRepository | None = None,
        history_repo: InventoryHistoryRepository | None = None,
    ) -> None:
        self._repo = repo
        self._history_repo = history_repo

    async def _get_repo(self) -> InventoryRepository:
        if self._repo is None:
            self._repo = await InventoryRepository.create()
        return self._repo

    async def _get_history_repo(self) -> InventoryHistoryRepository:
        if self._history_repo is None:
            self._history_repo = await InventoryHistoryRepository.create()
        return self._history_repo

    async def _record_history(self, **entry: Any) -> None:
        """Append to the change log. The inventory write already happened, so a
        failure here is logged and must never turn it into an error."""
        try:
            history = await self._get_history_repo()
            await history.record(**entry)
        except Exception as exc:  # noqa: BLE001
            log.warning("inventory.history_write_failed", item_id=entry.get("item_id"), error=str(exc))

    # --- CRUD ---

    async def list_items(self) -> list[InventoryItemResponse]:
        repo = await self._get_repo()
        docs = await repo.list_all()
        return [InventoryItemResponse.model_validate(_map_item(d)) for d in docs]

    async def get_item(self, item_id: str) -> InventoryItemResponse | None:
        repo = await self._get_repo()
        doc = await repo.get(item_id)
        if doc is None:
            return None
        return InventoryItemResponse.model_validate(_map_item(doc))

    async def create_item(
        self,
        payload: InventoryItemCreateRequest,
        *,
        source: str = "web",
        actor: str | None = None,
    ) -> InventoryItemResponse:
        repo = await self._get_repo()
        item_id = str(uuid4())
        data = {
            "name": payload.name.strip(),
            "vendor_slug": payload.vendor_slug.strip().lower(),
            "product_slug": payload.product_slug.strip().lower(),
            "vendor_name": payload.vendor_name,
            "product_name": payload.product_name,
            "version": payload.version.strip(),
            "deployment": payload.deployment,
            "environment": payload.environment,
            "instance_count": payload.instance_count,
            "owner": payload.owner,
            "notes": payload.notes,
            "system_ids": await _known_system_ids(payload.system_ids),
        }
        # endoflife.date link: honor an explicit eolProduct verbatim (empty =
        # unlink), otherwise auto-match by product wording. Fail-soft — a flaky
        # endoflife.date call must never block creating an inventory item.
        if "eol_product" in payload.model_fields_set:
            data["eol_product"] = (payload.eol_product or "").strip() or None
        else:
            data["eol_product"] = await self._auto_resolve_eol(
                data["product_slug"], payload.product_name
            )
        doc = await repo.insert(item_id, data)
        _inventory_cache.invalidate()
        await self._record_history(
            item_id=item_id,
            item_name=data["name"],
            action="created",
            source=source,
            actor=actor,
            changes=[{"field": "version", "old": None, "new": data["version"]}],
            note=_clean_note(payload.change_note),
        )
        return InventoryItemResponse.model_validate(_map_item(doc))

    async def update_item(
        self,
        item_id: str,
        payload: InventoryItemUpdateRequest,
        *,
        source: str = "web",
        actor: str | None = None,
    ) -> InventoryItemResponse | None:
        repo = await self._get_repo()
        existing = await repo.get(item_id)
        if existing is None:
            return None

        updates: dict[str, Any] = {}
        if payload.name is not None:
            updates["name"] = payload.name.strip()
        if payload.vendor_slug is not None:
            updates["vendor_slug"] = payload.vendor_slug.strip().lower()
        if payload.product_slug is not None:
            updates["product_slug"] = payload.product_slug.strip().lower()
        # Optional text fields: sent as null or blank, they are cleared (the web form
        # sends every field, so a removed note arrives as null); left out, they stay.
        for field in ("vendor_name", "product_name", "owner", "notes"):
            if field in payload.model_fields_set:
                updates[field] = (getattr(payload, field) or "").strip() or None
        if payload.version is not None:
            updates["version"] = payload.version.strip()
        if payload.deployment is not None:
            updates["deployment"] = payload.deployment
        if payload.environment is not None:
            updates["environment"] = payload.environment
        if payload.instance_count is not None:
            updates["instance_count"] = payload.instance_count
        if payload.system_ids is not None:
            updates["system_ids"] = await _known_system_ids(payload.system_ids)

        # endoflife.date link: explicit value wins (empty string unlinks);
        # otherwise re-auto-match ONLY when the product identity actually
        # changed. The frontend always sends the full form, so the product
        # fields are always present in `updates` — comparing against the stored
        # value is what distinguishes a real product change from an unrelated
        # edit (e.g. a version bump). Without this, every edit re-ran auto-match
        # and a manual override on a product that doesn't auto-map was wiped.
        product_changed = any(
            k in updates and updates[k] != existing.get(k)
            for k in ("product_slug", "product_name", "vendor_slug")
        )
        if "eol_product" in payload.model_fields_set:
            updates["eol_product"] = (payload.eol_product or "").strip() or None
        elif product_changed:
            new_product_slug = updates.get("product_slug", existing.get("product_slug"))
            new_product_name = updates.get("product_name", existing.get("product_name"))
            updates["eol_product"] = await self._auto_resolve_eol(
                new_product_slug, new_product_name
            )

        note = _clean_note(payload.change_note)
        changes: list[dict[str, Any]] = []
        if updates:
            changes = diff_tracked_fields(existing, updates)
            await repo.update(item_id, updates)
            _inventory_cache.invalidate()
        if changes:
            await self._record_history(
                item_id=item_id,
                item_name=updates.get("name") or existing.get("name", ""),
                action="updated",
                source=source,
                actor=actor,
                changes=changes,
                note=note,
            )
        elif note:
            # A note on its own (a check, a ticket, "still on 8.0.25") is history too.
            await self._record_history(
                item_id=item_id,
                item_name=updates.get("name") or existing.get("name", ""),
                action="noted",
                source=source,
                actor=actor,
                note=note,
            )

        doc = await repo.get(item_id)
        if doc is None:
            return None
        return InventoryItemResponse.model_validate(_map_item(doc))

    async def delete_item(
        self, item_id: str, *, source: str = "web", actor: str | None = None
    ) -> bool:
        repo = await self._get_repo()
        existing = await repo.get(item_id)
        deleted = await repo.delete(item_id)
        if deleted:
            _inventory_cache.invalidate()
            await self._record_history(
                item_id=item_id,
                item_name=(existing or {}).get("name", ""),
                action="deleted",
                source=source,
                actor=actor,
                changes=[{"field": "version", "old": (existing or {}).get("version"), "new": None}],
            )
        return deleted

    async def list_history(
        self, *, item_id: str | None = None, limit: int = 50, offset: int = 0
    ) -> tuple[int, list[InventoryHistoryEntry]]:
        history = await self._get_history_repo()
        total, docs = await history.list_entries(item_id=item_id, limit=limit, offset=offset)
        return total, [_map_history_entry(doc) for doc in docs]

    async def get_history_entry(self, entry_id: str) -> InventoryHistoryEntry | None:
        history = await self._get_history_repo()
        doc = await history.get(entry_id)
        return _map_history_entry(doc) if doc else None

    async def edit_history_note(
        self, entry_id: str, note: str | None, *, actor: str | None = None
    ) -> InventoryHistoryEntry | None:
        """Correct the note of a history entry; the changes it records stay."""
        history = await self._get_history_repo()
        if await history.get(entry_id) is None:
            return None
        doc = await history.update_note(entry_id, note=_clean_note(note), edited_by=actor)
        return _map_history_entry(doc) if doc else None

    async def delete_history_entry(self, entry_id: str) -> bool:
        history = await self._get_history_repo()
        return await history.delete(entry_id)

    async def report_versions(
        self, entries: list[InventoryReportEntry], *, reported_by: str | None = None
    ) -> list[InventoryReportResult]:
        """Record versions reported by a pipeline or agent.

        Only ever updates an item that one entry names unambiguously. It does
        not create items: a typo in a pipeline must not grow the inventory, and
        every other entry of the batch still gets processed.
        """
        repo = await self._get_repo()
        docs = await repo.list_all()
        results: list[InventoryReportResult] = []
        for entry in entries:
            version = entry.version.strip()
            matches = match_report_entry(entry, docs)
            if len(matches) != 1:
                results.append(
                    InventoryReportResult(
                        status="ambiguous" if matches else "not_found",
                        version=version,
                        matches=len(matches),
                    )
                )
                continue
            doc = matches[0]
            previous = doc.get("version")
            changed = previous != version
            if changed:
                await self.update_item(
                    str(doc["_id"]),
                    InventoryItemUpdateRequest(version=version, changeNote=entry.note),
                    source="report",
                    actor=reported_by,
                )
                doc["version"] = version
            results.append(
                InventoryReportResult(
                    status="updated" if changed else "unchanged",
                    itemId=str(doc["_id"]),
                    name=doc.get("name"),
                    previousVersion=previous,
                    version=version,
                    matches=1,
                )
            )
        return results

    # --- endoflife.date enrichment ---

    async def _auto_resolve_eol(
        self, product_slug: str | None, product_name: str | None
    ) -> str | None:
        """Best-effort auto-link to an endoflife.date product. Never raises."""
        try:
            return await get_endoflife_service().resolve_product(product_slug, product_name)
        except Exception as exc:  # pragma: no cover - defensive, fail-soft
            log.warning("inventory.eol_automatch_failed", error=str(exc))
            return None

    async def get_item_eol_status(self, item_id: str) -> EolStatusResponse | None:
        """Return the endoflife.date support status for an item (None = not found)."""
        repo = await self._get_repo()
        doc = await repo.get(item_id)
        if doc is None:
            return None
        try:
            return await get_endoflife_service().get_status(
                doc.get("eol_product"), str(doc.get("version") or "")
            )
        except Exception as exc:  # pragma: no cover - defensive, fail-soft
            log.warning("inventory.eol_status_failed", item_id=item_id, error=str(exc))
            return EolStatusResponse(linked=False)

    # --- Matching ---

    async def list_all_cached(self) -> list[dict[str, Any]]:
        """Return the cached raw inventory list. Use for CVE → inventory lookups."""
        repo = await self._get_repo()
        return await _inventory_cache.get(repo)

    def invalidate_cache(self) -> None:
        _inventory_cache.invalidate()

    async def affected_inventory_for_vuln(
        self, vuln: Any
    ) -> list[AffectedInventoryItem]:
        """Resolve the inventory items affected by a vulnerability document."""
        raw_items = await self.list_all_cached()
        if not raw_items:
            return []
        matches = items_for_vuln(vuln, raw_items)
        result = [to_affected_inventory_item(m) for m in matches]
        # Items a vendor's CSAF advisory names, where the record's own versions did not.
        ids = _vuln_ids(vuln)
        known = {r.id for r in result}
        try:
            hits = await get_csaf_service().inventory_hits(raw_items)
        except Exception:  # noqa: BLE001 - CSAF is extra evidence
            log.warning("inventory.csaf_hits_failed", exc_info=True)
            hits = {}
        for doc in raw_items:
            item_id = str(doc.get("_id"))
            if item_id not in known and ids.intersection(hits.get(item_id, {})):
                result.append(to_affected_inventory_item(doc).model_copy(update={"matched_by": "csaf"}))
        return result

    async def stack_vulnerability_ids(self) -> set[str]:
        """Every vulnerability that affects some inventory item (the inventory side of Only my stack)."""
        items = await self.list_all_cached()
        if not items:
            return set()
        vuln_repo = await VulnerabilityRepository.create()
        ids: set[str] = set()
        for doc in items:
            key = InventoryKey(
                vendor_slug=str(doc.get("vendor_slug") or ""),
                product_slug=str(doc.get("product_slug") or ""),
                version=str(doc.get("version") or ""),
            )
            if not key.vendor_slug or not key.product_slug or not key.version:
                continue
            for hit in await vulns_for_item(vuln_repo, key):
                vuln_id = hit.get("_id") or hit.get("vuln_id")
                if isinstance(vuln_id, str) and vuln_id:
                    ids.add(vuln_id)
        try:
            for per_item in (await get_csaf_service().inventory_hits(items)).values():
                ids.update(per_item)
        except Exception:  # noqa: BLE001
            log.warning("inventory.csaf_hits_failed", exc_info=True)
        return ids

    async def vulns_affecting_item(
        self,
        item_id: str,
        *,
        limit: int = 200,
    ) -> list[AffectedVulnerabilityItem]:
        """Return the vulnerabilities currently affecting the inventory item."""
        repo = await self._get_repo()
        doc = await repo.get(item_id)
        if doc is None:
            return []

        vuln_repo = await VulnerabilityRepository.create()
        key = InventoryKey(
            vendor_slug=str(doc.get("vendor_slug") or ""),
            product_slug=str(doc.get("product_slug") or ""),
            version=str(doc.get("version") or ""),
        )
        if not key.vendor_slug or not key.product_slug or not key.version:
            return []

        hits = await vulns_for_item(vuln_repo, key, limit=limit)
        try:
            csaf_hits = (await get_csaf_service().inventory_hits(await self.list_all_cached())).get(item_id, {})
        except Exception:  # noqa: BLE001 - CSAF is extra evidence
            log.warning("inventory.csaf_hits_failed", exc_info=True)
            csaf_hits = {}
        known_ids = {str(h.get("vuln_id") or h.get("_id")) for h in hits}
        extra = sorted(set(csaf_hits) - known_ids)
        if extra:
            # CVEs only the vendor's advisory names: the record may exist without usable versions.
            cursor = vuln_repo.collection.find(
                {"_id": {"$in": extra[:500]}},
                {"title": 1, "cvss": 1, "epss_score": 1, "exploited": 1, "published": 1, "last_change_at": 1},
            ).max_time_ms(5000)
            found = {doc["_id"]: doc async for doc in cursor}
            for cve in extra:
                doc = found.get(cve) or {}
                first = csaf_hits[cve][0]
                hits.append({
                    "vuln_id": cve,
                    "title": doc.get("title") or (first.get("document") or {}).get("title"),
                    "cvss": doc.get("cvss") or {"severity": first.get("severity"), "base_score": first.get("score")},
                    "epss_score": doc.get("epss_score"),
                    "exploited": doc.get("exploited"),
                    "published": doc.get("published"),
                    "last_change_at": doc.get("last_change_at"),
                })

        results: list[AffectedVulnerabilityItem] = []
        for h in hits:
            cvss = h.get("cvss") or {}
            if not isinstance(cvss, dict):
                cvss = {}
            results.append(
                AffectedVulnerabilityItem.model_validate(
                    {
                        "vulnId": h.get("vuln_id") or h.get("_id"),
                        "title": h.get("title"),
                        "severity": cvss.get("severity"),
                        "cvssScore": cvss.get("base_score"),
                        "epssScore": h.get("epss_score"),
                        "exploited": h.get("exploited"),
                        "published": h.get("published"),
                        "lastChangeAt": h.get("last_change_at"),
                        "csaf": advisory_refs(csaf_hits.get(str(h.get("vuln_id") or h.get("_id")), [])),
                    }
                )
            )

        # Sort by severity rank then CVSS score (descending).
        severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "negligible": 4}
        results.sort(
            key=lambda r: (
                severity_rank.get((r.severity or "").lower(), 5),
                -(r.cvss_score or 0.0),
            )
        )
        return results

    async def new_vulns_for_watch_rule(
        self,
        *,
        since: datetime,
        limit: int = 100,
        item_ids: list[str] | None = None,
    ) -> list[tuple[dict[str, Any], list[AffectedInventoryItem]]]:
        """Return vulns published since ``since`` that affect any inventory item.

        Used by the notification watch-rule evaluator (``inventory`` rule type).
        Queries MongoDB directly with the compound ``(vendor_slugs, product_slugs)``
        index plus a ``published`` lower-bound filter, then runs the CPE matcher
        against the cached inventory list to drop version mismatches. Returns a
        list of ``(vuln_doc, affected_items)`` pairs so the caller can render
        both the CVE info and the per-vuln environment impact in notifications.

        If ``item_ids`` is provided, the candidate inventory pool is narrowed to
        just those entries — enables per-item-scoped rules in addition to the
        default global scope.
        """
        raw_inventory = await self.list_all_cached()
        if not raw_inventory:
            return []
        if item_ids:
            allowed = {str(x) for x in item_ids}
            raw_inventory = [i for i in raw_inventory if str(i.get("_id")) in allowed]
            if not raw_inventory:
                return []

        pairs_vendor = sorted({
            (str(i.get("vendor_slug") or "").lower())
            for i in raw_inventory
            if i.get("vendor_slug")
        })
        pairs_product = sorted({
            (str(i.get("product_slug") or "").lower())
            for i in raw_inventory
            if i.get("product_slug")
        } | {
            # A product line's item finds its CVEs under the plain product.
            base
            for i in raw_inventory
            if i.get("product_slug")
            for base in edition_base_products(str(i.get("vendor_slug") or ""), str(i.get("product_slug")))
        })
        if not pairs_vendor or not pairs_product:
            return []

        vuln_repo = await VulnerabilityRepository.create()
        projection = {
            "_id": 1,
            "vuln_id": 1,
            "title": 1,
            "cvss": 1,
            "epss_score": 1,
            "exploited": 1,
            "published": 1,
            "cpe_configurations": 1,
            "cpes": 1,
            "vendor_slugs": 1,
            "product_slugs": 1,
            "vendors": 1,
            "products": 1,
            "impacted_products": 1,
            "impactedProducts": 1,
            "summary": 1,
        }
        query = {
            "vendor_slugs": {"$in": pairs_vendor},
            "product_slugs": {"$in": pairs_product},
            "published": {"$gte": since},
            "rejected": {"$ne": True},
        }

        cursor = vuln_repo.collection.find(query, projection=projection).sort(
            "published", -1
        )
        if limit:
            cursor = cursor.limit(limit * 4)  # over-fetch; filter drops some

        hits: list[tuple[dict[str, Any], list[AffectedInventoryItem]]] = []
        async for doc in cursor:
            affected = items_for_vuln(doc, raw_inventory)
            if not affected:
                continue
            hits.append((doc, [to_affected_inventory_item(a) for a in affected]))
            if len(hits) >= limit:
                break
        return hits


_inventory_service_singleton: InventoryService | None = None


async def get_inventory_service() -> InventoryService:
    global _inventory_service_singleton
    if _inventory_service_singleton is None:
        _inventory_service_singleton = InventoryService()
    return _inventory_service_singleton
