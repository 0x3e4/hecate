"""The vulnerabilities "in your stack", for the vulnerability list's **Only my stack** filter.

The same rule as the dashboard's chips (``isInStack`` in the frontend): a
vulnerability is in your stack when

1. a finding of the latest completed scan of some target names it,
2. a package of such a scan's SBOM sits at a version the advisory covers
   (the version-checked SBOM rule of "Affected in your scans"), or
3. an inventory product matches it, version included.

The list is paged by OpenSearch, so the set is turned into a ``terms`` filter on
``vuln_id``. Finding ids can be an alias of the document (a scanner reports the
GHSA, the document is the CVE), so every id is resolved to the document that
carries it. Building the set reads MongoDB for every inventory item and every
SBOM package slug, so it is cached (``STACK_CACHE_SECONDS``) and built once under
a lock; inventory writes drop it (``invalidate_stack_index``). Each part is
fail-soft: a part that fails contributes nothing and is logged.
"""
from __future__ import annotations

import asyncio
import time
from typing import Any

import structlog

from app.core.config import settings

log = structlog.get_logger()

STACK_CACHE_SECONDS = 300
# OpenSearch refuses a terms query past index.max_terms_count (65,536 by default).
MAX_STACK_IDS = 65_000
_RESOLVE_BATCH = 1000
_RESOLVE_TIMEOUT_MS = 10_000

_stack_ids: frozenset[str] | None = None
_stack_at = 0.0
_stack_lock = asyncio.Lock()


def invalidate_stack_index() -> None:
    """Rebuild on the next use (an inventory item was added, changed or removed)."""
    global _stack_ids
    _stack_ids = None


async def stack_vulnerability_ids() -> frozenset[str]:
    """Document ids of every vulnerability in your stack (cached)."""
    global _stack_ids, _stack_at
    if _stack_ids is not None and time.monotonic() - _stack_at < STACK_CACHE_SECONDS:
        return _stack_ids
    async with _stack_lock:
        if _stack_ids is not None and time.monotonic() - _stack_at < STACK_CACHE_SECONDS:
            return _stack_ids
        started = time.monotonic()
        ids = await _build()
        _stack_ids, _stack_at = ids, time.monotonic()
        log.info("stack_index.built", ids=len(ids), seconds=round(time.monotonic() - started, 2))
        return ids


async def _build() -> frozenset[str]:
    found: set[str] = set()
    if settings.sca_enabled:
        found |= await _part("findings", _finding_ids)
        found |= await _part("sbom", _sbom_ids)
    found |= await _part("inventory", _inventory_ids)
    resolved = await _resolve(found)
    if len(resolved) > MAX_STACK_IDS:
        log.warning("stack_index.capped", ids=len(resolved), limit=MAX_STACK_IDS)
        resolved = set(sorted(resolved)[:MAX_STACK_IDS])
    return frozenset(resolved)


async def _part(name: str, build: Any) -> set[str]:
    try:
        return set(await build())
    except Exception as exc:  # noqa: BLE001 - one source failing leaves the others
        log.warning("stack_index.part_failed", part=name, error=str(exc))
        return set()


async def _finding_ids() -> set[str]:
    from app.services.scan_service import get_scan_service

    service = await get_scan_service()
    return set((await service.get_dashboard_coverage())["cveScan"])


async def _sbom_ids() -> set[str]:
    from app.services.scan_service import get_scan_service

    return await (await get_scan_service()).sbom_vulnerability_ids()


async def _inventory_ids() -> set[str]:
    from app.services.inventory_service import get_inventory_service

    return await (await get_inventory_service()).stack_vulnerability_ids()


async def _resolve(ids: set[str], collection: Any = None) -> set[str]:
    """The document id for each id, also when it is only an alias there; unknown ids stay as they are."""
    if not ids:
        return set()
    if collection is None:
        from app.db.mongo import get_database

        collection = (await get_database())[settings.mongo_vulnerabilities_collection]
    resolved: set[str] = set()
    known: set[str] = set()
    values = sorted(ids)
    for start in range(0, len(values), _RESOLVE_BATCH):
        batch = values[start:start + _RESOLVE_BATCH]
        variants = sorted({v for value in batch for v in (value, value.upper())})
        try:
            cursor = collection.find(
                {"$or": [{"_id": {"$in": variants}}, {"aliases": {"$in": variants}}]},
                {"_id": 1, "aliases": 1},
            ).max_time_ms(_RESOLVE_TIMEOUT_MS)
            async for doc in cursor:
                doc_id = doc.get("_id")
                if not isinstance(doc_id, str):
                    continue
                resolved.add(doc_id)
                known.add(doc_id.upper())
                known.update(a.upper() for a in doc.get("aliases") or [] if isinstance(a, str))
        except Exception as exc:  # noqa: BLE001 - keep the raw ids of this batch
            log.warning("stack_index.resolve_failed", error=str(exc))
    resolved.update(value for value in ids if value.upper() not in known)
    return resolved
