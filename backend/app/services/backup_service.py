from __future__ import annotations

import json
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Any, get_args
from uuid import uuid4

import structlog
from pydantic import ValidationError

from app.services.inventory_system_lists import clean_link
from app.models.vulnerability import VulnerabilityDocument
from app.repositories.inventory_history_repository import (
    InventoryHistoryRepository,
    diff_tracked_fields,
)
from app.repositories.inventory_repository import InventoryRepository
from app.repositories.saved_search_repository import SavedSearchRepository
from app.repositories.vulnerability_repository import VulnerabilityRepository
from app.schemas.inventory import Deployment
from app.schemas.backup import (
    BackupRestoreSummary,
    InventoryBackupMetadata,
    InventoryBackupPayload,
    SavedSearchBackupMetadata,
    SavedSearchBackupPayload,
    VulnerabilityBackupMetadata,
    VulnerabilityBackupPayload,
)


log = structlog.get_logger()

VULNERABILITY_SOURCES = {"NVD", "EUVD"}


class BackupService:
    def __init__(
        self,
        vulnerability_repo: VulnerabilityRepository,
        saved_search_repo: SavedSearchRepository,
        inventory_repo: InventoryRepository,
        inventory_history_repo: InventoryHistoryRepository | None = None,
    ) -> None:
        self.vulnerability_repo = vulnerability_repo
        self.saved_search_repo = saved_search_repo
        self.inventory_repo = inventory_repo
        self.inventory_history_repo = inventory_history_repo

    async def stream_vulnerability_export(self, source: str) -> AsyncIterator[str]:
        """Stream vulnerability backup as JSON chunks to avoid timeouts on large datasets."""
        normalized_source = source.upper()

        if normalized_source == "ALL":
            filter_query: dict[str, Any] = {"source": {"$in": list(VULNERABILITY_SOURCES)}}
        elif normalized_source in VULNERABILITY_SOURCES:
            filter_query = {"source": normalized_source}
        else:
            raise ValueError(f"Unsupported vulnerability source '{source}'. Expected one of {sorted(VULNERABILITY_SOURCES)} or 'ALL'.")

        item_count = await self.vulnerability_repo.collection.count_documents(filter_query)

        metadata = VulnerabilityBackupMetadata(
            source=normalized_source,
            exported_at=datetime.now(tz=UTC),
            item_count=item_count,
        )
        metadata_json = json.dumps(
            metadata.model_dump(mode="json", by_alias=True),
            ensure_ascii=False,
            separators=(",", ":"),
        )
        yield f'{{"metadata":{metadata_json},"items":['

        cursor = self.vulnerability_repo.collection.find(filter_query)
        first = True
        async for raw_doc in cursor:
            payload = dict(raw_doc)
            payload.pop("_id", None)
            try:
                document = VulnerabilityDocument.model_validate(payload)
            except ValidationError as exc:
                log.warning(
                    "backup.skip_invalid_vulnerability",
                    source=normalized_source,
                    error=str(exc),
                    identifier=payload.get("vuln_id") or payload.get("source_id"),
                )
                continue

            item_json = json.dumps(
                document.model_dump(mode="json"),
                ensure_ascii=False,
                separators=(",", ":"),
            )
            if first:
                yield item_json
                first = False
            else:
                yield f",{item_json}"

        yield "]}"

    async def restore_vulnerabilities(self, payload: VulnerabilityBackupPayload) -> BackupRestoreSummary:
        normalized_source = payload.metadata.source.upper()
        inserted = 0
        updated = 0
        skipped = 0

        for item in payload.items:
            try:
                document = VulnerabilityDocument.model_validate(item)
            except ValidationError as exc:
                log.warning(
                    "backup.restore_vulnerability_validation_failed",
                    source=normalized_source,
                    error=str(exc),
                    identifier=item.get("vuln_id") or item.get("source_id"),
                )
                skipped += 1
                continue

            if normalized_source != "ALL" and document.source.upper() != normalized_source:
                log.warning(
                    "backup.restore_vulnerability_source_mismatch",
                    expected=normalized_source,
                    actual=document.source,
                    identifier=document.vuln_id,
                )
                skipped += 1
                continue

            if normalized_source == "ALL" and document.source.upper() not in VULNERABILITY_SOURCES:
                log.warning(
                    "backup.restore_vulnerability_invalid_source",
                    source=document.source,
                    identifier=document.vuln_id,
                )
                skipped += 1
                continue

            change_context = {
                "job_name": f"backup_restore_{normalized_source.lower()}",
                "job_label": "Backup Restore",
                "metadata": {
                    "source": normalized_source,
                    "identifier": document.vuln_id,
                    "source_id": document.source_id,
                },
            }

            try:
                result = await self.vulnerability_repo.upsert(document, change_context=change_context)
            except Exception as exc:  # noqa: BLE001 - surface as skipped
                log.error(
                    "backup.restore_vulnerability_failed",
                    source=normalized_source,
                    error=str(exc),
                    identifier=document.vuln_id,
                )
                skipped += 1
                continue

            if result.inserted:
                inserted += 1
            else:
                updated += 1

        total = inserted + updated
        return BackupRestoreSummary(
            dataset="vulnerabilities",
            source=normalized_source,
            inserted=inserted,
            updated=updated,
            skipped=skipped,
            total=total,
        )

    async def export_saved_searches(self) -> SavedSearchBackupPayload:
        documents = await self.saved_search_repo.list_all()
        items: list[dict[str, Any]] = []
        for doc in documents:
            item = {
                "name": doc.get("name", ""),
                "queryParams": doc.get("queryParams", ""),
                "dqlQuery": doc.get("dqlQuery"),
                "createdAt": doc.get("createdAt", datetime.now(tz=UTC)).isoformat() if isinstance(doc.get("createdAt"), datetime) else doc.get("createdAt"),
                "updatedAt": doc.get("updatedAt", datetime.now(tz=UTC)).isoformat() if isinstance(doc.get("updatedAt"), datetime) else doc.get("updatedAt"),
            }
            items.append(item)

        metadata = SavedSearchBackupMetadata(
            exported_at=datetime.now(tz=UTC),
            item_count=len(items),
        )
        return SavedSearchBackupPayload(metadata=metadata, items=items)

    async def restore_saved_searches(self, payload: SavedSearchBackupPayload) -> BackupRestoreSummary:
        inserted = 0
        skipped = 0

        for item in payload.items:
            name = item.get("name", "").strip()
            query_params = item.get("queryParams", "").strip()
            dql_query = item.get("dqlQuery")

            if not name:
                log.warning("backup.restore_saved_search_missing_name", item=item)
                skipped += 1
                continue

            try:
                await self.saved_search_repo.insert(
                    name=name,
                    query_params=query_params,
                    dql_query=dql_query.strip() if isinstance(dql_query, str) else None,
                )
                inserted += 1
            except Exception as exc:  # noqa: BLE001
                log.error("backup.restore_saved_search_failed", error=str(exc), name=name)
                skipped += 1
                continue

        return BackupRestoreSummary(
            dataset="saved_searches",
            source=None,
            inserted=inserted,
            updated=0,
            skipped=skipped,
            total=inserted,
        )

    # ------------------------------------------------------------------
    # Environment Inventory
    # ------------------------------------------------------------------

    async def export_inventory(self) -> InventoryBackupPayload:
        """Export every environment-inventory item as a backup payload.

        Preserves the original `_id` (under the key ``id``) and the
        ``created_at``/``updated_at`` timestamps so a later restore round-trips
        to the same documents rather than creating duplicates.
        """
        documents = await self.inventory_repo.list_all()
        items: list[dict[str, Any]] = []
        for doc in documents:
            item = {
                "id": str(doc.get("_id")) if doc.get("_id") is not None else None,
                "name": doc.get("name", ""),
                "vendor_slug": doc.get("vendor_slug", ""),
                "product_slug": doc.get("product_slug", ""),
                "vendor_name": doc.get("vendor_name"),
                "product_name": doc.get("product_name"),
                "version": doc.get("version", ""),
                "deployment": doc.get("deployment", "onprem"),
                "environment": doc.get("environment", "prod"),
                "instance_count": int(doc.get("instance_count", 1) or 1),
                "owner": doc.get("owner"),
                "notes": doc.get("notes"),
                "system_ids": [s for s in doc.get("system_ids") or [] if isinstance(s, str)],
                "created_at": (
                    doc.get("created_at").isoformat()
                    if isinstance(doc.get("created_at"), datetime)
                    else doc.get("created_at")
                ),
                "updated_at": (
                    doc.get("updated_at").isoformat()
                    if isinstance(doc.get("updated_at"), datetime)
                    else doc.get("updated_at")
                ),
            }
            items.append(item)

        metadata = InventoryBackupMetadata(
            exported_at=datetime.now(tz=UTC),
            item_count=len(items),
        )
        from app.services.inventory_system_service import get_inventory_system_service

        systems = [
            {
                "id": str(doc["_id"]),
                **{field: doc.get(field) for field in _SYSTEM_FIELDS},
                "groups": doc.get("groups") or [],
            }
            for doc in await (await get_inventory_system_service().repo()).list_all()
        ]
        return InventoryBackupPayload(
            metadata=metadata, items=items, systems=systems, services=await self._export_services()
        )

    async def _export_services(self) -> list[dict[str, Any]]:
        """Followed services as configured (sources, components, owner); their events stay out."""
        from app.services.followed_service_service import get_followed_service_service

        try:
            docs = await (await get_followed_service_service()).services.list_all()
        except Exception as exc:  # noqa: BLE001 - a backup without services beats none
            log.warning("backup.export_services_failed", error=str(exc))
            return []
        return [
            {"id": str(doc["_id"]), **{field: doc.get(field) for field in _SERVICE_FIELDS}}
            for doc in docs
        ]

    async def _restore_services(self, rows: list[Any]) -> int:
        """Upsert the backup's followed services by id. Bad rows are skipped; returns how many were written."""
        from app.repositories.followed_service_repository import ServiceNameTaken, name_key
        from app.schemas.followed_service import FollowedServiceCreateRequest
        from app.services.followed_service_service import get_followed_service_service
        from app.services.service_status_sources import SourceError, check_url

        repo = (await get_followed_service_service()).services
        written = 0
        for row in rows:
            if not isinstance(row, dict):
                continue
            try:
                parsed = FollowedServiceCreateRequest.model_validate(
                    {field: row.get(field) for field in _SERVICE_FIELDS if row.get(field) is not None}
                )
                status_url = check_url(parsed.status_url) if parsed.status_url and parsed.status_adapter else None
                feeds = [
                    {"url": check_url(feed.url), "category": feed.category} for feed in parsed.security_feeds or []
                ]
            except (ValidationError, SourceError) as exc:
                log.warning("backup.restore_service_invalid", name=str(row.get("name"))[:100], error=str(exc)[:200])
                continue
            data = {
                "name": parsed.name,
                "name_key": name_key(parsed.name),
                "catalog_id": parsed.catalog_id,
                "vendor": parsed.vendor,
                "status_url": status_url,
                "status_adapter": parsed.status_adapter if status_url else None,
                "components": parsed.components or [],
                "security_feeds": feeds,
                # A source id the target instance lacks shows as "removed" on the service.
                "csaf_sources": [
                    {"source_id": link.source_id, "products": link.products} for link in parsed.csaf_sources or []
                ],
                "terms": parsed.terms or [],
                "owner": parsed.owner,
                "notes": parsed.notes,
                "critical": bool(parsed.critical),
                "updated_at": datetime.now(tz=UTC),
            }
            service_id = row.get("id") if isinstance(row.get("id"), str) and row["id"].strip() else None
            try:
                if service_id and await repo.get(service_id):
                    await repo.update(service_id, data)
                else:
                    await repo.insert({
                        "_id": service_id or str(uuid4()), **data, "state": "unknown", "created_at": datetime.now(tz=UTC),
                    })
                written += 1
            except ServiceNameTaken:
                log.warning("backup.restore_service_name_taken", name=parsed.name)
            except Exception as exc:  # noqa: BLE001 - one bad row, not the restore
                log.warning("backup.restore_service_failed", name=parsed.name, error=str(exc))
        return written

    async def _restore_systems(self, systems: list[Any]) -> set[str]:
        """Upsert the backup's systems by id; the ids that exist afterwards. Bad rows are skipped."""
        from app.repositories.inventory_system_repository import SystemNameTaken
        from app.services.inventory_system_service import get_inventory_system_service

        repo = await get_inventory_system_service().repo()
        restored: set[str] = set()
        for row in systems:
            if not isinstance(row, dict) or not isinstance(row.get("name"), str) or not row["name"].strip():
                continue
            data: dict[str, Any] = {"name": row["name"].strip()[:200], "groups": [
                g.strip()[:60] for g in row.get("groups") or [] if isinstance(g, str) and g.strip()
            ][:20]}
            for field in _SYSTEM_FIELDS:
                value = row.get(field)
                if field != "name" and isinstance(value, str) and value.strip():
                    data[field] = value.strip()[:2000]
            if data.get("kind") not in (None, "host", "kubernetes-node", "container", "other"):
                data.pop("kind")
            if data.get("exposure") not in (None, "internet", "internal"):
                data.pop("exposure")
            if "link" in data and clean_link(data["link"]) is None:
                data.pop("link")
            system_id = row.get("id") if isinstance(row.get("id"), str) and row["id"].strip() else None
            try:
                if system_id and await repo.get(system_id):
                    await repo.update(system_id, data)
                else:
                    system_id = system_id or str(uuid4())
                    await repo.insert(system_id, data)
                restored.add(system_id)
            except SystemNameTaken as exc:
                log.warning("backup.restore_system_name_taken", name=data["name"], error=str(exc))
            except Exception as exc:  # noqa: BLE001 - one bad row, not the restore
                log.warning("backup.restore_system_failed", name=data["name"], error=str(exc))
        return restored

    async def _record_restore(
        self, item_id: str, data: dict[str, Any], action: str, changes: list[dict[str, Any]]
    ) -> None:
        """Keep restores in the change log; a log failure must not abort the restore."""
        if self.inventory_history_repo is None:
            return
        try:
            await self.inventory_history_repo.record(
                item_id=item_id,
                item_name=data.get("name") or "",
                action=action,
                source="restore",
                changes=changes,
            )
        except Exception as exc:  # noqa: BLE001
            log.warning("backup.restore_inventory_history_failed", item_id=item_id, error=str(exc))

    async def restore_inventory(self, payload: InventoryBackupPayload) -> BackupRestoreSummary:
        """Restore environment-inventory items from a backup payload.

        Semantics:
        - Items with an ``id`` that already exists are **updated** in place
          (mutable fields overwritten, original ``created_at`` preserved).
        - Items with an ``id`` that doesn't exist are **inserted** with that
          same ID.
        - Items with no ``id`` get a fresh UUID and are inserted.
        - Rows missing one of the required fields (name, vendor_slug,
          product_slug, version) are **skipped** with a warning.
        """
        inserted = 0
        updated = 0
        skipped = 0
        # Systems first: the items' system_ids point at them. Only touched when the
        # backup carries systems or links (older backups have neither).
        if payload.systems:
            await self._restore_systems(payload.systems)
        if payload.services:
            await self._restore_services(payload.services)
        system_ids: set[str] = set()
        if payload.systems or any(isinstance(i, dict) and i.get("system_ids") for i in payload.items):
            from app.services.inventory_system_service import get_inventory_system_service

            system_ids = await get_inventory_system_service().system_ids()

        def _text(value: Any) -> str:
            # A backup file is hand-editable: anything but a string counts as missing.
            return value.strip() if isinstance(value, str) else ""

        def _optional(value: Any) -> str | None:
            return _text(value) or None

        for item in payload.items:
            if not isinstance(item, dict):
                skipped += 1
                continue
            name = _text(item.get("name"))
            vendor_slug = _text(item.get("vendor_slug")).lower()
            product_slug = _text(item.get("product_slug")).lower()
            version = _text(item.get("version"))

            deployment = _text(item.get("deployment"))

            if not name or not vendor_slug or not product_slug or not version:
                log.warning(
                    "backup.restore_inventory_missing_required_fields",
                    item=item,
                )
                skipped += 1
                continue

            def _coerce_instance_count(value: Any) -> int:
                try:
                    count = int(value) if value is not None else 1
                except (TypeError, ValueError):
                    return 1
                return max(1, count)

            data = {
                "name": name,
                "vendor_slug": vendor_slug,
                "product_slug": product_slug,
                "vendor_name": _optional(item.get("vendor_name")),
                "product_name": _optional(item.get("product_name")),
                "version": version,
                "deployment": deployment if deployment in get_args(Deployment) else "onprem",
                "environment": _text(item.get("environment"))[:50] or "prod",
                "instance_count": _coerce_instance_count(item.get("instance_count")),
                "owner": _optional(item.get("owner")),
                "notes": _optional(item.get("notes")),
            }
            if isinstance(item.get("system_ids"), list):
                data["system_ids"] = [s for s in item["system_ids"] if isinstance(s, str) and s in system_ids]

            item_id = (item.get("id") or "").strip() if isinstance(item.get("id"), str) else None

            try:
                if item_id:
                    existing = await self.inventory_repo.get(item_id)
                    if existing:
                        changes = diff_tracked_fields(existing, data)
                        await self.inventory_repo.update(item_id, data)
                        if changes:
                            await self._record_restore(item_id, data, "updated", changes)
                        updated += 1
                        continue
                    # Preserve the exported ID when no conflict.
                    await self.inventory_repo.insert(item_id, data)
                else:
                    item_id = str(uuid4())
                    await self.inventory_repo.insert(item_id, data)
                await self._record_restore(
                    item_id, data, "created", [{"field": "version", "old": None, "new": data.get("version")}]
                )
                inserted += 1
            except Exception as exc:  # noqa: BLE001
                log.error(
                    "backup.restore_inventory_failed",
                    error=str(exc),
                    name=name,
                    id=item_id,
                )
                skipped += 1
                continue

        return BackupRestoreSummary(
            dataset="inventory",
            source=None,
            inserted=inserted,
            updated=updated,
            skipped=skipped,
            total=inserted + updated,
        )


# Stored fields of an inventory system that a backup carries (besides id and groups).
_SERVICE_FIELDS = (
    "name", "catalog_id", "vendor", "status_url", "status_adapter", "components", "security_feeds",
    "csaf_sources", "terms", "owner", "notes", "critical",
)
_SYSTEM_FIELDS = ("name", "kind", "exposure", "environment", "owner", "notes", "link", "source", "target_id")


async def get_backup_service() -> BackupService:
    vulnerability_repo = await VulnerabilityRepository.create()
    saved_search_repo = await SavedSearchRepository.create()
    inventory_repo = await InventoryRepository.create()
    inventory_history_repo = await InventoryHistoryRepository.create()
    return BackupService(vulnerability_repo, saved_search_repo, inventory_repo, inventory_history_repo)
