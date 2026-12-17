from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import structlog
from bson import ObjectId
from motor.motor_asyncio import AsyncIOMotorCollection
from pymongo.errors import PyMongoError

from app.core.config import settings
from app.db.mongo import get_database
from app.models.scan import ScanDocument, ScanSummary
from app.services.scan_checks import is_check_target, not_check_target

log = structlog.get_logger()


class ScanRepository:
    def __init__(self, collection: AsyncIOMotorCollection) -> None:
        self.collection = collection

    @classmethod
    async def create(cls) -> "ScanRepository":
        database = await get_database()
        collection = database[settings.mongo_scans_collection]
        await collection.create_index("target_id")
        await collection.create_index("status")
        await collection.create_index([("created_at", -1)])
        await collection.create_index([("target_id", 1), ("created_at", -1)])
        # Lets "latest completed scan per target" walk one index entry per target
        # (DISTINCT_SCAN) instead of sorting every completed scan; see
        # get_latest_completed_scan_ids.
        await collection.create_index([("status", 1), ("target_id", 1), ("created_at", -1)])
        # Only checks carry it; the cleanup job looks them up by it.
        await collection.create_index("expires_at", sparse=True)
        return cls(collection)

    async def insert(self, scan: ScanDocument) -> str:
        """Insert a new scan record. Returns the scan _id as string."""
        payload = scan.model_dump(mode="python")
        payload["created_at"] = datetime.now(tz=UTC)
        try:
            result = await self.collection.insert_one(payload)
            return str(result.inserted_id)
        except PyMongoError as exc:
            log.error("scan_repository.insert_failed", error=str(exc))
            raise

    async def update_status(
        self,
        scan_id: str,
        status: str,
        *,
        finished_at: datetime | None = None,
        duration_seconds: float | None = None,
        summary: ScanSummary | None = None,
        sbom_component_count: int | None = None,
        error: str | None = None,
    ) -> None:
        update: dict[str, Any] = {"status": status}
        if finished_at is not None:
            update["finished_at"] = finished_at
        if duration_seconds is not None:
            update["duration_seconds"] = duration_seconds
        if summary is not None:
            update["summary"] = summary.model_dump(mode="python")
        if sbom_component_count is not None:
            update["sbom_component_count"] = sbom_component_count
        if error is not None:
            update["error"] = error

        try:
            await self.collection.update_one(
                {"_id": ObjectId(scan_id)},
                {"$set": update},
            )
        except PyMongoError as exc:
            log.warning("scan_repository.update_status_failed", scan_id=scan_id, error=str(exc))

    async def update_fields(self, scan_id: str, fields: dict[str, Any]) -> None:
        """Update arbitrary fields on a scan document."""
        if not fields:
            return
        try:
            await self.collection.update_one(
                {"_id": ObjectId(scan_id)},
                {"$set": fields},
            )
        except PyMongoError as exc:
            log.warning("scan_repository.update_fields_failed", scan_id=scan_id, error=str(exc))

    async def get(self, scan_id: str) -> dict[str, Any] | None:
        try:
            doc = await self.collection.find_one({"_id": ObjectId(scan_id)})
            if doc:
                doc["_id"] = str(doc["_id"])
            return doc
        except (PyMongoError, Exception) as exc:
            log.warning("scan_repository.get_failed", scan_id=scan_id, error=str(exc))
            return None

    async def list_by_target(
        self, target_id: str, limit: int = 20, offset: int = 0
    ) -> tuple[int, list[dict[str, Any]]]:
        query = {"target_id": target_id}
        try:
            total = await self.collection.count_documents(query)
            cursor = (
                self.collection.find(query)
                .sort("created_at", -1)
                .skip(offset)
                .limit(limit)
            )
            items = []
            async for doc in cursor:
                doc["_id"] = str(doc["_id"])
                items.append(doc)
            return total, items
        except PyMongoError as exc:
            log.warning("scan_repository.list_by_target_failed", target_id=target_id, error=str(exc))
            return 0, []

    async def list_all(
        self,
        target_id: str | None = None,
        status: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[int, list[dict[str, Any]]]:
        # Without a target: every scan except checks, which no list shows.
        query: dict[str, Any] = {"target_id": target_id if target_id else not_check_target()}
        if status:
            query["status"] = status

        try:
            total = await self.collection.count_documents(query)
            cursor = (
                self.collection.find(query)
                .sort("created_at", -1)
                .skip(offset)
                .limit(limit)
            )
            items = []
            async for doc in cursor:
                doc["_id"] = str(doc["_id"])
                items.append(doc)
            return total, items
        except PyMongoError as exc:
            log.warning("scan_repository.list_all_failed", error=str(exc))
            return 0, []

    async def get_latest_completed_scan_ids(self, target_id: str | None = None) -> list[str]:
        """Return the latest completed scan _id for each target via aggregation.

        Without a target: every target's except checks and retired targets, so
        the consolidated lists, coverage, alerts and VEX rules only see what
        still runs. A target asked for by id answers even when retired.
        """
        # The match and the sort are exactly the (status, target_id, created_at)
        # index, so MongoDB reads one entry per target (DISTINCT_SCAN: 3 ms at
        # 77k scans, where sorting every completed scan took 110 ms and grew
        # with the history). A condition on target_id beyond equality would
        # cost that, so checks and retired targets are dropped afterwards.
        match: dict[str, Any] = {"status": "completed"}
        if target_id:
            match["target_id"] = target_id
        pipeline: list[dict[str, Any]] = [
            {"$match": match},
            {"$sort": {"status": 1, "target_id": 1, "created_at": -1}},
            {"$group": {"_id": "$target_id", "scan_id": {"$first": "$_id"}}},
        ]
        try:
            retired = set() if target_id else set(await self._retired_target_ids())
            ids: list[str] = []
            async for doc in self.collection.aggregate(pipeline):
                if not target_id and (is_check_target(doc["_id"]) or doc["_id"] in retired):
                    continue
                ids.append(str(doc["scan_id"]))
            return ids
        except PyMongoError as exc:
            log.warning("scan_repository.get_latest_completed_scan_ids_failed", error=str(exc))
            return []

    async def _retired_target_ids(self) -> list[str]:
        """Retired target ids, read from the targets collection next to this one."""
        try:
            targets = self.collection.database[settings.mongo_scan_targets_collection]
            cursor = targets.find({"retired_at": {"$ne": None}}, projection={"_id": 1})
            return [str(doc["_id"]) async for doc in cursor]
        except Exception as exc:  # noqa: BLE001 - no retired targets is the safe reading
            log.warning("scan_repository.retired_targets_lookup_failed", error=str(exc))
            return []

    async def list_scan_history(self, keep: int) -> list[dict[str, Any]]:
        """Targets with more than ``keep`` finished scans, each with its finished scans newest first.

        A scan carries ``_id``, ``status`` and ``release`` (only when marked). Checks and
        pending or running scans are left out.
        """
        pipeline: list[dict[str, Any]] = [
            {"$match": {"target_id": not_check_target(), "status": {"$nin": ["pending", "running"]}}},
            {"$sort": {"target_id": 1, "created_at": -1}},
            {"$group": {"_id": "$target_id", "scans": {"$push": {"_id": "$_id", "status": "$status", "release": "$release"}}}},
            {"$match": {f"scans.{keep}": {"$exists": True}}},
        ]
        try:
            return [doc async for doc in self.collection.aggregate(pipeline, allowDiskUse=True)]
        except PyMongoError as exc:
            log.warning("scan_repository.list_scan_history_failed", error=str(exc))
            return []

    async def get_latest_by_target(self, target_id: str) -> dict[str, Any] | None:
        try:
            cursor = (
                self.collection.find({"target_id": target_id, "status": "completed"})
                .sort("created_at", -1)
                .limit(1)
            )
            async for doc in cursor:
                doc["_id"] = str(doc["_id"])
                return doc
            return None
        except PyMongoError as exc:
            log.warning("scan_repository.get_latest_failed", target_id=target_id, error=str(exc))
            return None

    async def get_recent_completed(self, target_id: str, n: int = 2) -> list[dict[str, Any]]:
        """Return the ``n`` most-recent completed scans for a target (newest first).

        Used by the SBOM-diff card on the target detail page, which walks back
        through recent scans to find the last pair whose SBOM actually
        differs. Unlike ``get_history`` (oldest-first pages for the timeline
        chart), this returns plain newest-first.
        """
        try:
            cursor = (
                self.collection.find(
                    {"target_id": target_id, "status": "completed"},
                    {"_id": 1, "started_at": 1, "commit_sha": 1},
                )
                .sort("created_at", -1)
                .limit(max(n, 0))
            )
            items: list[dict[str, Any]] = []
            async for doc in cursor:
                doc["_id"] = str(doc["_id"])
                items.append(doc)
            return items
        except PyMongoError as exc:
            log.warning("scan_repository.get_recent_completed_failed", target_id=target_id, error=str(exc))
            return []

    async def has_running_scan(self, target_id: str) -> bool:
        """Check if a target has any running or pending scan."""
        try:
            count = await self.collection.count_documents(
                {"target_id": target_id, "status": {"$in": ["running", "pending"]}},
                limit=1,
            )
            return count > 0
        except PyMongoError as exc:
            log.warning("scan_repository.has_running_failed", target_id=target_id, error=str(exc))
            return False

    async def list_active(self, limit: int = 500) -> list[dict[str, Any]]:
        """Scans still marked running or pending, oldest first."""
        try:
            cursor = (
                self.collection.find({"status": {"$in": ["running", "pending"]}})
                .sort("created_at", 1)
                .limit(limit)
            )
            items = []
            async for doc in cursor:
                doc["_id"] = str(doc["_id"])
                items.append(doc)
            return items
        except PyMongoError as exc:
            log.warning("scan_repository.list_active_failed", error=str(exc))
            return []

    async def get_running_scan_id(self, target_id: str) -> tuple[str, str] | None:
        """Return (_id, status) of the most recent running/pending scan for a target."""
        try:
            cursor = (
                self.collection.find(
                    {"target_id": target_id, "status": {"$in": ["running", "pending"]}},
                )
                .sort("created_at", -1)
                .limit(1)
            )
            async for doc in cursor:
                return str(doc["_id"]), doc.get("status", "running")
            return None
        except PyMongoError as exc:
            log.warning("scan_repository.get_running_scan_id_failed", target_id=target_id, error=str(exc))
            return None

    async def get_history(
        self, target_id: str, limit: int = 30, since: datetime | None = None, offset: int = 0,
    ) -> list[dict[str, Any]]:
        """Return a page of completed scans (most-recent first by `offset`).

        Sorted newest→oldest, then the returned page is reversed to oldest-first
        within the page so the chart can plot left→right; the paginated history
        table reverses each page back to newest-first as it accumulates.
        """
        try:
            query: dict[str, Any] = {"target_id": target_id, "status": "completed"}
            if since:
                query["started_at"] = {"$gte": since}
            cursor = (
                self.collection.find(
                    query,
                    {"_id": 1, "started_at": 1, "status": 1, "summary": 1, "duration_seconds": 1, "commit_sha": 1},
                )
                .sort("created_at", -1)
                .skip(max(offset, 0))
                .limit(limit)
            )
            items = []
            async for doc in cursor:
                doc["_id"] = str(doc["_id"])
                items.append(doc)
            items.reverse()
            return items
        except PyMongoError as exc:
            log.warning("scan_repository.get_history_failed", target_id=target_id, error=str(exc))
            return []

    async def count_history(self, target_id: str, since: datetime | None = None) -> int:
        """Total completed scans for a target (for history pagination)."""
        query: dict[str, Any] = {"target_id": target_id, "status": "completed"}
        if since:
            query["started_at"] = {"$gte": since}
        try:
            return await self.collection.count_documents(query)
        except PyMongoError as exc:
            log.warning("scan_repository.count_history_failed", target_id=target_id, error=str(exc))
            return 0

    async def list_expired_checks(self, now: datetime, limit: int = 200) -> list[str]:
        """Ids of finished checks past their ``expires_at``.

        Running ones are left to the stale-scan watchdog; the next run takes
        them once they have ended.
        """
        query = {"check": True, "expires_at": {"$lte": now}, "status": {"$nin": ["pending", "running"]}}
        try:
            return [str(doc["_id"]) async for doc in self.collection.find(query, {"_id": 1}).limit(limit)]
        except PyMongoError as exc:
            log.warning("scan_repository.list_expired_checks_failed", error=str(exc))
            return []

    async def delete(self, scan_id: str) -> bool:
        try:
            result = await self.collection.delete_one({"_id": ObjectId(scan_id)})
            return result.deleted_count > 0
        except PyMongoError as exc:
            log.warning("scan_repository.delete_failed", scan_id=scan_id, error=str(exc))
            return False

    async def delete_by_target(self, target_id: str) -> int:
        try:
            result = await self.collection.delete_many({"target_id": target_id})
            return result.deleted_count
        except PyMongoError as exc:
            log.warning("scan_repository.delete_by_target_failed", target_id=target_id, error=str(exc))
            return 0
