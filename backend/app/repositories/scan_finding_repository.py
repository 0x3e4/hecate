from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import structlog
from bson import ObjectId
from bson.errors import InvalidId
from motor.motor_asyncio import AsyncIOMotorCollection
from pymongo import UpdateMany, UpdateOne
from pymongo.errors import PyMongoError

from app.core.config import settings
from app.db.mongo import get_database
from app.models.scan import ScanFindingDocument
from app.services.scan_checks import not_check_target
from app.utils.strings import contains_regex

log = structlog.get_logger()

# vex_updated_by of a status applied from a target's VEX source. Such statuses
# are the source's to change; every other one belongs to whoever set it.
VEX_SOURCE_ACTOR = "vex-source"
# vex_updated_by of a status set by an automatic VEX triage rule:
# ``vex-rule:<rule id>``. Rules only fill findings without a status or with
# one the same rule set (see vex_rule_service.py).
VEX_RULE_ACTOR_PREFIX = "vex-rule:"
# Automated reachability analysis (e.g. ``reachability:govulncheck``) follows
# the same "only empty or own" rule; carry-forward keeps its actor too.
REACHABILITY_ACTOR_PREFIX = "reachability:"
VEX_IMPORT_ACTOR = "vex-import"
CARRY_FORWARD_ACTOR = "carry-forward"

# Fields that describe a person's review of a VEX status.
_REVIEW_CLEARED: dict[str, Any] = {
    "vex_assessed_version": None,
    "vex_review_due": None,
    "vex_needs_review": False,
}


def vex_rule_actor(rule_id: str) -> str:
    return f"{VEX_RULE_ACTOR_PREFIX}{rule_id}"


def is_automated_vex_actor(actor: str | None) -> bool:
    """Statuses an automated writer owns and may update or remove again."""
    return bool(actor) and (
        actor == VEX_SOURCE_ACTOR
        or actor.startswith(VEX_RULE_ACTOR_PREFIX)
        or actor.startswith(REACHABILITY_ACTOR_PREFIX)
    )


def records_assessment(actor: str | None) -> bool:
    """A person (web UI, MCP client) assessed the status, not a feed or rule."""
    return bool(actor) and not is_automated_vex_actor(actor) and actor != VEX_IMPORT_ACTOR


def _same_version(a: str | None, b: str | None) -> bool:
    def norm(v: str | None) -> str:
        v = (v or "").strip()
        return v[1:] if v[:1] in ("v", "V") and v[1:2].isdigit() else v
    return norm(a) == norm(b)


class ScanFindingRepository:
    def __init__(self, collection: AsyncIOMotorCollection) -> None:
        self.collection = collection

    @classmethod
    async def create(cls) -> "ScanFindingRepository":
        database = await get_database()
        collection = database[settings.mongo_scan_findings_collection]
        await collection.create_index("scan_id")
        # The alerts, SAST and secret lists of the latest scans, and the coverage
        # map's non-vulnerability findings, read one package type of many scans.
        await collection.create_index([("scan_id", 1), ("package_type", 1)])
        await collection.create_index("target_id")
        await collection.create_index("vulnerability_id")
        await collection.create_index("severity")
        await collection.create_index("vex_status", sparse=True)
        await collection.create_index("dismissed", sparse=True)
        # Clearing a VEX rule's statuses looks findings up by their actor.
        await collection.create_index("vex_updated_by", sparse=True)
        await collection.create_index("dismissed_by", sparse=True)
        # Partial unique index for the retroactive MAL-* watcher. Only applies
        # to rows the watcher itself wrote (``scanner='mal-watch'``) so it
        # doesn't conflict with the standard scanner inserts where the same
        # (scan_id, vulnerability_id, package_name, package_version) tuple
        # can legitimately appear from trivy + grype + osv-scanner.
        await collection.create_index(
            [
                ("scan_id", 1),
                ("vulnerability_id", 1),
                ("package_name", 1),
                ("package_version", 1),
            ],
            name="mal_watch_unique",
            unique=True,
            partialFilterExpression={"scanner": "mal-watch"},
        )
        return cls(collection)

    async def bulk_insert(self, findings: list[ScanFindingDocument]) -> int:
        """Insert multiple findings. Returns count of inserted documents."""
        if not findings:
            return 0
        payloads = [f.model_dump(mode="python") for f in findings]
        try:
            result = await self.collection.insert_many(payloads, ordered=False)
            return len(result.inserted_ids)
        except PyMongoError as exc:
            log.warning("scan_finding_repository.bulk_insert_failed", count=len(findings), error=str(exc))
            return 0

    async def get_target_ids_for_findings(self, finding_ids: list[str]) -> set[str]:
        """Return the distinct target_ids owning the given finding ids.

        Used by the per-target write gate to authorize finding-level VEX /
        dismiss actions that only carry finding ids (no targetId in the body).
        Malformed ids are skipped silently.
        """
        object_ids: list[ObjectId] = []
        for fid in finding_ids:
            try:
                object_ids.append(ObjectId(fid))
            except Exception:
                continue
        if not object_ids:
            return set()
        try:
            cursor = self.collection.find(
                {"_id": {"$in": object_ids}}, {"target_id": 1}
            )
            return {doc["target_id"] async for doc in cursor if doc.get("target_id")}
        except PyMongoError as exc:
            log.warning("scan_finding_repository.get_target_ids_for_findings_failed", error=str(exc))
            return set()

    async def upsert_mal_finding(
        self,
        *,
        scan_id: str,
        target_id: str,
        mal_id: str,
        package_name: str,
        package_version: str,
        severity: str = "critical",
        title: str | None = None,
        description: str | None = None,
        urls: list[str] | None = None,
    ) -> str:
        """Upsert a retroactive MAL-* finding on an already-completed scan.

        Dedup key: (scan_id, vulnerability_id, package_name, package_version)
        scoped to ``scanner='mal-watch'`` via the partial unique index.
        Returns ``"inserted"`` | ``"updated"`` | ``"unchanged"``.
        """
        now = datetime.now(tz=UTC)
        urls = urls or []
        # The static fields that never change between watcher runs for the
        # same MAL × scan × package are stored once; `created_at` only lands
        # on the first insert.
        on_insert: dict[str, Any] = {
            "scan_id": scan_id,
            "target_id": target_id,
            "vulnerability_id": mal_id,
            "scanner": "mal-watch",
            "package_name": package_name,
            "package_version": package_version,
            "package_type": "malicious-indicator",
            "data_source": "OSV",
            "created_at": now,
            "matched_from": "mal-watch",
            "fix_state": "unknown",
        }
        # Fields the watcher may refresh on re-runs (e.g. severity revisions
        # from upstream OSV updates, new references). Stay conservative:
        # don't touch user-driven fields like vex_status / dismissed.
        on_update: dict[str, Any] = {
            "severity": severity,
            "title": title or f"Known malicious package: {package_name}",
            "description": description,
            "urls": urls,
            "updated_at": now,
        }
        try:
            existing = await self.collection.find_one(
                {
                    "scan_id": scan_id,
                    "vulnerability_id": mal_id,
                    "package_name": package_name,
                    "package_version": package_version,
                    "scanner": "mal-watch",
                },
                {"severity": 1, "title": 1, "description": 1, "urls": 1},
            )
            if existing is None:
                await self.collection.insert_one({**on_insert, **on_update})
                return "inserted"
            # Compare the mutable subset to keep the result honest — repeated
            # watcher runs on stable data shouldn't bump updated_at.
            same = (
                existing.get("severity") == on_update["severity"]
                and existing.get("title") == on_update["title"]
                and existing.get("description") == on_update["description"]
                and (existing.get("urls") or []) == urls
            )
            if same:
                return "unchanged"
            await self.collection.update_one(
                {"_id": existing["_id"]},
                {"$set": on_update},
            )
            return "updated"
        except PyMongoError as exc:
            log.warning(
                "scan_finding_repository.upsert_mal_finding_failed",
                scan_id=scan_id,
                mal_id=mal_id,
                package=package_name,
                error=str(exc),
            )
            return "unchanged"

    async def list_by_scan(
        self,
        scan_id: str,
        severity: str | None = None,
        limit: int = 100,
        offset: int = 0,
        include_dismissed: bool = False,
    ) -> tuple[int, list[dict[str, Any]]]:
        query: dict[str, Any] = {"scan_id": scan_id}
        if severity:
            query["severity"] = severity
        if not include_dismissed:
            query["dismissed"] = {"$ne": True}

        try:
            total = await self.collection.count_documents(query)
            cursor = (
                self.collection.find(query)
                .sort([("severity", 1), ("package_name", 1)])
                .skip(offset)
                .limit(limit)
            )
            items = []
            async for doc in cursor:
                doc["_id"] = str(doc["_id"])
                items.append(doc)
            return total, items
        except PyMongoError as exc:
            log.warning("scan_finding_repository.list_by_scan_failed", scan_id=scan_id, error=str(exc))
            return 0, []

    _BRIEF_FIELDS = (
        "vulnerability_id", "title", "package_name", "package_version", "severity", "cvss_score",
        "fix_version", "dismissed", "vex_status",
    )

    async def list_brief_by_scan(self, scan_id: str, limit: int = 50_000) -> list[dict[str, Any]]:
        """The fields a report comparison needs, for every finding of a scan (dismissed ones too)."""
        try:
            cursor = self.collection.find(
                {"scan_id": scan_id}, {field: 1 for field in self._BRIEF_FIELDS},
            ).limit(limit)
            return [doc async for doc in cursor]
        except PyMongoError as exc:
            log.warning("scan_finding_repository.list_brief_failed", scan_id=scan_id, error=str(exc))
            return []

    async def count_by_severity(self, scan_id: str) -> dict[str, int]:
        """Return severity counts for a scan."""
        try:
            pipeline = [
                {"$match": {"scan_id": scan_id}},
                {"$group": {"_id": "$severity", "count": {"$sum": 1}}},
            ]
            counts: dict[str, int] = {}
            async for doc in self.collection.aggregate(pipeline):
                sev = doc.get("_id", "unknown")
                counts[sev.lower() if isinstance(sev, str) else "unknown"] = doc.get("count", 0)
            return counts
        except PyMongoError as exc:
            log.warning("scan_finding_repository.count_by_severity_failed", scan_id=scan_id, error=str(exc))
            return {}

    async def find_by_cve(
        self, vulnerability_id: str, limit: int = 50, offset: int = 0
    ) -> tuple[int, list[dict[str, Any]]]:
        """Find scan findings that match a specific CVE ID (checks excluded)."""
        query = {"vulnerability_id": vulnerability_id, "target_id": not_check_target()}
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
            log.warning("scan_finding_repository.find_by_cve_failed", cve=vulnerability_id, error=str(exc))
            return 0, []

    async def find_by_vulnerability_ids(
        self, vulnerability_ids: list[str], limit: int = 100, offset: int = 0
    ) -> tuple[int, list[dict[str, Any]]]:
        """Find non-dismissed scan findings matching any of the given vuln IDs.

        Generalises `find_by_cve` to a set of identifiers (a CVE plus its
        aliases) for the "Affected in your scans" block. Served by the
        `vulnerability_id` index; dismissed findings are excluded.
        """
        if not vulnerability_ids:
            return 0, []
        query: dict[str, Any] = {
            "vulnerability_id": {"$in": vulnerability_ids},
            "dismissed": {"$ne": True},
            "target_id": not_check_target(),
        }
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
            log.warning(
                "scan_finding_repository.find_by_vulnerability_ids_failed",
                ids=vulnerability_ids,
                error=str(exc),
            )
            return 0, []

    async def update_vulnerability_id(
        self,
        scan_id: str,
        package_name: str,
        package_version: str,
        vulnerability_id: str,
        matched_from: str = "auto",
    ) -> int:
        """Update vulnerability_id for findings matching scan+package."""
        try:
            result = await self.collection.update_many(
                {
                    "scan_id": scan_id,
                    "package_name": package_name,
                    "package_version": package_version,
                    "vulnerability_id": None,
                },
                {"$set": {"vulnerability_id": vulnerability_id, "matched_from": matched_from}},
            )
            return result.modified_count
        except PyMongoError as exc:
            log.warning("scan_finding_repository.update_vuln_id_failed", scan_id=scan_id, error=str(exc))
            return 0

    async def update_fix_version(
        self, scan_id: str, package_name: str, package_version: str, fix_version: str | None
    ) -> int:
        """Update fix_version for all findings matching scan+package+version."""
        try:
            result = await self.collection.update_many(
                {"scan_id": scan_id, "package_name": package_name, "package_version": package_version},
                {"$set": {"fix_version": fix_version}},
            )
            return result.modified_count
        except PyMongoError as exc:
            log.warning("scan_finding_repository.update_fix_version_failed", scan_id=scan_id, error=str(exc))
            return 0

    async def list_across_scans_consolidated(
        self,
        scan_ids: list[str],
        search: str | None = None,
        severity: str | None = None,
        sort_by: str = "cvss_score",
        sort_order: str = "desc",
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[int, list[dict[str, Any]]]:
        """List findings across scans, consolidated by vulnerability+package+version."""
        if not scan_ids:
            return 0, []
        match_stage: dict[str, Any] = {
            "scan_id": {"$in": scan_ids},
            "package_type": {"$nin": ["malicious-indicator", "compliance-check", "sast-finding", "secret-finding"]},
        }
        if search:
            regex = contains_regex(search)
            match_stage["$or"] = [
                {"vulnerability_id": regex},
                {"package_name": regex},
                {"title": regex},
            ]
        if severity:
            match_stage["severity"] = severity

        # Build sort specification
        allowed_sort_fields: dict[str, str] = {
            "cvss_score": "cvss_score",
            "severity": "severity",
            "package_name": "_id.package_name",
            "package_version": "_id.package_version",
            "vulnerability_id": "_id.vulnerability_id",
            "fix_version": "fix_version",
            "targets": "target_count",
        }
        sort_field = allowed_sort_fields.get(sort_by, "cvss_score")
        direction = -1 if sort_order == "desc" else 1

        pipeline: list[dict[str, Any]] = [
            {"$match": match_stage},
            {"$group": {
                "_id": {
                    "vulnerability_id": "$vulnerability_id",
                    "package_name": "$package_name",
                    "package_version": "$package_version",
                },
                "severity": {"$first": "$severity"},
                "fix_version": {"$first": "$fix_version"},
                "fix_state": {"$first": "$fix_state"},
                "title": {"$first": "$title"},
                "scanners": {"$addToSet": "$scanner"},
                "targets": {"$addToSet": {"target_id": "$target_id", "scan_id": "$scan_id"}},
                "cvss_score": {"$max": "$cvss_score"},
                "urls": {"$first": "$urls"},
                # "runtime" > "optional" > "dev": $max is the runtime-wins rule.
                "dependency_scope": {"$max": "$dependency_scope"},
                # package_type and package_path come from arbitrary per-finding
                # rows within the group; $first is fine since TYPE_ALIASES
                # normalizes scanner-specific labels ("node-pkg" -> "npm").
                "package_type": {"$first": "$package_type"},
                "package_path": {"$first": "$package_path"},
            }},
            {"$addFields": {"target_count": {"$size": "$targets"}}},
            {"$sort": {sort_field: direction, "_id.package_name": 1}},
            {"$facet": {
                "total": [{"$count": "count"}],
                "items": [{"$skip": offset}, {"$limit": limit}],
            }},
        ]
        try:
            result = await self.collection.aggregate(pipeline).to_list(1)
            if not result:
                return 0, []
            doc = result[0]
            total = doc["total"][0]["count"] if doc["total"] else 0
            items: list[dict[str, Any]] = []
            for item in doc["items"]:
                items.append({
                    "vulnerability_id": item["_id"]["vulnerability_id"],
                    "package_name": item["_id"]["package_name"],
                    "package_version": item["_id"]["package_version"],
                    "severity": item["severity"],
                    "fix_version": item.get("fix_version"),
                    "fix_state": item.get("fix_state", "unknown"),
                    "title": item.get("title"),
                    "scanners": sorted(item.get("scanners", [])),
                    "targets": item.get("targets", []),
                    "cvss_score": item.get("cvss_score"),
                    "urls": item.get("urls", []),
                    "package_type": item.get("package_type"),
                    "package_path": item.get("package_path"),
                    "dependency_scope": item.get("dependency_scope"),
                })
            return total, items
        except PyMongoError as exc:
            log.warning("scan_finding_repository.list_across_scans_consolidated_failed", error=str(exc))
            return 0, []

    async def list_alerts_across_scans(
        self,
        scan_ids: list[str],
        *,
        search: str | None = None,
        severity: str | None = None,
        category: str | None = None,
        sort_by: str = "severity",
        sort_order: str = "desc",
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[int, list[dict[str, Any]]]:
        """Consolidated malicious-indicator findings across scans.

        Groups by (title, package_name, package_version) so the same rule hit on
        the same package doesn't appear N times when it surfaces in N target
        scans. Targets are aggregated into `targets: [{target_id, scan_id}]`.
        """
        if not scan_ids:
            return 0, []
        match_stage: dict[str, Any] = {
            "scan_id": {"$in": scan_ids},
            "package_type": "malicious-indicator",
        }
        if search:
            regex = contains_regex(search)
            match_stage["$or"] = [
                {"package_name": regex},
                {"title": regex},
                {"description": regex},
            ]
        if severity:
            match_stage["severity"] = severity
        if category:
            # Category is derived from data_source at read time by stripping
            # the "hecate-malware-detector:" prefix. Filter on data_source
            # directly so we stay on the pre-group $match (cheaper than a
            # post-$addFields match, and lets the existing data_source path
            # use the index if one exists).
            match_stage["data_source"] = f"hecate-malware-detector:{category}"

        # Severity ordinal for deterministic sort. Mongo $indexOfArray returns -1
        # for unknown severities, so they sink to the end when dir=-1.
        severity_order = ["critical", "high", "medium", "low", "negligible", "unknown"]

        sort_field_map: dict[str, str] = {
            "severity": "severity_rank",
            "package_name": "_id.package_name",
            "title": "_id.title",
            "category": "category",
            "targets": "target_count",
        }
        sort_field = sort_field_map.get(sort_by, "severity_rank")
        # severity_rank is ascending = highest first (critical=0). User-facing
        # "desc" means critical-first, so flip for the severity_rank case.
        if sort_field == "severity_rank":
            direction = 1 if sort_order == "desc" else -1
        else:
            direction = -1 if sort_order == "desc" else 1

        pipeline: list[dict[str, Any]] = [
            {"$match": match_stage},
            {"$group": {
                "_id": {
                    "title": "$title",
                    "package_name": "$package_name",
                    "package_version": "$package_version",
                },
                "severity": {"$first": "$severity"},
                "description": {"$first": "$description"},
                "data_source": {"$first": "$data_source"},
                "package_path": {"$first": "$package_path"},
                "targets": {"$addToSet": {"target_id": "$target_id", "scan_id": "$scan_id"}},
            }},
            {"$addFields": {
                "target_count": {"$size": "$targets"},
                "severity_rank": {"$indexOfArray": [severity_order, "$severity"]},
                "category": {
                    "$let": {
                        "vars": {"ds": {"$ifNull": ["$data_source", ""]}},
                        "in": {
                            "$cond": [
                                {"$regexMatch": {"input": "$$ds", "regex": "^hecate-malware-detector:"}},
                                # len("hecate-malware-detector:") == 24
                                {"$substr": ["$$ds", 24, -1]},
                                "$$ds",
                            ]
                        },
                    }
                },
            }},
            {"$sort": {sort_field: direction, "_id.package_name": 1}},
            {"$facet": {
                "total": [{"$count": "count"}],
                "items": [{"$skip": offset}, {"$limit": limit}],
            }},
        ]
        try:
            result = await self.collection.aggregate(pipeline).to_list(1)
            if not result:
                return 0, []
            doc = result[0]
            total = doc["total"][0]["count"] if doc["total"] else 0
            items: list[dict[str, Any]] = []
            for item in doc["items"]:
                items.append({
                    "title": item["_id"]["title"],
                    "package_name": item["_id"]["package_name"],
                    "package_version": item["_id"]["package_version"],
                    "severity": item.get("severity"),
                    "description": item.get("description"),
                    "category": item.get("category"),
                    "package_path": item.get("package_path"),
                    "targets": item.get("targets", []),
                })
            return total, items
        except PyMongoError as exc:
            log.warning("scan_finding_repository.list_alerts_across_scans_failed", error=str(exc))
            return 0, []

    async def count_alerts_consolidated(self, scan_ids: list[str]) -> int:
        """Count consolidated malicious-indicator findings across scans."""
        if not scan_ids:
            return 0
        pipeline: list[dict[str, Any]] = [
            {"$match": {
                "scan_id": {"$in": scan_ids},
                "package_type": "malicious-indicator",
            }},
            {"$group": {"_id": {
                "title": "$title",
                "package_name": "$package_name",
                "package_version": "$package_version",
            }}},
            {"$count": "total"},
        ]
        try:
            result = await self.collection.aggregate(pipeline).to_list(1)
            if not result:
                return 0
            return result[0].get("total", 0)
        except PyMongoError as exc:
            log.warning("scan_finding_repository.count_alerts_consolidated_failed", error=str(exc))
            return 0

    async def count_consolidated(self, scan_ids: list[str]) -> int:
        """Count consolidated findings (grouped by vulnerability+package+version) across scans."""
        if not scan_ids:
            return 0
        pipeline: list[dict[str, Any]] = [
            {"$match": {
                "scan_id": {"$in": scan_ids},
                "package_type": {"$nin": ["malicious-indicator", "compliance-check", "sast-finding", "secret-finding"]},
            }},
            {"$group": {"_id": {
                "vulnerability_id": "$vulnerability_id",
                "package_name": "$package_name",
                "package_version": "$package_version",
            }}},
            {"$count": "total"},
        ]
        try:
            result = await self.collection.aggregate(pipeline).to_list(1)
            return result[0]["total"] if result else 0
        except PyMongoError as exc:
            log.warning("scan_finding_repository.count_consolidated_failed", error=str(exc))
            return 0

    async def delete_by_scan(self, scan_id: str) -> int:
        try:
            result = await self.collection.delete_many({"scan_id": scan_id})
            return result.deleted_count
        except PyMongoError as exc:
            log.warning("scan_finding_repository.delete_by_scan_failed", scan_id=scan_id, error=str(exc))
            return 0

    async def delete_by_target(self, target_id: str) -> int:
        try:
            result = await self.collection.delete_many({"target_id": target_id})
            return result.deleted_count
        except PyMongoError as exc:
            log.warning("scan_finding_repository.delete_by_target_failed", target_id=target_id, error=str(exc))
            return 0

    # --- VEX methods ---

    async def _write_vex(
        self,
        query: dict[str, Any],
        update: dict[str, Any],
        actor: str,
        *,
        review_due: str | None = None,
        single: bool = False,
    ) -> int:
        """Write a VEX status to the findings matching ``query``.

        A status a person set records the package version it was assessed at
        (each finding's own) and clears the re-review flag; any other writer
        clears the review fields, since they describe a person's review.
        """
        update = {**update, "vex_updated_at": datetime.now(tz=UTC), "vex_updated_by": actor}
        if not update.get("vex_status") or not records_assessment(actor):
            update.update(_REVIEW_CLEARED)
            result = await (
                self.collection.update_one(query, {"$set": update})
                if single else self.collection.update_many(query, {"$set": update})
            )
            return result.modified_count
        update["vex_review_due"] = review_due
        update["vex_needs_review"] = False
        cursor = self.collection.find(query, {"package_version": 1})
        if single:
            cursor = cursor.limit(1)
        ops = [
            UpdateOne(
                {"_id": doc["_id"]},
                {"$set": {**update, "vex_assessed_version": doc.get("package_version") or None}},
            )
            async for doc in cursor
        ]
        if not ops:
            return 0
        result = await self.collection.bulk_write(ops, ordered=False)
        # A re-save of the same status still counts: the assessment is new.
        return max(result.modified_count, result.matched_count)

    async def update_vex_status(
        self,
        finding_id: str,
        vex_status: str | None,
        vex_justification: str | None = None,
        vex_detail: str | None = None,
        vex_response: list[str] | None = None,
        vex_updated_by: str = "user",
        vex_review_due: str | None = None,
    ) -> bool:
        """Update VEX status on a single finding (``None`` clears it)."""
        try:
            update: dict[str, Any] = {
                "vex_status": vex_status,
                "vex_justification": vex_justification,
                "vex_detail": vex_detail,
                "vex_response": vex_response,
            }
            count = await self._write_vex(
                {"_id": ObjectId(finding_id)}, update, vex_updated_by,
                review_due=vex_review_due, single=True,
            )
            return count > 0
        except (PyMongoError, InvalidId) as exc:
            log.warning("scan_finding_repository.update_vex_failed", finding_id=finding_id, error=str(exc))
            return False

    async def bulk_update_vex_by_vulnerability(
        self,
        target_id: str,
        vulnerability_id: str,
        vex_status: str,
        vex_justification: str | None = None,
        vex_updated_by: str = "user",
        vex_detail: str | None = None,
        vex_review_due: str | None = None,
    ) -> int:
        """Apply VEX status to all findings matching vulnerability+target across scans.

        ``vex_detail`` is only written when given, so a bulk update without one
        keeps the detail a finding already has.
        """
        try:
            update: dict[str, Any] = {
                "vex_status": vex_status,
                "vex_justification": vex_justification,
            }
            if vex_detail is not None:
                update["vex_detail"] = vex_detail
            return await self._write_vex(
                {"target_id": target_id, "vulnerability_id": vulnerability_id},
                update, vex_updated_by, review_due=vex_review_due,
            )
        except PyMongoError as exc:
            log.warning("scan_finding_repository.bulk_update_vex_failed", error=str(exc))
            return 0

    async def bulk_update_vex_by_vulnerability_ids(
        self,
        target_id: str,
        vulnerability_ids: list[str],
        vex_status: str,
        *,
        package_names: list[str] | None = None,
        vex_justification: str | None = None,
        vex_detail: str | None = None,
        vex_updated_by: str = VEX_IMPORT_ACTOR,
    ) -> int:
        """Apply one imported statement (any of its ids) to the target's findings.

        Unlike a VEX source, an import overwrites whatever status a finding has.
        ``package_names`` narrows the statement to those packages; ``vex_detail``
        is only written when given.
        """
        query: dict[str, Any] = {"target_id": target_id, "vulnerability_id": {"$in": vulnerability_ids}}
        if package_names:
            query["package_name"] = {"$in": package_names}
        update: dict[str, Any] = {
            "vex_status": vex_status,
            "vex_justification": vex_justification,
        }
        if vex_detail is not None:
            update["vex_detail"] = vex_detail
        try:
            return await self._write_vex(query, update, vex_updated_by)
        except PyMongoError as exc:
            log.warning("scan_finding_repository.bulk_update_vex_ids_failed", target_id=target_id, error=str(exc))
            return 0

    async def bulk_update_vex_by_ids(
        self,
        finding_ids: list[str],
        vex_status: str | None,
        vex_justification: str | None = None,
        vex_detail: str | None = None,
        vex_updated_by: str = "user",
        vex_review_due: str | None = None,
    ) -> int:
        """Apply VEX status to a specific list of finding IDs (multi-select)."""
        if not finding_ids:
            return 0
        try:
            object_ids = [ObjectId(fid) for fid in finding_ids]
        except Exception as exc:
            log.warning("scan_finding_repository.bulk_update_vex_by_ids_invalid_id", error=str(exc))
            return 0
        try:
            update: dict[str, Any] = {
                "vex_status": vex_status,
                "vex_justification": vex_justification,
                "vex_detail": vex_detail,
            }
            return await self._write_vex(
                {"_id": {"$in": object_ids}}, update, vex_updated_by, review_due=vex_review_due,
            )
        except PyMongoError as exc:
            log.warning("scan_finding_repository.bulk_update_vex_by_ids_failed", error=str(exc))
            return 0

    async def bulk_update_dismissed(
        self,
        finding_ids: list[str],
        dismissed: bool,
        reason: str | None = None,
        dismissed_by: str = "user",
    ) -> int:
        """Mark/unmark a list of findings as dismissed (personal-view filter)."""
        if not finding_ids:
            return 0
        try:
            object_ids = [ObjectId(fid) for fid in finding_ids]
        except Exception as exc:
            log.warning("scan_finding_repository.bulk_update_dismissed_invalid_id", error=str(exc))
            return 0
        try:
            update: dict[str, Any] = {
                "dismissed": dismissed,
                "dismissed_reason": reason if dismissed else None,
                "dismissed_at": datetime.now(tz=UTC) if dismissed else None,
                "dismissed_by": dismissed_by if dismissed else None,
            }
            result = await self.collection.update_many(
                {"_id": {"$in": object_ids}},
                {"$set": update},
            )
            return result.modified_count
        except PyMongoError as exc:
            log.warning("scan_finding_repository.bulk_update_dismissed_failed", error=str(exc))
            return 0

    async def get_dismissed_findings_by_scan(self, scan_id: str) -> list[dict[str, Any]]:
        """Get all findings that are dismissed for a scan."""
        try:
            cursor = self.collection.find({"scan_id": scan_id, "dismissed": True})
            items: list[dict[str, Any]] = []
            async for doc in cursor:
                doc["_id"] = str(doc["_id"])
                items.append(doc)
            return items
        except PyMongoError as exc:
            log.warning("scan_finding_repository.get_dismissed_findings_failed", scan_id=scan_id, error=str(exc))
            return []

    async def carry_forward_dismissed(self, old_scan_id: str, new_scan_id: str) -> int:
        """Copy dismissal flags from old scan findings to matching new scan findings."""
        try:
            old_dismissed = await self.get_dismissed_findings_by_scan(old_scan_id)
            if not old_dismissed:
                return 0

            carried = 0
            for old_finding in old_dismissed:
                vuln_id = old_finding.get("vulnerability_id")
                pkg_name = old_finding.get("package_name")
                if not pkg_name:
                    continue

                # Match on vuln_id when present, else on package + title (non-CVE findings)
                match: dict[str, Any] = {
                    "scan_id": new_scan_id,
                    "package_name": pkg_name,
                    "dismissed": {"$ne": True},
                }
                if vuln_id:
                    match["vulnerability_id"] = vuln_id
                else:
                    match["vulnerability_id"] = None
                    if old_finding.get("title"):
                        match["title"] = old_finding.get("title")

                # A rule's dismissal stays the rule's (like its carried VEX
                # status), so retiring the rule or a finding that stops
                # matching still un-hides it. Only a person's becomes
                # "carry-forward".
                old_by = old_finding.get("dismissed_by")
                result = await self.collection.update_many(
                    match,
                    {"$set": {
                        "dismissed": True,
                        "dismissed_reason": old_finding.get("dismissed_reason"),
                        "dismissed_at": old_finding.get("dismissed_at"),
                        "dismissed_by": old_by if is_automated_vex_actor(old_by) else CARRY_FORWARD_ACTOR,
                    }},
                )
                carried += result.modified_count
            return carried
        except PyMongoError as exc:
            log.warning("scan_finding_repository.carry_forward_dismissed_failed", error=str(exc))
            return 0

    async def get_vex_findings_by_scan(self, scan_id: str) -> list[dict[str, Any]]:
        """Get all findings with VEX annotations for a scan."""
        try:
            cursor = self.collection.find(
                {"scan_id": scan_id, "vex_status": {"$ne": None}},
            ).sort("vulnerability_id", 1)
            items: list[dict[str, Any]] = []
            async for doc in cursor:
                doc["_id"] = str(doc["_id"])
                items.append(doc)
            return items
        except PyMongoError as exc:
            log.warning("scan_finding_repository.get_vex_findings_failed", scan_id=scan_id, error=str(exc))
            return []

    async def carry_forward_vex(self, old_scan_id: str, new_scan_id: str) -> int:
        """Copy VEX annotations from old scan findings to matching new scan findings.

        Matches on vulnerability + package name. An automated writer's status
        (VEX source, VEX rule, reachability) keeps its actor so that writer
        may update or remove it later; every other status becomes
        ``carry-forward``. A status a person assessed at another version than
        the new finding's is carried but flagged ``vex_needs_review``.
        """
        try:
            old_vex = await self.get_vex_findings_by_scan(old_scan_id)
            if not old_vex:
                return 0
            targets: dict[tuple[str, str], list[dict[str, Any]]] = {}
            cursor = self.collection.find(
                {"scan_id": new_scan_id, "vex_status": None, "vulnerability_id": {"$ne": None}},
                {"vulnerability_id": 1, "package_name": 1, "package_version": 1},
            )
            async for doc in cursor:
                key = (doc.get("vulnerability_id") or "", doc.get("package_name") or "")
                targets.setdefault(key, []).append(doc)

            ops: list[UpdateOne] = []
            for old in old_vex:
                key = (old.get("vulnerability_id") or "", old.get("package_name") or "")
                if not key[0] or not key[1]:
                    continue
                for new in targets.pop(key, []):
                    ops.append(UpdateOne({"_id": new["_id"]}, {"$set": carried_vex_fields(old, new)}))
            if not ops:
                return 0
            result = await self.collection.bulk_write(ops, ordered=False)
            return result.modified_count
        except PyMongoError as exc:
            log.warning("scan_finding_repository.carry_forward_vex_failed", error=str(exc))
            return 0

    async def apply_vex_from_source(
        self,
        target_id: str,
        vulnerability_ids: list[str],
        vex_status: str,
        *,
        package_names: list[str] | None = None,
        vex_justification: str | None = None,
        vex_detail: str | None = None,
    ) -> int:
        """Apply a statement from a target's VEX source to its findings.

        Only findings without a VEX status, or with one that came from a VEX
        source, are touched: a status someone set by hand or imported stays.
        ``package_names`` narrows the statement to those packages.
        """
        # A source also replaces a VEX rule's or a reachability analysis's
        # status: a statement about this product beats a generic triage rule
        # and a tool's inference.
        query: dict[str, Any] = {
            "target_id": target_id,
            "vulnerability_id": {"$in": vulnerability_ids},
            "$or": [
                {"vex_status": None},
                {"vex_updated_by": VEX_SOURCE_ACTOR},
                {"vex_updated_by": {"$regex": f"^{VEX_RULE_ACTOR_PREFIX}"}},
                {"vex_updated_by": {"$regex": f"^{REACHABILITY_ACTOR_PREFIX}"}},
            ],
        }
        if package_names:
            query["package_name"] = {"$in": package_names}
        update = {
            "vex_status": vex_status,
            "vex_justification": vex_justification,
            "vex_detail": vex_detail,
            "vex_updated_at": datetime.now(tz=UTC),
            "vex_updated_by": VEX_SOURCE_ACTOR,
            **_REVIEW_CLEARED,
        }
        try:
            result = await self.collection.update_many(query, {"$set": update})
            return result.modified_count
        except PyMongoError as exc:
            log.warning("scan_finding_repository.apply_vex_from_source_failed", target_id=target_id, error=str(exc))
            return 0

    async def clear_vex_source_statuses(self, target_id: str, keep_ids: list[str]) -> int:
        """Remove VEX-source statuses whose vulnerability no source mentions any more."""
        try:
            result = await self.collection.update_many(
                {"target_id": target_id, "vex_updated_by": VEX_SOURCE_ACTOR, "vulnerability_id": {"$nin": keep_ids}},
                {"$set": {**_VEX_CLEARED, "vex_updated_at": datetime.now(tz=UTC)}},
            )
            return result.modified_count
        except PyMongoError as exc:
            log.warning("scan_finding_repository.clear_vex_source_statuses_failed", target_id=target_id, error=str(exc))
            return 0

    # --- dependency scope ---

    async def apply_dependency_scopes(self, scan_id: str, scopes: dict[tuple[str, str], str]) -> int:
        """Set ``dependency_scope`` per (package_name, package_version) of a scan."""
        if not scopes:
            return 0
        ops = [
            UpdateMany(
                {"scan_id": scan_id, "package_name": name, "package_version": version,
                 "dependency_scope": {"$ne": scope}},
                {"$set": {"dependency_scope": scope}},
            )
            for (name, version), scope in scopes.items()
        ]
        try:
            result = await self.collection.bulk_write(ops, ordered=False)
            return result.modified_count
        except PyMongoError as exc:
            log.warning("scan_finding_repository.apply_dependency_scopes_failed", scan_id=scan_id, error=str(exc))
            return 0

    # --- VEX rules ---

    async def list_for_vex_rules(self, scan_id: str) -> list[dict[str, Any]]:
        """The scan's vulnerability findings with the fields rule matching reads."""
        try:
            cursor = self.collection.find(
                {
                    "scan_id": scan_id,
                    "vulnerability_id": {"$ne": None},
                    "package_type": {"$nin": list(_NON_VULN_TYPES)},
                },
                {
                    "vulnerability_id": 1, "package_name": 1, "package_version": 1,
                    "package_type": 1, "severity": 1, "dependency_scope": 1, "fix_state": 1,
                    "vex_status": 1, "vex_justification": 1, "vex_detail": 1,
                    "vex_updated_by": 1, "dismissed": 1, "dismissed_by": 1,
                },
            )
            return [doc async for doc in cursor]
        except PyMongoError as exc:
            log.warning("scan_finding_repository.list_for_vex_rules_failed", scan_id=scan_id, error=str(exc))
            return []

    async def write_vex_rule_updates(self, updates: list[tuple[Any, dict[str, Any]]]) -> int:
        """Apply ``(finding _id, $set)`` pairs computed by the VEX rule service."""
        if not updates:
            return 0
        # The guard repeats the plan's precedence check, so a status someone set
        # between the read and this write is not overwritten.
        guard = {"$or": [{"vex_status": None}, {"vex_updated_by": {"$regex": f"^{VEX_RULE_ACTOR_PREFIX}"}}]}
        ops = [UpdateOne({"_id": fid, **guard}, {"$set": fields}) for fid, fields in updates]
        try:
            result = await self.collection.bulk_write(ops, ordered=False)
            return result.modified_count
        except PyMongoError as exc:
            log.warning("scan_finding_repository.write_vex_rule_updates_failed", error=str(exc))
            return 0

    async def clear_vex_actor(self, actor: str) -> int:
        """Remove every status (and dismissal) the given automated actor set."""
        now = datetime.now(tz=UTC)
        try:
            result = await self.collection.update_many(
                {"vex_updated_by": actor},
                {"$set": {**_VEX_CLEARED, "vex_updated_at": now}},
            )
            await self.collection.update_many(
                {"dismissed_by": actor},
                {"$set": {"dismissed": False, "dismissed_reason": None, "dismissed_at": None, "dismissed_by": None}},
            )
            return result.modified_count
        except PyMongoError as exc:
            log.warning("scan_finding_repository.clear_vex_actor_failed", actor=actor, error=str(exc))
            return 0


_NON_VULN_TYPES = ("malicious-indicator", "compliance-check", "sast-finding", "secret-finding")

_VEX_CLEARED: dict[str, Any] = {
    "vex_status": None,
    "vex_justification": None,
    "vex_detail": None,
    "vex_response": None,
    "vex_updated_by": None,
    **_REVIEW_CLEARED,
}


def carried_vex_fields(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    """The VEX fields a new finding takes over from its previous-scan twin."""
    actor = old.get("vex_updated_by")
    automated = is_automated_vex_actor(actor)
    fields: dict[str, Any] = {
        "vex_status": old.get("vex_status"),
        "vex_justification": old.get("vex_justification"),
        "vex_detail": old.get("vex_detail"),
        "vex_response": old.get("vex_response"),
        "vex_updated_at": old.get("vex_updated_at"),
        "vex_updated_by": actor if automated else CARRY_FORWARD_ACTOR,
    }
    if automated or actor == VEX_IMPORT_ACTOR:
        fields.update(_REVIEW_CLEARED)
        return fields
    # A person's assessment: keep its version (older statuses predate the
    # field; their finding's version is the one they looked at) and flag it
    # once the package moved on.
    assessed = old.get("vex_assessed_version") or old.get("package_version") or None
    changed = bool(assessed) and not _same_version(assessed, new.get("package_version"))
    fields["vex_assessed_version"] = assessed
    fields["vex_review_due"] = old.get("vex_review_due")
    fields["vex_needs_review"] = bool(old.get("vex_needs_review")) or changed
    return fields
