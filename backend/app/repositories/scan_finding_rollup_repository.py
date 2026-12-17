"""``scan_findings_current``: the latest completed scan of every target, slimmed down.

The consolidated findings list (SCA Scans → Findings), its badge count and the
dashboard coverage read the findings of every target's latest completed scan.
Read from ``scan_findings`` that is every full finding document (descriptions,
paths, VEX fields, ~2.7 KB each): with hundreds of pushed SBOMs about half a
million documents per request, 20 to 40 s on a 2 GB MongoDB (issue #4).

This collection holds one row per (target, vulnerability, package, version) of
a scan, with only what the list shows (~150 bytes): scanners merged, CVSS the
highest, scope the strongest. ``ScanService.refresh_findings_rollup`` rewrites a
target's rows when its scan completes and stamps the scan with
``findings_rollup: ROLLUP_VERSION``; a read finds unstamped latest scans and
fills them in (a few at once, else a background backfill and the old path).
Readers always filter on the latest scan ids, so rows of an older scan or of a
retired target never show even before they are removed.
"""
from __future__ import annotations

from collections.abc import Iterable
from typing import Any

import structlog
from motor.motor_asyncio import AsyncIOMotorCollection
from pymongo.errors import PyMongoError

from app.core.config import settings
from app.db.mongo import get_database
from app.utils.strings import contains_regex

log = structlog.get_logger()

# Bump when the row shape changes: every scan is then rebuilt on its next read.
ROLLUP_VERSION = 1
# Findings that are not package vulnerabilities have tabs of their own.
NON_VULN_TYPES = ("malicious-indicator", "compliance-check", "sast-finding", "secret-finding")
TITLE_MAX = 500

# Worst last: a severity's score is its index, so ``$max`` is the worst and a
# descending sort puts critical first (the strings sort alphabetically).
SEVERITY_ORDER = ("unknown", "negligible", "low", "medium", "high", "critical")
_SEVERITY_SCORE = {name: i for i, name in enumerate(SEVERITY_ORDER)}

KEY_FIELDS = ("vulnerability_id", "package_name", "package_version")
CONSOLIDATED_SORT_FIELDS: dict[str, str] = {
    "cvss_score": "cvss_score",
    "severity": "severity_score",
    "package_name": "_id.package_name",
    "package_version": "_id.package_version",
    "vulnerability_id": "_id.vulnerability_id",
    "fix_version": "fix_version",
    "targets": "target_count",
}

FINDING_PROJECTION = {
    "_id": 0, "vulnerability_id": 1, "package_name": 1, "package_version": 1, "severity": 1,
    "fix_version": 1, "fix_state": 1, "title": 1, "scanner": 1, "cvss_score": 1,
    "dependency_scope": 1, "package_type": 1, "package_path": 1,
}


def severity_score(severity: Any) -> int:
    return _SEVERITY_SCORE.get(str(severity or "").lower(), 0)


def severity_score_expr(field: str = "$severity") -> dict[str, Any]:
    """The aggregation twin of ``severity_score`` (an unknown label scores 0)."""
    return {"$max": [0, {"$indexOfArray": [list(SEVERITY_ORDER), {"$toLower": {"$ifNull": [field, ""]}}]}]}


def consolidated_sort(sort_by: str, sort_order: str) -> dict[str, int]:
    """Sort spec with the whole group key as tie-breaker, so paging is stable."""
    field = CONSOLIDATED_SORT_FIELDS.get(sort_by, "cvss_score")
    spec = {field: -1 if sort_order == "desc" else 1}
    for key in KEY_FIELDS:
        spec.setdefault(f"_id.{key}", 1)
    return spec


def _first(current: Any, value: Any) -> Any:
    return current if current not in (None, "", []) else value


def rollup_rows(findings: Iterable[dict[str, Any]], target_id: str, scan_id: str) -> list[dict[str, Any]]:
    """One row per (vulnerability, package, version) of a scan's vulnerability findings.

    Scanners are merged, the CVSS score is the highest, the severity the worst,
    the dependency scope the strongest (runtime > optional > dev, as ``$max`` on
    the string), everything else the first value that is set. No URLs: the
    list reads them from ``scan_findings`` for the rows of its page only.
    """
    rows: dict[tuple[Any, Any, Any], dict[str, Any]] = {}
    for f in findings:
        if f.get("package_type") in NON_VULN_TYPES:
            continue
        key = (f.get("vulnerability_id"), f.get("package_name"), f.get("package_version"))
        row = rows.get(key)
        if row is None:
            row = rows[key] = {
                "target_id": target_id,
                "scan_id": scan_id,
                "vulnerability_id": key[0],
                "package_name": key[1],
                "package_version": key[2],
                "severity_score": None,
                "fix_version": None,
                "fix_state": None,
                "title": None,
                "scanners": [],
                "cvss_score": None,
                "dependency_scope": None,
                "package_type": None,
                "package_path": None,
            }
        if f.get("severity"):
            score = severity_score(f["severity"])
            if row["severity_score"] is None or score > row["severity_score"]:
                row["severity_score"] = score
        for field in ("fix_version", "fix_state", "package_type", "package_path"):
            row[field] = _first(row[field], f.get(field))
        title = f.get("title")
        if not row["title"] and isinstance(title, str) and title:
            row["title"] = title[:TITLE_MAX]
        scanner = f.get("scanner")
        if isinstance(scanner, str) and scanner and scanner not in row["scanners"]:
            row["scanners"].append(scanner)
        cvss = f.get("cvss_score")
        if isinstance(cvss, (int, float)) and (row["cvss_score"] is None or cvss > row["cvss_score"]):
            row["cvss_score"] = cvss
        scope = f.get("dependency_scope")
        if isinstance(scope, str) and scope and (row["dependency_scope"] is None or scope > row["dependency_scope"]):
            row["dependency_scope"] = scope
    for row in rows.values():
        row["scanners"].sort()
        if row["severity_score"] is None:
            row["severity_score"] = 0
    return list(rows.values())


def _base_match(scan_ids: list[str], search: str | None, severity: str | None) -> dict[str, Any]:
    match: dict[str, Any] = {"scan_id": {"$in": scan_ids}}
    if search:
        regex = contains_regex(search)
        match["$or"] = [{"vulnerability_id": regex}, {"package_name": regex}, {"title": regex}]
    if severity:
        match["severity_score"] = severity_score(severity)
    return match


def page_pipeline(
    scan_ids: list[str],
    *,
    search: str | None = None,
    severity: str | None = None,
    sort_by: str = "cvss_score",
    sort_order: str = "desc",
    limit: int = 50,
    offset: int = 0,
) -> list[dict[str, Any]]:
    """Step 1: group only what sorting needs, count the groups and cut the page."""
    return [
        {"$match": _base_match(scan_ids, search, severity)},
        {"$group": {
            "_id": {key: f"${key}" for key in KEY_FIELDS},
            "cvss_score": {"$max": "$cvss_score"},
            "severity_score": {"$max": "$severity_score"},
            "fix_version": {"$first": "$fix_version"},
            # One row per target and key: the row count is the target count.
            "target_count": {"$sum": 1},
        }},
        {"$sort": consolidated_sort(sort_by, sort_order)},
        {"$facet": {
            "total": [{"$count": "count"}],
            "keys": [{"$skip": offset}, {"$limit": limit}, {"$project": {"_id": 1}}],
        }},
    ]


def detail_pipeline(scan_ids: list[str], keys: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Step 2: the full groups of one page's keys."""
    return [
        {"$match": {"$or": keys, "scan_id": {"$in": scan_ids}}},
        {"$group": {
            "_id": {key: f"${key}" for key in KEY_FIELDS},
            "severity_score": {"$max": "$severity_score"},
            "fix_version": {"$first": "$fix_version"},
            "fix_state": {"$first": "$fix_state"},
            "title": {"$first": "$title"},
            "scanner_lists": {"$push": "$scanners"},
            "targets": {"$addToSet": {"target_id": "$target_id", "scan_id": "$scan_id"}},
            "cvss_score": {"$max": "$cvss_score"},
            "dependency_scope": {"$max": "$dependency_scope"},
            "package_type": {"$first": "$package_type"},
            "package_path": {"$first": "$package_path"},
        }},
    ]


def map_consolidated_item(item: dict[str, Any]) -> dict[str, Any]:
    scanners: set[str] = set(item.get("scanners") or [])
    for group in item.get("scanner_lists") or []:
        scanners.update(group or [])
    score = item.get("severity_score")
    severity = SEVERITY_ORDER[score] if isinstance(score, int) and 0 <= score < len(SEVERITY_ORDER) else item.get("severity")
    return {
        "vulnerability_id": item["_id"]["vulnerability_id"],
        "package_name": item["_id"]["package_name"],
        "package_version": item["_id"]["package_version"],
        "severity": severity,
        "fix_version": item.get("fix_version"),
        "fix_state": item.get("fix_state") or "unknown",
        "title": item.get("title"),
        "scanners": sorted(scanners),
        "targets": item.get("targets", []),
        "cvss_score": item.get("cvss_score"),
        "urls": item.get("urls") or [],
        "package_type": item.get("package_type"),
        "package_path": item.get("package_path"),
        "dependency_scope": item.get("dependency_scope"),
    }


class ScanFindingRollupRepository:
    def __init__(self, collection: AsyncIOMotorCollection) -> None:
        self.collection = collection

    @classmethod
    async def create(cls) -> "ScanFindingRollupRepository":
        database = await get_database()
        collection = database[settings.mongo_scan_findings_current_collection]
        await collection.create_index("scan_id")
        await collection.create_index("target_id")
        # The page's detail step looks its keys up.
        await collection.create_index([(key, 1) for key in KEY_FIELDS])
        return cls(collection)

    async def replace_target(self, target_id: str, rows: list[dict[str, Any]]) -> None:
        """The target's rows become ``rows`` (those of its latest completed scan)."""
        await self.collection.delete_many({"target_id": target_id})
        for start in range(0, len(rows), 1000):
            await self.collection.insert_many(rows[start:start + 1000], ordered=False)

    async def delete_by_scan(self, scan_id: str) -> None:
        try:
            await self.collection.delete_many({"scan_id": scan_id})
        except PyMongoError as exc:
            log.warning("scan_finding_rollup.delete_by_scan_failed", scan_id=scan_id, error=str(exc))

    async def delete_by_target(self, target_id: str) -> None:
        try:
            await self.collection.delete_many({"target_id": target_id})
        except PyMongoError as exc:
            log.warning("scan_finding_rollup.delete_by_target_failed", target_id=target_id, error=str(exc))

    async def list_consolidated(
        self, scan_ids: list[str], **kwargs: Any,
    ) -> tuple[int, list[dict[str, Any]]]:
        """One page of the consolidated list: sort keys first, full groups for the page only."""
        if not scan_ids:
            return 0, []
        result = await self.collection.aggregate(page_pipeline(scan_ids, **kwargs), allowDiskUse=True).to_list(1)
        if not result:
            return 0, []
        total = result[0]["total"][0]["count"] if result[0]["total"] else 0
        keys = [doc["_id"] for doc in result[0]["keys"]]
        if not keys:
            return total, []
        groups = await self.collection.aggregate(detail_pipeline(scan_ids, keys)).to_list(None)
        by_key = {tuple(g["_id"].get(k) for k in KEY_FIELDS): g for g in groups}
        items = []
        for key in keys:
            group = by_key.get(tuple(key.get(k) for k in KEY_FIELDS))
            if group is not None:
                items.append(map_consolidated_item(group))
        return total, items

    async def count_consolidated(self, scan_ids: list[str]) -> int:
        if not scan_ids:
            return 0
        pipeline: list[dict[str, Any]] = [
            {"$match": {"scan_id": {"$in": scan_ids}}},
            {"$group": {"_id": {
                "vulnerability_id": "$vulnerability_id",
                "package_name": "$package_name",
                "package_version": "$package_version",
            }}},
            {"$count": "total"},
        ]
        result = await self.collection.aggregate(pipeline, allowDiskUse=True).to_list(1)
        return result[0]["total"] if result else 0

    async def vulnerability_scan_pairs(self, scan_ids: list[str]) -> list[tuple[str, str]]:
        """``(vulnerability_id, scan_id)`` of every row: the coverage map's input."""
        pairs: list[tuple[str, str]] = []
        cursor = self.collection.find(
            {"scan_id": {"$in": scan_ids}, "vulnerability_id": {"$ne": None}},
            {"_id": 0, "vulnerability_id": 1, "scan_id": 1},
        )
        async for row in cursor:
            vid, sid = row.get("vulnerability_id"), row.get("scan_id")
            if isinstance(vid, str) and vid and isinstance(sid, str):
                pairs.append((vid, sid))
        return pairs
