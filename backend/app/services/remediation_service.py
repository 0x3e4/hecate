"""Fix first: every open vulnerability in your stack with a deadline.

``sync`` (scheduler job ``remediation_sync``) builds the current picture from
the findings rollup of every target's latest scan (dismissed findings and VEX
``not_affected`` / ``fixed`` left out) and from the inventory matches (the
record's versions and CSAF advisories), then writes what changed into
``remediation_items``: new items get their first sighting, items that are gone
are resolved, items that come back start over. Reads never compute anything.
"""
from __future__ import annotations

import asyncio
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from typing import Any

import structlog
from pymongo import ASCENDING, DESCENDING, UpdateOne

from app.core.config import settings
from app.db.mongo import get_database
from app.services.remediation_rules import (
    SCORE_SEVERITY,
    TIERS,
    Observation,
    clean_policy,
    item_key,
    plan_sync,
    state_of,
)

log = structlog.get_logger()

POLICY_KEY = "remediationSlaDays"
_HISTORY_SCANS = 500
_BATCH = 1000
_lock = asyncio.Lock()


def _aware(value: Any) -> datetime | None:
    if not isinstance(value, datetime):
        return None
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def _groups(*values: Any) -> tuple[str, ...]:
    out: list[str] = []
    for value in values:
        text = str(value or "").strip().strip("/")
        if text and text not in out:
            out.append(text)
    return tuple(out)


def _group_paths(group: Any) -> list[str]:
    """"prod/dmz/web" -> ["prod", "prod/dmz", "prod/dmz/web"]."""
    parts = [p.strip() for p in str(group or "").split("/") if p.strip()]
    return ["/".join(parts[: i + 1]) for i in range(len(parts))]


def _first_spelling(values: set[str]) -> list[str]:
    """Sorted, one spelling per name (case ignored)."""
    seen: dict[str, str] = {}
    for value in sorted(values):
        seen.setdefault(value.casefold(), value)
    return sorted(seen.values(), key=str.casefold)


def _parse_date(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return _aware(value)
    if isinstance(value, str) and value:
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC, hour=12)
    return None


async def get_policy() -> dict[str, Any]:
    try:
        from app.repositories.app_settings_repository import AppSettingsRepository

        document = await (await AppSettingsRepository.create()).get()
        return clean_policy((document or {}).get(POLICY_KEY))
    except Exception:  # noqa: BLE001 - the defaults hold
        log.warning("remediation.policy_read_failed", exc_info=True)
        return clean_policy(None)


async def set_policy(value: dict[str, Any]) -> dict[str, Any]:
    from app.repositories.app_settings_repository import AppSettingsRepository

    policy = clean_policy(value)
    await (await AppSettingsRepository.create()).set_value(POLICY_KEY, policy)
    return policy


class RemediationService:
    def __init__(self, collection: Any = None) -> None:
        self._collection = collection
        self.last_sync: dict[str, Any] = {}

    async def collection(self) -> Any:
        if self._collection is None:
            database = await get_database()
            collection = database[settings.mongo_remediation_items_collection]
            await collection.create_index([("status", ASCENDING), ("due_at", ASCENDING)])
            await collection.create_index([("first_seen_at", DESCENDING)])
            await collection.create_index([("resolved_at", DESCENDING)])
            await collection.create_index([("where_id", ASCENDING)])
            self._collection = collection
        return self._collection

    # -- sync ----------------------------------------------------------------

    async def sync(self) -> dict[str, Any]:
        async with _lock:
            started = datetime.now(UTC)
            database = await get_database()
            policy = await get_policy()
            scan_obs, scan_first = await self._scan_observations(database)
            inv_obs, inv_first = await self._inventory_observations(database)
            observed = scan_obs + inv_obs
            first_seen = {**scan_first, **inv_first}
            collection = await self.collection()
            stored = {
                doc["_id"]: doc
                async for doc in collection.find({}, {"status": 1, "first_seen_at": 1, "severity": 1, "cvss": 1,
                                                       "epss": 1, "kev": 1, "internet": 1, "title": 1,
                                                       "fix_version": 1, "where_name": 1, "group": 1, "detail": 1,
                                                       "tier": 1, "due_at": 1, "rule_id": 1, "rule_name": 1})
            }
            new_keys = [o.key for o in observed if o.key not in stored]
            first_seen.update(await self._history_first_seen(database, [o for o in scan_obs if o.key in set(new_keys)]))
            now = datetime.now(UTC)
            writes, resolve = plan_sync(stored, observed, first_seen, policy, now)
            ops: list[Any] = [UpdateOne({"_id": doc["_id"]}, {"$set": doc}, upsert=True) for doc in writes]
            ops += [UpdateOne({"_id": key, "status": "open"},
                              {"$set": {"status": "resolved", "resolved_at": now, "last_change_at": now}})
                    for key in resolve]
            for start in range(0, len(ops), _BATCH):
                await collection.bulk_write(ops[start:start + _BATCH], ordered=False)
            self.last_sync = {
                "at": now, "open": len({o.key for o in observed}), "written": len(writes), "resolved": len(resolve),
                "seconds": round((now - started).total_seconds(), 1),
            }
            log.info("remediation.synced", **{k: v for k, v in self.last_sync.items() if k != "at"})
            return self.last_sync

    async def _signals(self, database: Any, vuln_ids: set[str]) -> dict[str, dict[str, Any]]:
        """KEV (CISA or VulnCheck), EPSS, severity and title per vulnerability id."""
        ids = sorted(vuln_ids)
        out: dict[str, dict[str, Any]] = {}
        vulns = database[settings.mongo_vulnerabilities_collection]
        signals = database[settings.mongo_exploit_signals_collection]
        for start in range(0, len(ids), _BATCH):
            chunk = ids[start:start + _BATCH]
            cursor = vulns.find({"_id": {"$in": chunk}}, {"exploitation.dateAdded": 1, "epss_score": 1, "cvss.severity": 1,
                                                         "title": 1, "published": 1}).max_time_ms(20000)
            async for doc in cursor:
                exploitation = doc.get("exploitation") if isinstance(doc.get("exploitation"), dict) else {}
                cvss = doc.get("cvss") if isinstance(doc.get("cvss"), dict) else {}
                out[doc["_id"]] = {
                    "kev_date": _parse_date(exploitation.get("dateAdded")),
                    "epss": doc.get("epss_score"),
                    "severity": str(cvss.get("severity") or "").lower() or None,
                    "title": doc.get("title"),
                    "published": _aware(doc.get("published")),
                }
            async for doc in signals.find({"_id": {"$in": chunk}}, {"vulncheck_kev": 1}).max_time_ms(10000):
                vc = doc.get("vulncheck_kev")
                if isinstance(vc, dict):
                    entry = out.setdefault(doc["_id"], {})
                    date = _parse_date(vc.get("date_added"))
                    if not entry.get("kev_date") or (date and date < entry["kev_date"]):
                        entry["kev_date"] = date or entry.get("kev_date") or datetime.now(UTC)
        return out

    async def _scan_observations(self, database: Any) -> tuple[list[Observation], dict[str, datetime]]:
        from app.repositories.scan_repository import ScanRepository

        scan_ids = await (await ScanRepository.create()).get_latest_completed_scan_ids()
        if not scan_ids:
            return [], {}
        findings = database[settings.mongo_scan_findings_collection]
        excluded: set[tuple[Any, ...]] = set()
        cursor = findings.find(
            {"scan_id": {"$in": scan_ids}, "$or": [{"dismissed": True}, {"vex_status": {"$in": ["not_affected", "fixed"]}}]},
            {"scan_id": 1, "vulnerability_id": 1, "package_name": 1, "package_version": 1},
        ).max_time_ms(60000)
        async for doc in cursor:
            excluded.add((doc.get("scan_id"), doc.get("vulnerability_id"), doc.get("package_name"), doc.get("package_version")))
        rows = [
            row async for row in database[settings.mongo_scan_findings_current_collection].find(
                {"scan_id": {"$in": scan_ids}, "severity_score": {"$ne": 1}},
                {"target_id": 1, "scan_id": 1, "vulnerability_id": 1, "package_name": 1, "package_version": 1,
                 "severity_score": 1, "cvss_score": 1, "title": 1, "fix_version": 1},
            ).max_time_ms(120000)
        ]
        rows = [r for r in rows if r.get("vulnerability_id")
                and (r.get("scan_id"), r.get("vulnerability_id"), r.get("package_name"), r.get("package_version")) not in excluded]
        target_ids = sorted({str(r.get("target_id")) for r in rows})
        targets = {
            doc["_id"]: doc async for doc in database[settings.mongo_scan_targets_collection].find(
                {"_id": {"$in": target_ids}}, {"name": 1, "exposure": 1, "group": 1}
            )
        }
        systems = {
            doc["target_id"]: doc async for doc in database[settings.mongo_inventory_systems_collection].find(
                {"target_id": {"$in": target_ids}}, {"target_id": 1, "groups": 1, "environment": 1, "exposure": 1}
            )
        } if target_ids else {}
        signals = await self._signals(database, {str(r["vulnerability_id"]).upper() for r in rows})
        observed: list[Observation] = []
        for row in rows:
            vuln_id = str(row["vulnerability_id"]).upper()
            target = targets.get(row.get("target_id"), {})
            system = systems.get(row.get("target_id"), {})
            exposure = target.get("exposure") or system.get("exposure")
            sig = signals.get(vuln_id, {})
            malicious = vuln_id.startswith("MAL-")
            severity = SCORE_SEVERITY.get(int(row.get("severity_score") or 0)) or sig.get("severity")
            observed.append(Observation(
                key=item_key("scan", str(row.get("target_id")), vuln_id, str(row.get("package_name") or ""),
                             str(row.get("package_version") or "")),
                source="scan",
                where_id=str(row.get("target_id")),
                where_name=str(target.get("name") or row.get("target_id")),
                vuln_id=vuln_id,
                package=str(row.get("package_name") or ""),
                version=str(row.get("package_version") or ""),
                severity=severity,
                cvss=row.get("cvss_score"),
                epss=sig.get("epss"),
                # A malicious package that is installed is worse than a KEV listing.
                kev=malicious or bool(sig.get("kev_date")),
                kev_date=sig.get("kev_date"),
                internet=exposure == "internet",
                title=row.get("title") or sig.get("title"),
                fix_version=row.get("fix_version"),
                group=target.get("group"),
                groups=_groups(target.get("group"), *(system.get("groups") or [])),
                environment=system.get("environment") or None,
                exposure=exposure if exposure in ("internet", "internal") else None,
            ))
        return observed, {}

    async def _history_first_seen(self, database: Any, new: list[Observation]) -> dict[str, datetime]:
        """For new scan items: the first completed scan of the target that already had them."""
        by_target: dict[str, list[Observation]] = defaultdict(list)
        for obs in new:
            by_target[obs.where_id].append(obs)
        scans = database[settings.mongo_scans_collection]
        findings = database[settings.mongo_scan_findings_collection]
        first: dict[str, datetime] = {}
        for target_id, items in by_target.items():
            try:
                history = [
                    doc async for doc in scans.find(
                        {"target_id": target_id, "status": "completed"}, {"created_at": 1}
                    ).sort("created_at", DESCENDING).limit(_HISTORY_SCANS)
                ]
                if len(history) < 2:
                    continue
                created = {doc["_id"]: _aware(doc.get("created_at")) for doc in history}
                wanted = {(o.vuln_id, o.package, o.version): o.key for o in items}
                vuln_ids = sorted({o.vuln_id for o in items})
                for start in range(0, len(vuln_ids), _BATCH):
                    cursor = findings.find(
                        {"scan_id": {"$in": list(created)}, "vulnerability_id": {"$in": vuln_ids[start:start + _BATCH]}},
                        {"scan_id": 1, "vulnerability_id": 1, "package_name": 1, "package_version": 1},
                    ).max_time_ms(30000)
                    async for doc in cursor:
                        key = wanted.get((str(doc.get("vulnerability_id") or "").upper(), str(doc.get("package_name") or ""),
                                          str(doc.get("package_version") or "")))
                        when = created.get(doc.get("scan_id"))
                        if key and when and (key not in first or when < first[key]):
                            first[key] = when
            except Exception:  # noqa: BLE001 - without history the item starts now
                log.warning("remediation.history_failed", target=target_id, exc_info=True)
        return first

    async def _inventory_observations(self, database: Any) -> tuple[list[Observation], dict[str, datetime]]:
        from app.services.inventory_service import get_inventory_service

        service = await get_inventory_service()
        items = await service.list_all_cached()
        if not items:
            return [], {}
        system_ids = sorted({sid for item in items for sid in item.get("system_ids") or []})
        systems = {
            doc["_id"]: doc async for doc in database[settings.mongo_inventory_systems_collection].find(
                {"_id": {"$in": system_ids}, "retired_at": None}, {"groups": 1, "environment": 1, "exposure": 1}
            )
        } if system_ids else {}
        observed: list[Observation] = []
        first: dict[str, datetime] = {}
        per_item: list[tuple[dict[str, Any], list[Any]]] = []
        for item in items:
            try:
                per_item.append((item, await service.vulns_affecting_item(str(item["_id"]), limit=1000)))
            except Exception:  # noqa: BLE001
                log.warning("remediation.inventory_item_failed", item=str(item.get("_id")), exc_info=True)
        signals = await self._signals(database, {v.vuln_id.upper() for _, vulns in per_item for v in vulns})
        for item, vulns in per_item:
            linked = [systems[sid] for sid in item.get("system_ids") or [] if sid in systems]
            exposures = {doc.get("exposure") for doc in linked}
            internet = "internet" in exposures
            exposure = "internet" if internet else "internal" if "internal" in exposures else None
            groups = _groups(*(g for doc in linked for g in doc.get("groups") or []))
            environment = item.get("environment") or next((d.get("environment") for d in linked if d.get("environment")), None)
            created = _aware(item.get("created_at"))
            for vuln in vulns:
                vuln_id = vuln.vuln_id.upper()
                sig = signals.get(vuln_id, {})
                key = item_key("inventory", str(item["_id"]), vuln_id)
                detail = None
                fix = None
                if vuln.csaf:
                    ref = vuln.csaf[0]
                    detail = f"{ref.publisher}: {ref.tracking_id}"
                    fix = ref.fix[:200] or None
                observed.append(Observation(
                    key=key,
                    source="inventory",
                    where_id=str(item["_id"]),
                    where_name=str(item.get("name") or item.get("product_name") or ""),
                    vuln_id=vuln_id,
                    package=str(item.get("product_name") or item.get("product_slug") or ""),
                    version=str(item.get("version") or ""),
                    severity=(vuln.severity or sig.get("severity") or "").lower() or None,
                    cvss=vuln.cvss_score,
                    epss=vuln.epss_score if vuln.epss_score is not None else sig.get("epss"),
                    kev=bool(sig.get("kev_date")),
                    kev_date=sig.get("kev_date"),
                    internet=internet,
                    title=vuln.title or sig.get("title"),
                    fix_version=fix,
                    group=groups[0] if groups else item.get("environment"),
                    detail=detail,
                    groups=groups,
                    environment=environment,
                    exposure=exposure,
                ))
                # The match began when both the item and the record existed.
                candidates = [d for d in (created, _aware(vuln.published)) if d]
                if candidates:
                    first[key] = max(candidates)
        return observed, first

    # -- reads ---------------------------------------------------------------

    async def list_items(
        self,
        *,
        state: str = "open",
        source: str | None = None,
        tier: str | None = None,
        search: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[int, list[dict[str, Any]], dict[str, int]]:
        collection = await self.collection()
        now = datetime.now(UTC)
        query: dict[str, Any] = {}
        if state == "resolved":
            query["status"] = "resolved"
            query["resolved_at"] = {"$gte": now - timedelta(days=90)}
        else:
            query["status"] = "open"
            if state == "overdue":
                query["due_at"] = {"$lt": now}
            elif state == "due_soon":
                query["due_at"] = {"$gte": now, "$lte": now + timedelta(days=7)}
        if source in ("scan", "inventory"):
            query["source"] = source
        if tier in TIERS:
            query["tier"] = tier
        if search:
            import re

            pattern = {"$regex": re.escape(search.strip()[:100]), "$options": "i"}
            query["$or"] = [{"vuln_id": pattern}, {"package": pattern}, {"where_name": pattern}, {"title": pattern}]
        total = await collection.count_documents(query)
        sort = [("resolved_at", DESCENDING)] if state == "resolved" else [("due_at", ASCENDING), ("cvss", DESCENDING)]
        docs = [doc async for doc in collection.find(query).sort(sort).skip(offset).limit(limit).max_time_ms(15000)]
        for doc in docs:
            doc["state"] = state_of(doc, now)
        return total, docs, await self.stats()

    async def policy_context(self) -> dict[str, Any]:
        """What the deadline editor offers: open items per rule (as last synced), known groups and environments.

        Groups come with their parent paths, since a rule pattern matches a group
        and everything below it. Every part fails soft.
        """
        rule_items: dict[str, int] = {}
        default_items = 0
        try:
            cursor = (await self.collection()).find({"status": "open"}, {"rule_id": 1}).max_time_ms(10000)
            async for doc in cursor:
                if doc.get("rule_id"):
                    rule_items[doc["rule_id"]] = rule_items.get(doc["rule_id"], 0) + 1
                else:
                    default_items += 1
        except Exception:  # noqa: BLE001
            log.warning("remediation.context_counts_failed", exc_info=True)
        groups: set[str] = set()
        environments: set[str] = set()
        try:
            database = await get_database()
            async for doc in database[settings.mongo_scan_targets_collection].find(
                {"group": {"$nin": [None, ""]}, "retired_at": None}, {"group": 1}
            ).max_time_ms(5000):
                groups.update(_group_paths(doc.get("group")))
            async for doc in database[settings.mongo_inventory_systems_collection].find(
                {"retired_at": None}, {"groups": 1, "environment": 1}
            ).max_time_ms(5000):
                for group in doc.get("groups") or []:
                    groups.update(_group_paths(group))
                if doc.get("environment"):
                    environments.add(str(doc["environment"]).strip())
            async for doc in database[settings.mongo_environment_inventory_collection].find(
                {"environment": {"$nin": [None, ""]}}, {"environment": 1}
            ).max_time_ms(5000):
                environments.add(str(doc["environment"]).strip())
        except Exception:  # noqa: BLE001
            log.warning("remediation.context_names_failed", exc_info=True)
        return {
            "rule_items": rule_items,
            "default_items": default_items,
            "groups": _first_spelling(groups)[:300],
            "environments": _first_spelling(environments - {""})[:100],
        }

    async def stats(self) -> dict[str, int]:
        collection = await self.collection()
        now = datetime.now(UTC)
        return {
            "open": await collection.count_documents({"status": "open"}),
            "overdue": await collection.count_documents({"status": "open", "due_at": {"$lt": now}}),
            "dueSoon": await collection.count_documents({"status": "open", "due_at": {"$gte": now, "$lte": now + timedelta(days=7)}}),
            "resolved30d": await collection.count_documents({"status": "resolved", "resolved_at": {"$gte": now - timedelta(days=30)}}),
        }

    async def new_since(self, since: datetime, limit: int = 10) -> list[dict[str, Any]]:
        collection = await self.collection()
        cursor = collection.find({"status": "open", "first_seen_at": {"$gte": since}}).sort(
            [("due_at", ASCENDING)]).limit(limit)
        return [doc async for doc in cursor]

    async def overdue(self, limit: int = 10) -> list[dict[str, Any]]:
        collection = await self.collection()
        cursor = collection.find({"status": "open", "due_at": {"$lt": datetime.now(UTC)}}).sort(
            [("due_at", ASCENDING)]).limit(limit)
        return [doc async for doc in cursor]

    async def count_new_since(self, since: datetime) -> int:
        return await (await self.collection()).count_documents({"status": "open", "first_seen_at": {"$gte": since}})

    async def count_resolved_since(self, since: datetime) -> int:
        return await (await self.collection()).count_documents({"status": "resolved", "resolved_at": {"$gte": since}})


_service: RemediationService | None = None


def get_remediation_service() -> RemediationService:
    global _service
    if _service is None:
        _service = RemediationService()
    return _service
