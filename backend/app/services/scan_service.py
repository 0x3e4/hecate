from __future__ import annotations

import asyncio
import hashlib
import os
import re
import time
from collections import OrderedDict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, NamedTuple
from urllib.parse import unquote, urlparse

import httpx
import structlog
from bson import ObjectId
from pymongo.errors import PyMongoError

from app.core.config import settings
from app.models.scan import (
    ScanDocument,
    ScanFindingDocument,
    ScanSbomComponentDocument,
    ScanSummary,
    ScanTargetDocument,
)
from app.repositories.ingestion_log_repository import IngestionLogRepository
from app.repositories.scan_finding_repository import ScanFindingRepository
from app.repositories.scan_finding_rollup_repository import (
    FINDING_PROJECTION,
    NON_VULN_TYPES,
    ROLLUP_VERSION,
    ScanFindingRollupRepository,
    rollup_rows,
)
from app.repositories.scan_layer_repository import ScanLayerRepository
from app.repositories.scan_repository import ScanRepository
from app.repositories.scan_sbom_repository import ScanSbomRepository
from app.repositories.scan_target_repository import ScanTargetRepository
from app.services.audit_service import AuditService
from app.services.http.scanner import scanner_client
from app.services.dependency_scope import purl_type
from app.services.notification_service import get_notification_service
from app.services.scan_parser import (
    parse_cyclonedx_sbom,
    parse_dockle_json,
    parse_dive_json,
    parse_govulncheck_json,
    parse_grype_json,
    parse_hecate_json,
    parse_osv_json,
    parse_sarif,
    parse_semgrep_json,
    parse_trivy_json,
    parse_trufflehog_json,
)
from app.schemas.scan import VALID_SCANNERS, normalize_scanners
from app.services.scan_checks import check_expires_at, is_check_target, new_check_target_id, not_check_target
from app.services.scan_target_validation import validate_scan_target

log = structlog.get_logger()

# Distribution packages: their versions carry the distribution's backports, so an
# imported SBOM leaves them to a distro-aware scanner when one answered.
_OS_PURL_TYPES = frozenset({"deb", "rpm", "apk", "alpm"})

def drop_os_package_matches(findings: list[Any], components: list[Any]) -> list[Any]:
    """Hecate's own matches without those for distribution packages (deb, rpm, apk, alpm).

    A Debian / RHEL / Alpine package carries the distribution's version
    (``nginx 1.22.1-9+deb12u2``); matched by name against upstream ranges it
    reports what the distribution already fixed by backport. Used only when a
    distro-aware scanner answered for the same SBOM.
    """
    os_packages = {
        (getattr(c, "name", None), getattr(c, "version", None))
        for c in components
        if purl_type(getattr(c, "purl", None)) in _OS_PURL_TYPES
    }
    return [f for f in findings if (f.package_name, f.package_version) not in os_packages]


# Module-level dict to track running scan tasks across ScanService instances
_running_scan_tasks: dict[str, asyncio.Task] = {}
# Why a tracked scan task was cancelled, written to the scan's error field.
_cancel_reasons: dict[str, str] = {}

# A scan without a task this long after it was created has lost its task.
STALE_SCAN_GRACE_SECONDS = 120
_RESOURCE_WAIT_SECONDS = 600
_RUNTIME_SLACK_SECONDS = 600
RESTART_CANCEL_REASON = "Cancelled: Hecate restarted while the scan was queued or running."
ORPHAN_CANCEL_REASON = "Cancelled: the scan was no longer running in Hecate."


def _as_utc(value: Any, fallback: datetime) -> datetime:
    if not isinstance(value, datetime):
        return fallback
    return value if value.tzinfo else value.replace(tzinfo=UTC)

# Module-level set to hold strong references to background target-cleanup tasks
# (asyncio.create_task's return value must be referenced somewhere to avoid GC).
_target_cleanup_tasks: set[asyncio.Task[Any]] = set()
# Same for the release-age / publisher lookups that follow a scan.
_release_info_tasks: set[asyncio.Task[Any]] = set()

# Lazy-initialised semaphore to limit concurrent scans
_scan_semaphore: asyncio.Semaphore | None = None


def _get_scan_semaphore() -> asyncio.Semaphore:
    global _scan_semaphore
    if _scan_semaphore is None:
        _scan_semaphore = asyncio.Semaphore(settings.sca_max_concurrent_scans)
    return _scan_semaphore


# Dashboard / advisories SCA coverage: findings by CVE id plus a version-checkable
# SBOM index of the latest completed scan per target. Module-level because a
# ScanService is built per request; see ScanService._load_coverage_state.
COVERAGE_CACHE_SECONDS = 300
# One scan's SBOM rarely ships more than a handful of versions of a package; an
# imported SBOM with thousands made every suggest / dashboard request walk them
# all on the event loop. Versions past this per (package slug, scan) are left
# out of the index (a missed chip, logged), and one sbom_version_hits call stops
# after its time budget.
COVERAGE_MAX_VERSIONS_PER_SLUG_SCAN = 64
# Local DB matching of packages without a scanner CVE (SBOM import, fallback):
# product slugs per indexed $in query, documents read per query, server time.
_LOCAL_MATCH_SLUG_BATCH = 500
_LOCAL_MATCH_MAX_DOCS = 5000
_LOCAL_MATCH_TIMEOUT_MS = 10_000
_LOCAL_MATCH_PROJECTION = {
    "impactedProducts": 1,
    "impacted_products": 1,
    "cpe_configurations": 1,
    "published": 1,
}
SBOM_HITS_BUDGET_SECONDS = 1.0
# sbom_vulnerability_ids (the stack filter): server time per slug batch; no
# document cap, since a capped batch would silently drop stack members.
_STACK_SBOM_TIMEOUT_MS = 30_000
_EPOCH = datetime.min.replace(tzinfo=UTC)


class IndexedComponent(NamedTuple):
    name: str
    version: str
    # allowed_vendor_slugs() of the component: None = any vendor (binary / generic),
    # ExcludedVendors = any but a bare language registry (distribution packages).
    allowed: frozenset[str] | None
    scan_id: str


@dataclass
class CoverageState:
    cve_scan: dict[str, str] = field(default_factory=dict)
    scan_targets: dict[str, str] = field(default_factory=dict)
    created: dict[str, datetime] = field(default_factory=dict)
    sbom_by_slug: dict[str, list[IndexedComponent]] = field(default_factory=dict)

    def newer(self, existing: str | None, candidate: str) -> str:
        """The more recently created of two scans."""
        if existing is None:
            return candidate
        if self.created.get(candidate, _EPOCH) > self.created.get(existing, _EPOCH):
            return candidate
        return existing


_coverage_state: CoverageState | None = None
_coverage_state_at: float = 0.0
_coverage_lock = asyncio.Lock()


def invalidate_coverage_state() -> None:
    """Drop the cached coverage maps, e.g. after targets were retired or brought back."""
    global _coverage_state, _coverage_state_at
    _coverage_state, _coverage_state_at = None, 0.0


# The findings rollup (scan_finding_rollup_repository.py). Its generation counts
# every change of the "current" findings in this process; the consolidated
# list and the badge counts cache their answers per (generation, latest scan
# ids, parameters), so a page that is opened again costs nothing until a scan
# completes, a target is retired or a scan is deleted.
CONSOLIDATED_CACHE_SECONDS = 300
CONSOLIDATED_CACHE_ENTRIES = 64
# Latest scans without rollup rows that one read fills in before answering;
# past that a background backfill runs and the read takes the old path.
ROLLUP_LAZY_LIMIT = 25
_rollup_generation = 0
_rollup_locks: dict[str, asyncio.Lock] = {}
_rollup_backfill_task: asyncio.Task[Any] | None = None
_consolidated_cache: OrderedDict[tuple[Any, ...], tuple[float, Any]] = OrderedDict()


def invalidate_consolidated_cache() -> None:
    """Findings of a latest scan changed outside a scan run (the MAL-* watcher)."""
    _bump_rollup_generation()


def _bump_rollup_generation() -> None:
    global _rollup_generation
    _rollup_generation += 1
    _consolidated_cache.clear()


def _cache_key(scan_ids: list[str], *parts: Any) -> tuple[Any, ...]:
    digest = hashlib.sha256("\n".join(sorted(scan_ids)).encode()).hexdigest()
    return (_rollup_generation, digest, *parts)


def _cache_get(key: tuple[Any, ...]) -> Any:
    hit = _consolidated_cache.get(key)
    if hit is None:
        return None
    at, value = hit
    if time.monotonic() - at > CONSOLIDATED_CACHE_SECONDS:
        _consolidated_cache.pop(key, None)
        return None
    _consolidated_cache.move_to_end(key)
    return value


def _cache_put(key: tuple[Any, ...], value: Any) -> None:
    _consolidated_cache[key] = (time.monotonic(), value)
    _consolidated_cache.move_to_end(key)
    while len(_consolidated_cache) > CONSOLIDATED_CACHE_ENTRIES:
        _consolidated_cache.popitem(last=False)


# Target ids are URLs stored verbatim as the Mongo _id, so a pasted detail-page
# URL can arrive percent-decoded one level deeper than the stored value (e.g.
# stored "https://host/ANK%C3%96/repo" arriving as "https://host/ANKÖ/repo"),
# scheme-less, or with a trailing slash. resolve_target_id() normalizes both
# sides for comparison. ":/+" tolerates reverse proxies that merge "//" → "/".
_TARGET_SCHEME_RE = re.compile(r"^https?:/+", re.IGNORECASE)


def _unquote_to_fixed_point(value: str, max_rounds: int = 3) -> str:
    """Percent-decode until stable (invalid %-sequences pass through unchanged)."""
    for _ in range(max_rounds):
        decoded = unquote(value)
        if decoded == value:
            break
        value = decoded
    return value


def _normalize_target_id(value: str, *, strip_scheme: bool) -> str:
    normalized = _unquote_to_fixed_point(value.strip())
    if strip_scheme:
        normalized = _TARGET_SCHEME_RE.sub("", normalized)
    return normalized.rstrip("/")


def advisory_fixed_versions(
    entries: list[dict[str, Any]], package_name: str, *, cap: int = 10
) -> list[str]:
    """Collect advisory unaffected/patched versions for a package.

    Given a vulnerability document's ``impactedProducts`` entries, return the
    union of ``unaffectedVersions`` + ``patchedVersions`` (both camelCase and
    snake_case keys) for the entry whose product slug matches ``package_name``;
    falls back to the union over all entries when no product name matches (same
    CVE anyway). Pure function — used by the read-time findings enrichment.
    """
    from app.utils.strings import slugify

    pkg_slug = slugify(package_name) if package_name else ""
    matched: list[dict[str, Any]] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        product = entry.get("product") or {}
        prod_slug = product.get("slug") if isinstance(product, dict) else None
        prod_name = product.get("name") if isinstance(product, dict) else None
        cand_slugs = {slugify(str(v)) for v in (prod_slug, prod_name) if v}
        if pkg_slug and pkg_slug in cand_slugs:
            matched.append(entry)
    source = matched or entries
    seen: set[str] = set()
    fixed: list[str] = []
    for entry in source:
        if not isinstance(entry, dict):
            continue
        for key in ("unaffectedVersions", "unaffected_versions", "patchedVersions", "patched_versions"):
            for ver in entry.get(key, []) or []:
                norm = str(ver).strip()
                if norm and norm not in seen:
                    seen.add(norm)
                    fixed.append(norm)
    return fixed[:cap]


# Max consecutive scan-pairs get_target_sbom_diff() walks back through looking
# for the most recent pair whose SBOM actually differs, before giving up and
# falling back to the true latest/previous pair (see that method).
SBOM_DIFF_LOOKBACK_LIMIT = 20


def _index_sbom_rows(rows: list[dict[str, Any]]) -> tuple[dict[str, set[str]], set[tuple[str, str]]]:
    """name -> set(versions) for a scan's SBOM rows, plus the full (name, version) pair set."""
    by_name: dict[str, set[str]] = {}
    pairs: set[tuple[str, str]] = set()
    for row in rows:
        name = row.get("name") or ""
        version = row.get("version") or ""
        if not name:
            continue
        by_name.setdefault(name, set()).add(version)
        pairs.add((name, version))
    return by_name, pairs


def _classify_sbom_diff(
    newer_by_name: dict[str, set[str]],
    newer_pairs: set[tuple[str, str]],
    older_by_name: dict[str, set[str]],
    older_pairs: set[tuple[str, str]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Classify the delta from an older scan's SBOM to a newer one.

    Returns (added, updated, removed): added = brand-new name+version pairs,
    updated = a name that existed before under a different version, removed =
    name+version pairs gone with the name absent from the newer scan too.
    """
    added: list[dict[str, Any]] = []
    updated: list[dict[str, Any]] = []
    for name, version in sorted(newer_pairs - older_pairs):
        if name in older_by_name:
            prev_versions = sorted(older_by_name[name])
            updated.append({
                "name": name,
                "version": version,
                "previous_version": ", ".join(prev_versions) if prev_versions else None,
            })
        else:
            added.append({"name": name, "version": version})

    removed: list[dict[str, Any]] = []
    for name, version in sorted(older_pairs - newer_pairs):
        if name not in newer_by_name:
            removed.append({"name": name, "version": version})

    return added, updated, removed


def sbom_import_target_id(target_name: str) -> str:
    """The target an SBOM import lands on when the request names no target id."""
    return f"sbom-import-{target_name.lower().replace(' ', '-')[:60]}"


def detect_sbom_format(sbom_data: dict[str, Any]) -> str | None:
    if sbom_data.get("bomFormat") == "CycloneDX":
        return "cyclonedx-json"
    if sbom_data.get("spdxVersion"):
        return "spdx-json"
    return None


SBOM_FORMATS = ("cyclonedx-json", "spdx-json")


def detect_import_format(data: dict[str, Any]) -> str | None:
    """An SBOM format, or a scanner report format (``scan_report_import``)."""
    from app.services.scan_report_import import detect_report_format

    return detect_sbom_format(data) or detect_report_format(data)


def resolve_sbom_import_target(
    sbom_data: dict[str, Any],
    format: str | None,
    target_name: str | None,
    target_id: str | None,
) -> tuple[str, str]:
    """The ``(name, id)`` an SBOM import writes to.

    Without a name the document names itself, so the write gate has to resolve
    the target through this same function or it authorizes one target while the
    import writes another.
    """
    from app.services.scan_report_import import REPORT_FORMATS, REPORT_SCANNERS, report_target_name

    target_name = target_name if target_name and target_name.strip() else None
    target_id = target_id if target_id and target_id.strip() else None
    if not target_name:
        name: Any = None
        fmt = format or detect_import_format(sbom_data)
        default = "SBOM Import"
        if fmt == "cyclonedx-json":
            meta = sbom_data.get("metadata")
            comp = meta.get("component") if isinstance(meta, dict) else None
            name = comp.get("name") if isinstance(comp, dict) else None
        elif fmt == "spdx-json":
            name = sbom_data.get("name")
        elif fmt in REPORT_FORMATS:
            name = report_target_name(sbom_data, fmt)
            default = f"{REPORT_SCANNERS[fmt]} report"
        target_name = name if isinstance(name, str) and name.strip() else default
    return target_name, target_id or sbom_import_target_id(target_name)



def scans_past_history(scans: list[dict[str, Any]], keep: int) -> list[str]:
    """Ids of one target's finished scans (newest first) that come after its newest ``keep`` completed ones.

    Failed or cancelled scans newer than those stay too, and so does every scan marked as a release.
    """
    completed = 0
    old: list[str] = []
    for scan in scans:
        if completed >= keep and not scan.get("release"):
            old.append(str(scan["_id"]))
        if scan.get("status") == "completed":
            completed += 1
    return old


class ScanService:
    # Tests that build the service without __init__ get no rollup.
    rollup_repo: ScanFindingRollupRepository | None = None

    def __init__(
        self,
        target_repo: ScanTargetRepository,
        scan_repo: ScanRepository,
        finding_repo: ScanFindingRepository,
        sbom_repo: ScanSbomRepository,
        layer_repo: ScanLayerRepository,
        audit_service: AuditService,
        rollup_repo: ScanFindingRollupRepository | None = None,
    ) -> None:
        self.target_repo = target_repo
        # None (tests): no rollup, the consolidated reads take the scan_findings path.
        self.rollup_repo = rollup_repo
        self.scan_repo = scan_repo
        self.finding_repo = finding_repo
        self.sbom_repo = sbom_repo
        self.layer_repo = layer_repo
        self.audit_service = audit_service
        # Last successful /stats response, kept so the live charts can show
        # cached values when the sidecar is briefly too saturated to respond
        # within the per-request timeout.
        self._last_stats: dict[str, Any] | None = None
        self._last_stats_at: float | None = None

    async def backfill_target_scan_state(self) -> int:
        """One-time migration: populate denormalized scan state on all targets."""
        total, targets = await self.target_repo.list_targets(limit=10000)
        count = 0
        for target in targets:
            tid = target.get("target_id")
            if not tid:
                continue
            # Skip already-migrated targets
            if target.get("latest_scan_id") is not None:
                continue
            latest = await self.scan_repo.get_latest_by_target(tid)
            summary = None
            scan_id = None
            if latest:
                summary = await self._get_deduped_summary(latest)
                scan_id = str(latest.get("_id", ""))
            running = await self.scan_repo.get_running_scan_id(tid)
            await self.target_repo.update_scan_state(
                tid,
                latest_summary=summary,
                latest_scan_id=scan_id,
                has_running_scan=running is not None,
                running_scan_id=running[0] if running else None,
                running_scan_status=running[1] if running else None,
            )
            count += 1
        return count

    async def backfill_target_summaries_v4(self) -> int:
        """Re-derive target summaries using CVE-only dedup (summary_version 4)."""
        total, targets = await self.target_repo.list_targets(limit=10000)
        count = 0
        for target in targets:
            tid = target.get("target_id")
            scan_id = target.get("latest_scan_id")
            if not tid or not scan_id:
                continue
            scan = await self.scan_repo.get(scan_id)
            if not scan:
                continue
            # Always get the correct CVE-deduped summary (returns cached if already v4)
            summary = await self._get_deduped_summary(scan)
            # Update target only if its denormalized summary differs
            if summary != target.get("latest_summary"):
                await self.target_repo.update_scan_state(
                    tid,
                    latest_summary=summary,
                    latest_scan_id=scan_id,
                )
                count += 1
        return count

    async def backfill_sbom_component_count_v2(self) -> int:
        """Recompute sbom_component_count as distinct (name, version) for legacy scans.

        Prior to sbom_count_version=2 the value was len(all_components) — raw rows,
        inflated by cross-scanner duplicates. This backfill reconciles it with the
        consolidated aggregation used everywhere on the read path.
        """
        from app.db.mongo import get_database

        db = await get_database()
        cursor = db[settings.mongo_scans_collection].find(
            {
                "status": "completed",
                "$or": [
                    {"sbom_count_version": {"$exists": False}},
                    {"sbom_count_version": {"$lt": 2}},
                ],
            },
            {"_id": 1, "sbom_component_count": 1},
        )
        updated = 0
        async for scan_doc in cursor:
            scan_id = str(scan_doc["_id"])
            try:
                deduped = await self.sbom_repo.count_by_scan_consolidated(scan_id)
                raw = scan_doc.get("sbom_component_count") or 0
                await db[settings.mongo_scans_collection].update_one(
                    {"_id": scan_doc["_id"]},
                    {"$set": {
                        "sbom_component_count": deduped,
                        "sbom_row_count": raw,
                        "sbom_count_version": 2,
                    }},
                )
                updated += 1
            except Exception:
                log.warning(
                    "scan_service.backfill_sbom_count_failed",
                    scan_id=scan_id,
                    exc_info=True,
                )
        return updated

    async def _clear_running_state(self, target_id: str, completed_scan_id: str) -> None:
        """Clear running state on target, or point to another running scan if one exists."""
        try:
            other = await self.scan_repo.get_running_scan_id(target_id)
            if other and other[0] != completed_scan_id:
                await self.target_repo.update_running_state(target_id, True, other[0], other[1])
            else:
                await self.target_repo.update_running_state(target_id, False, None, None)
        except Exception:
            log.warning("scan_service.clear_running_state_failed", target_id=target_id)

    async def submit_scan(
        self,
        target: str,
        target_type: str,
        scanners: list[str] | None = None,
        source: str = "manual",
        commit_sha: str | None = None,
        branch: str | None = None,
        pipeline_url: str | None = None,
        source_archive_base64: str | None = None,
        one_time: bool = False,
    ) -> dict[str, Any]:
        """Submit a scan request. Creates scan record and kicks off background processing.

        Returns immediately with scan_id + status=running so the caller doesn't block.
        """

        if scanners is None:
            scanners = ["trivy", "grype", "syft"]
        # One sidecar call runs per list entry, beside the scan semaphore, so a
        # repeated name would multiply the work of a single scan (and is stored
        # on the target, where auto-scan replays it). Same check as
        # update_target_scanners, plus order-keeping de-duplication.
        scanners = normalize_scanners(scanners)

        if source_archive_base64 and target_type != "source_repo":
            raise ValueError("source archive is only supported for source_repo scans")

        # Reject a target that could inject into the scanner's git/skopeo/trivy
        # argv before it is stored or dispatched. An uploaded archive supplies
        # the working tree itself, so the target is then only a label and is not
        # executed — skip validation in that case.
        if not source_archive_base64:
            validate_scan_target(target, target_type)

        # 1. Upsert scan target, unless it is a check (one-time scan): that one
        # gets a pseudo target id no list shows and expires (scan_checks.py).
        target_id = new_check_target_id() if one_time else self._derive_target_id(target, target_type)
        target_name = self._derive_target_name(target)
        if not one_time:
            registry = self._extract_registry(target) if target_type == "container_image" else None
            repo_url = target if target_type == "source_repo" else None

            target_doc = ScanTargetDocument(
                target_id=target_id,
                type=target_type,
                name=target_name,
                registry=registry,
                repository_url=repo_url,
                scanners=scanners,
            )
            await self.target_repo.upsert(target_doc)
            # A renamed target keeps its name, and its scans carry that one.
            stored = await self.target_repo.get(target_id)
            if stored and stored.get("name_custom") and stored.get("name"):
                target_name = stored["name"]

        # 2. Create scan record (status=pending — will transition to running when semaphore acquired)
        submitted_at = datetime.now(tz=UTC)
        scan_doc = ScanDocument(
            target_id=target_id,
            target_name=target_name,
            check=one_time,
            expires_at=check_expires_at(submitted_at) if one_time else None,
            scanners=scanners,
            status="pending",
            source=source,
            image_ref=target if target_type == "container_image" else None,
            commit_sha=commit_sha,
            branch=branch,
            pipeline_url=pipeline_url,
            started_at=submitted_at,
        )
        scan_id = await self.scan_repo.insert(scan_doc)
        await self.target_repo.update_running_state(target_id, True, scan_id, "pending")

        # 3. Fire off background task and return immediately
        task = asyncio.create_task(
            self._run_scan_background(
                scan_id=scan_id,
                target=target,
                target_id=target_id,
                target_type=target_type,
                scanners=scanners,
                source=source,
                submitted_at=submitted_at,
                source_archive_base64=source_archive_base64,
            )
        )
        _running_scan_tasks[scan_id] = task
        task.add_done_callback(lambda _t: _running_scan_tasks.pop(scan_id, None))

        return {
            "scan_id": scan_id,
            "target_id": target_id,
            "status": "pending",
            "findings_count": 0,
            "sbom_component_count": 0,
            "summary": ScanSummary().model_dump(),
            "error": None,
            "check": one_time,
            "expires_at": scan_doc.expires_at,
        }

    async def _run_scan_background(
        self,
        scan_id: str,
        target: str,
        target_id: str,
        target_type: str,
        scanners: list[str],
        source: str,
        submitted_at: datetime,
        source_archive_base64: str | None = None,
    ) -> None:
        """Execute scan in background with concurrency limiting.

        The scan waits in "pending" state until a semaphore slot opens, then
        transitions to "running" and calls the scanner sidecar.
        """
        from app.services.event_bus import publish_job_completed, publish_job_failed, publish_job_started

        sem = _get_scan_semaphore()
        try:
            async with sem:
                # Semaphore acquired — transition to running
                started_at = datetime.now(tz=UTC)
                await self.scan_repo.update_status(scan_id, "running")
                await self.scan_repo.update_fields(scan_id, {"started_at": started_at})
                await self.target_repo.update_running_state(target_id, True, scan_id, "running")
                publish_job_started(f"sca_scan_{scan_id}", started_at, target=target, scan_id=scan_id)

                # Wait for scanner sidecar to have sufficient resources
                await self._wait_for_scanner_resources(scan_id)

                await self._run_scan_background_inner(
                    scan_id, target, target_id, target_type, scanners, source, started_at, source_archive_base64,
                )
                finished_at = datetime.now(tz=UTC)
                publish_job_completed(f"sca_scan_{scan_id}", started_at, finished_at, scan_id=scan_id)
        except asyncio.CancelledError:
            reason = _cancel_reasons.pop(scan_id, None)
            log.info("scan_service.scan_cancelled", scan_id=scan_id, target=target, reason=reason)
            finished_at = datetime.now(tz=UTC)
            await self.scan_repo.update_status(scan_id, "cancelled", finished_at=finished_at,
                                               duration_seconds=(finished_at - submitted_at).total_seconds(),
                                               error=reason)
            await self.finding_repo.delete_by_scan(scan_id)
            await self.sbom_repo.delete_by_scan(scan_id)
            await self._clear_running_state(target_id, scan_id)
            publish_job_failed(f"sca_scan_{scan_id}", submitted_at, finished_at, error=reason or "cancelled")
        except Exception as exc:
            log.exception("scan_service.scan_background_error", scan_id=scan_id, error=str(exc))
            finished_at = datetime.now(tz=UTC)
            await self.scan_repo.update_status(scan_id, "failed", finished_at=finished_at,
                                               duration_seconds=(finished_at - submitted_at).total_seconds(),
                                               error=str(exc)[:300])
            await self._clear_running_state(target_id, scan_id)
            publish_job_failed(f"sca_scan_{scan_id}", submitted_at, finished_at, error=str(exc))

    async def _previous_completed_scan_id(self, target_id: str, scan_id: str) -> str | None:
        """The target's completed scan before ``scan_id`` (among its two newest)."""
        _, prev_scans = await self.scan_repo.list_by_target(target_id, limit=2)
        for ps in prev_scans:
            ps_id = str(ps.get("_id", ""))
            if ps_id != scan_id and ps.get("status") == "completed":
                return ps_id
        return None

    def _schedule_system_report_notification(self, system_id: str, scan_id: str, previous_scan_id: str | None) -> None:
        """``system_findings`` rules for a system's new report, after the response. Never fails the caller."""
        if not settings.notifications_enabled:
            return

        async def load() -> tuple[list[dict[str, Any]], list[dict[str, Any]] | None]:
            current = await self.finding_repo.list_brief_by_scan(scan_id)
            previous = await self.finding_repo.list_brief_by_scan(previous_scan_id) if previous_scan_id else None
            return current, previous

        try:
            task = asyncio.create_task(
                get_notification_service().notify_system_report(system_id=system_id, scan_id=scan_id, load_findings=load)
            )
        except Exception:
            log.warning("scan_service.system_notification_schedule_failed", scan_id=scan_id, exc_info=True)
            return
        _release_info_tasks.add(task)
        task.add_done_callback(_release_info_tasks.discard)

    async def _carry_forward_from_previous(self, target_id: str, scan_id: str) -> None:
        """Copy VEX statuses and dismissals from the target's previous completed scan; never fails the caller."""
        try:
            prev_scan_id = await self._previous_completed_scan_id(target_id, scan_id)
            if not prev_scan_id:
                return
            from app.services.vex_service import VexService

            carried = await VexService(self.finding_repo, self.scan_repo).carry_forward_vex(prev_scan_id, scan_id)
            if carried:
                log.info("scan_service.vex_carried_forward", scan_id=scan_id, from_scan=prev_scan_id, count=carried)
            # Dismissal flags are independent of VEX annotations.
            carried_dismissed = await self.finding_repo.carry_forward_dismissed(prev_scan_id, scan_id)
            if carried_dismissed:
                log.info("scan_service.dismissed_carried_forward", scan_id=scan_id, from_scan=prev_scan_id, count=carried_dismissed)
        except Exception:
            log.warning("scan_service.vex_carry_forward_failed", scan_id=scan_id, exc_info=True)

    async def apply_vex_sources(self, target_id: str) -> dict[str, Any] | None:
        """Fetch and apply the target's VEX sources, then its VEX rules; never fails the caller.

        Rules run behind the sources: a source's statement beats a generic
        rule, and a rule may fill what the sources left empty or cleared.
        """
        from app.services.vex_source_service import VexSourceService

        result: dict[str, Any] | None = None
        try:
            result = await VexSourceService(self.target_repo, self.finding_repo).apply_target_sources(target_id)
        except Exception:
            log.warning("scan_service.vex_sources_failed", target_id=target_id, exc_info=True)
        await self.apply_vex_rules(target_id)
        return result

    async def apply_vex_rules(self, target_id: str) -> dict[str, int] | None:
        """Apply the automatic VEX rules to the target's latest scan; never fails the caller."""
        from app.repositories.vex_rule_repository import VexRuleRepository
        from app.services.vex_rule_service import VexRuleService

        try:
            service = VexRuleService(
                await VexRuleRepository.create(), self.finding_repo, self.scan_repo, self.target_repo, self.sbom_repo,
            )
            return await service.apply_to_target(target_id)
        except Exception:
            log.warning("scan_service.vex_rules_failed", target_id=target_id, exc_info=True)
            return None

    async def _apply_dependency_scopes(
        self,
        scan_id: str,
        components: list[ScanSbomComponentDocument],
        findings: list[ScanFindingDocument],
    ) -> None:
        """Merge the scope per (name, version) and copy it to the scan's findings."""
        from app.services.dependency_scope import ScopeIndex, purl_type
        from app.services.vex_rule_service import finding_ecosystem

        try:
            index = ScopeIndex((c.name, c.version, c.scope, purl_type(c.purl)) for c in components)
            if not index:
                return
            await self.sbom_repo.apply_scopes(scan_id, index.by_component)
            # A finding's ecosystem: its SBOM row's purl type, else its package type.
            purl_types = {(c.name, c.version): t for c in components if (t := purl_type(c.purl))}
            finding_scopes: dict[tuple[str, str], str] = {}
            for f in findings:
                ecosystem = finding_ecosystem(
                    {"package_name": f.package_name, "package_version": f.package_version,
                     "package_type": f.package_type},
                    purl_types,
                )
                scope = index.for_package(f.package_name, f.package_version, ecosystem)
                if scope:
                    f.dependency_scope = scope
                    finding_scopes[(f.package_name, f.package_version)] = scope
            await self.finding_repo.apply_dependency_scopes(scan_id, finding_scopes)
        except Exception:
            log.warning("scan_service.dependency_scope_failed", scan_id=scan_id, exc_info=True)

    def _schedule_release_info(self, scan_id: str) -> None:
        """Start the supply-chain lookups for a scan's SBOM in the background."""
        if not settings.sca_release_info_enabled:
            return
        from app.services.supply_chain_service import run_scan_enrichment

        try:
            task = asyncio.create_task(run_scan_enrichment(scan_id, self.sbom_repo.collection, self.scan_repo))
        except Exception:
            log.warning("scan_service.release_info_schedule_failed", scan_id=scan_id, exc_info=True)
            return
        _release_info_tasks.add(task)
        task.add_done_callback(_release_info_tasks.discard)

    async def _apply_govulncheck_reachability(self, scan_id: str, reports: list[dict[str, Any]]) -> None:
        """Turn govulncheck's "imported, never called" entries into VEX; never fails the caller."""
        if not reports:
            return
        from app.services.reachability import GovulncheckSummary, apply_reachability_vex, summarize_govulncheck

        try:
            merged = GovulncheckSummary()
            for report in reports:
                part = summarize_govulncheck(report)
                merged.entries.update(part.entries)
                merged.module_errors.extend(part.module_errors)
                merged.truncated = merged.truncated or part.truncated
                merged.modules_scanned += part.modules_scanned
            await apply_reachability_vex(self.finding_repo.collection, scan_id, merged)
        except Exception:
            log.warning("scan_service.reachability_vex_failed", scan_id=scan_id, exc_info=True)

    async def import_sbom(
        self,
        sbom_data: dict[str, Any],
        format: str | None = None,
        target_name: str | None = None,
        target_id: str | None = None,
        check: bool = False,
        kind: str | None = None,
        exposure: str | None = None,
        group: str | None = None,
    ) -> dict[str, Any]:
        """Import an external SBOM or scanner report. Creates target + scan + components + findings.

        An SBOM (CycloneDX, SPDX) is matched here: the sidecar's SBOM scanners
        and Hecate's own database. A scanner report (Trivy, Grype, OSV-Scanner
        JSON, see scan_report_import.py) already is a scanner's answer: its
        findings are stored and go through a scan's post-passes.

        ``kind`` / ``exposure`` describe the system (a host, a Kubernetes node,
        internet-facing or not). Given, they are stored on the target; omitted,
        the target keeps what it has, so a cron job need not repeat them. The
        same goes for ``group``, the target's application group.

        As a check no target is created: the name only labels the report, and
        the scan expires like every check (scan_checks.py).
        """
        from app.services.scan_parser import parse_cyclonedx_sbom, parse_spdx_sbom
        from app.services.scan_report_import import (
            REPORT_FORMATS,
            REPORT_SCANNERS,
            cyclonedx_has_vulnerabilities,
            cyclonedx_scanner,
            parse_cyclonedx_vulnerabilities,
            parse_report,
            report_package_count,
        )

        format = format or detect_import_format(sbom_data)
        if not format:
            raise ValueError(
                "Cannot detect the format: expected a CycloneDX or SPDX JSON SBOM, "
                "or a Trivy, Grype or OSV-Scanner JSON report."
            )
        if format not in (*SBOM_FORMATS, *REPORT_FORMATS):
            raise ValueError(f"Unknown format {format!r}; use one of {', '.join((*SBOM_FORMATS, *REPORT_FORMATS))}.")
        # A CycloneDX file that states its vulnerabilities (Trivy's or Grype's
        # CycloneDX output, another Hecate's export) is a report as well.
        cyclonedx_report = format == "cyclonedx-json" and cyclonedx_has_vulnerabilities(sbom_data)
        is_report = format in REPORT_FORMATS or cyclonedx_report
        # Checked before anything is written: the body limit alone admits about
        # a million minimal components.
        limit = settings.sca_sbom_import_max_components
        vulns = sbom_data.get("vulnerabilities") if cyclonedx_report else None
        if isinstance(vulns, list) and len(vulns) > limit:
            raise ValueError(f"Document has {len(vulns)} vulnerabilities; the limit is {limit} (SCA_SBOM_IMPORT_MAX_COMPONENTS).")
        if format in REPORT_FORMATS:
            count = report_package_count(sbom_data, format)
            if count > limit:
                raise ValueError(
                    f"Report has {count} packages and matches; the limit is {limit} (SCA_SBOM_IMPORT_MAX_COMPONENTS)."
                )
        else:
            raw = sbom_data.get("components" if format == "cyclonedx-json" else "packages")
            if isinstance(raw, list) and len(raw) > limit:
                raise ValueError(f"SBOM has {len(raw)} components; the limit is {limit} (SCA_SBOM_IMPORT_MAX_COMPONENTS).")

        group = group.strip() if isinstance(group, str) and group.strip() else None
        # Create or reuse target (the write gate resolved the same one)
        target_name, target_id = resolve_sbom_import_target(sbom_data, format, target_name, target_id)
        # Parsed before anything is written: a document whose vulnerabilities
        # name none of its components is refused (ValueError -> 400).
        cyclonedx_findings = parse_cyclonedx_vulnerabilities(sbom_data, "", "") if cyclonedx_report else []
        if format in REPORT_FORMATS:
            scan_scanners = [REPORT_SCANNERS[format]]
        elif cyclonedx_report:
            scan_scanners = sorted({f.scanner for f in cyclonedx_findings}) or [cyclonedx_scanner(sbom_data)]
        else:
            scan_scanners = ["sbom-import"]
        if check:
            target_id = new_check_target_id()

        existing_target = None if check else await self.target_repo.get(target_id)
        if existing_target and existing_target.get("name_custom") and existing_target.get("name"):
            target_name = existing_target["name"]
        if not existing_target and not check:
            from app.models.scan import ScanTargetDocument
            target_doc = ScanTargetDocument(
                target_id=target_id,
                type="sbom-import",
                name=target_name,
                scanners=["sbom-import"],
                auto_scan=False,
                kind=kind,
                exposure=exposure,
                group=group,
            )
            await self.target_repo.upsert(target_doc)
        elif existing_target and (kind or exposure):
            await self.target_repo.update_classification(
                target_id, {k: v for k, v in (("kind", kind), ("exposure", exposure)) if v},
            )
        if existing_target and group and group != existing_target.get("group"):
            await self.target_repo.update_group(target_id, group)

        # Create scan record
        started_at = datetime.now(tz=UTC)
        from app.models.scan import ScanDocument
        scan_doc = ScanDocument(
            target_id=target_id,
            target_name=target_name,
            check=check,
            expires_at=check_expires_at(started_at) if check else None,
            scanners=scan_scanners,
            status="completed",
            source="sbom-import",
            started_at=started_at,
            finished_at=started_at,
            duration_seconds=0,
        )
        scan_id_val = await self.scan_repo.insert(scan_doc)

        # Parse components (and, for a report, its findings)
        report_findings: list[ScanFindingDocument] = []
        if format in REPORT_FORMATS:
            report_findings, components = parse_report(sbom_data, format, scan_id_val, target_id)
            comp_count = len({(c.name, c.version) for c in components})
        elif format == "cyclonedx-json":
            components, comp_count = parse_cyclonedx_sbom(sbom_data, scan_id_val, target_id, keep_properties=True)
            for finding in cyclonedx_findings:
                finding.scan_id, finding.target_id = scan_id_val, target_id
            report_findings = cyclonedx_findings
        else:
            components, comp_count = parse_spdx_sbom(sbom_data, scan_id_val, target_id)

        # Store components
        if components:
            await self.sbom_repo.bulk_insert(components)

        all_findings: list[Any] = []
        if is_report:
            # The report is the scanner's answer: stored as it is, then the passes
            # a scan's findings get (CVE fallback, fix versions, severity).
            if report_findings:
                await self.finding_repo.bulk_insert(report_findings)
                all_findings = list(report_findings)
                try:
                    await self._match_cve_for_unmatched_findings(scan_id_val, report_findings, components)
                    await self._fix_downgrade_fix_versions(scan_id_val, report_findings)
                    await self._override_severity_from_vuln_db(scan_id_val, report_findings)
                except Exception:
                    log.warning("scan_service.import_report_passes_failed", scan_id=scan_id_val, exc_info=True)
        else:
            # Match vulnerabilities for imported components: the sidecar's distro-aware
            # scanners first, then Hecate's own database for what they don't own.
            scanner_findings, scanner_names = await self._scan_imported_sbom(sbom_data, scan_id_val, target_id)
            try:
                # Without a distro-aware scanner, distribution packages are matched by
                # their source package and upstream version (os_packages.py).
                from app.services.os_packages import source_packages

                findings = await self._match_vulnerabilities_for_components(
                    scan_id_val, target_id, components,
                    distribution_aware=bool(scanner_names),
                    sources=None if scanner_names else source_packages(sbom_data),
                )
                if scanner_names:
                    findings = drop_os_package_matches(findings, components)
                findings = [*scanner_findings, *findings]
                if findings:
                    await self.finding_repo.bulk_insert(findings)
                    all_findings = findings
                    # The passes an image scan's findings get: a CVE for GHSA-only rows,
                    # fix versions that point below the installed major, severity from the DB.
                    await self._match_cve_for_unmatched_findings(scan_id_val, findings, components)
                    await self._fix_downgrade_fix_versions(scan_id_val, findings)
                    await self._override_severity_from_vuln_db(scan_id_val, findings)
            except Exception:
                log.warning("scan_service.import_sbom_match_failed", scan_id=scan_id_val, exc_info=True)
            if scanner_names:
                await self.scan_repo.update_fields(scan_id_val, {"scanners": ["sbom-import", *scanner_names]})
        no_external_lookups = False
        if not check:
            target_doc = await self.target_repo.get(target_id) or {}
            no_external_lookups = bool(target_doc.get("no_external_lookups"))
            if no_external_lookups:
                await self.scan_repo.update_fields(scan_id_val, {"no_external_lookups": True})
        bundled_components, bundled_findings = (
            ([], []) if no_external_lookups
            else await self._add_bundled_libraries(scan_id_val, target_id, components)
        )
        if bundled_components:
            components = [*components, *bundled_components]
            comp_count += len(bundled_components)
        all_findings = [*all_findings, *bundled_findings]
        await self._apply_dependency_scopes(scan_id_val, components, all_findings)

        # Compute summary
        summary = self._compute_summary(all_findings)

        # Evaluate license compliance
        lc_summary = None
        try:
            from app.repositories.license_policy_repository import LicensePolicyRepository
            from app.services.license_compliance_service import LicenseComplianceService

            lp_repo = await LicensePolicyRepository.create()
            lc_service = LicenseComplianceService(lp_repo, self.sbom_repo)
            lc_summary = await lc_service.compute_summary(scan_id_val)
        except Exception:
            pass

        # Update scan record
        from app.db.mongo import get_database
        db = await get_database()
        update_data: dict[str, Any] = {
            "summary": summary.model_dump(),
            "sbom_component_count": comp_count,
        }
        if lc_summary:
            update_data["license_compliance_summary"] = lc_summary
        await db[settings.mongo_scans_collection].update_one(
            {"_id": ObjectId(scan_id_val)},
            {"$set": update_data},
        )

        if not check:
            await self.target_repo.update_last_scan(target_id, started_at)
            await self.target_repo.update_scan_state(
                target_id,
                latest_summary=summary.model_dump(),
                latest_scan_id=scan_id_val,
                has_running_scan=False,
            )
            # A host's SBOM comes in again every night: its VEX statuses and
            # dismissals must not start over each time.
            await self._carry_forward_from_previous(target_id, scan_id_val)
            # The system it describes (inventory_system_service.link_import).
            from app.services.inventory_system_service import get_inventory_system_service

            system_id = await get_inventory_system_service().link_import(target_id, target_name, kind, exposure)
            await self.apply_vex_sources(target_id)
            if system_id:
                try:
                    previous_scan_id = await self._previous_completed_scan_id(target_id, scan_id_val)
                except Exception:
                    previous_scan_id = None
                self._schedule_system_report_notification(system_id, scan_id_val, previous_scan_id)
            if not no_external_lookups:
                self._schedule_release_info(scan_id_val)
            await self.refresh_findings_rollup(target_id, scan_id_val)

        return {
            "scan_id": scan_id_val,
            "target_id": target_id,
            "status": "completed",
            "findings_count": len(all_findings),
            "sbom_component_count": comp_count,
            "summary": summary,
            "check": check,
            "expires_at": scan_doc.expires_at,
        }

    async def _add_bundled_libraries(
        self,
        scan_id: str,
        target_id: str,
        components: list[Any],
    ) -> tuple[list[ScanSbomComponentDocument], list[ScanFindingDocument]]:
        """Native libraries inside the scan's prebuilt packages, stored with their CVEs.

        Fail-soft and time-boxed: a registry problem costs these extra rows,
        never the scan. Libraries the SBOM already lists are skipped. CVEs come
        from the inventory matcher with the library's CPE vendor and product,
        so a library is only matched to advisories filed under it.
        """
        if not settings.sca_bundled_libraries_enabled or not components:
            return [], []
        from app.services.bundled_libraries import get_bundled_library_resolver

        try:
            libraries = await asyncio.wait_for(
                get_bundled_library_resolver().resolve(components),
                timeout=settings.sca_bundled_libraries_timeout_seconds,
            )
        except Exception:  # noqa: BLE001 - optional enrichment
            log.warning("scan_service.bundled_libraries_failed", scan_id=scan_id, exc_info=True)
            return [], []
        present = {
            ((c.get("name") if isinstance(c, dict) else c.name), (c.get("version") if isinstance(c, dict) else c.version))
            for c in components
        }
        libraries = [lib for lib in libraries if (lib.name, lib.version) not in present]
        if not libraries:
            return [], []

        new_components = [
            ScanSbomComponentDocument(
                scan_id=scan_id,
                target_id=target_id,
                name=lib.name,
                version=lib.version,
                # A CycloneDX component type, so exports stay valid; bundled_in marks it.
                type="library",
                purl=lib.purl,
                cpe=lib.cpe,
                bundled_in=lib.carrier,
                scope="runtime",
            )
            for lib in libraries
        ]
        findings = await self._bundled_library_findings(scan_id, target_id, libraries)
        try:
            await self.sbom_repo.bulk_insert(new_components)
            if findings:
                await self.finding_repo.bulk_insert(findings)
        except Exception:  # noqa: BLE001
            log.warning("scan_service.bundled_libraries_store_failed", scan_id=scan_id, exc_info=True)
            return [], []
        log.info(
            "scan_service.bundled_libraries_added",
            scan_id=scan_id, libraries=len(new_components), findings=len(findings),
        )
        return new_components, findings

    async def _bundled_library_findings(
        self, scan_id: str, target_id: str, libraries: list[Any],
    ) -> list[ScanFindingDocument]:
        from types import SimpleNamespace

        from app.db.mongo import get_database
        from app.services.inventory_matcher import InventoryKey, vulns_for_item

        try:
            vulns = SimpleNamespace(collection=(await get_database())[settings.mongo_vulnerabilities_collection])
        except Exception:  # noqa: BLE001
            return []
        findings: list[ScanFindingDocument] = []
        for lib in libraries:
            seen: set[str] = set()
            for vendor in lib.vendor_slugs:
                try:
                    docs = await vulns_for_item(
                        vulns,
                        InventoryKey(vendor_slug=vendor, product_slug=lib.product_slug, version=lib.version),
                        projection={"_id": 1, "cpe_configurations": 1, "cpes": 1,
                                    "impactedProducts": 1, "impacted_products": 1},
                        limit=200,
                    )
                except Exception:  # noqa: BLE001
                    log.warning("scan_service.bundled_library_match_failed", library=lib.name, exc_info=True)
                    continue
                for doc in docs:
                    vuln_id = doc.get("_id")
                    if not isinstance(vuln_id, str) or vuln_id in seen:
                        continue
                    seen.add(vuln_id)
                    findings.append(ScanFindingDocument(
                        scan_id=scan_id,
                        target_id=target_id,
                        vulnerability_id=vuln_id,
                        matched_from="bundled-library",
                        scanner="bundled-libraries",
                        package_name=lib.name,
                        package_version=lib.version,
                        package_type="native-library",
                        package_path=lib.carrier,
                        severity="unknown",
                        title=f"{lib.name} {lib.version} bundled in {lib.carrier}",
                        description=(
                            f"{lib.name} {lib.version} is compiled into the prebuilt package {lib.carrier}; "
                            "no manifest names it. Updating the package that pulls it in updates the library."
                        ),
                    ))
        return findings

    async def _scan_imported_sbom(
        self, sbom_data: dict[str, Any], scan_id: str, target_id: str
    ) -> tuple[list[ScanFindingDocument], list[str]]:
        """Findings of the sidecar's SBOM scanners for an imported SBOM, and which of them answered.

        Fail-soft: without a sidecar, or when it fails, the import keeps Hecate's
        own matches. Runs inside the import request, so the client waits for it.
        """
        wanted = [s.strip() for s in (settings.sca_sbom_import_scanners or "").split(",") if s.strip()]
        wanted = [s for s in dict.fromkeys(wanted) if s in ("grype", "trivy")]
        if not wanted or not settings.sca_enabled:
            return [], []
        try:
            async with scanner_client(timeout=self._resolve_sidecar_http_timeout(wanted)) as client:
                response = await client.post(
                    f"{settings.sca_scanner_url}/scan-sbom", json={"sbom": sbom_data, "scanners": wanted},
                )
                response.raise_for_status()
                results = response.json().get("results") or []
        except Exception as exc:  # noqa: BLE001 - the import works without it
            log.warning("scan_service.sbom_import_scan_failed", scan_id=scan_id, error=str(exc) or type(exc).__name__)
            return [], []
        findings: list[ScanFindingDocument] = []
        answered: list[str] = []
        for result in results:
            name, report = result.get("scanner"), result.get("report")
            if result.get("error") or not isinstance(report, dict):
                log.warning("scan_service.sbom_import_scanner_error", scanner=name, error=result.get("error"))
                continue
            if result.get("format") == "grype-json":
                found, _ = parse_grype_json(report, scan_id, target_id)
            elif result.get("format") == "trivy-json":
                found, _, _ = parse_trivy_json(report, scan_id, target_id)
            else:
                continue
            findings.extend(found)
            answered.append(name)
        return findings, answered

    async def _match_vulnerabilities_for_components(
        self,
        scan_id: str,
        target_id: str,
        components: list[Any],
        *,
        distribution_aware: bool = True,
        sources: dict[tuple[str, str], tuple[str, str | None]] | None = None,
    ) -> list[ScanFindingDocument]:
        """Findings for the imported components from the local vulnerability DB.

        Version- and vendor-checked through :meth:`_local_vulnerability_matches`,
        one finding per (component, vulnerability). With ``distribution_aware``
        (a distro-aware scanner answered for the SBOM) distribution packages are
        left to it. Without, they are matched as their source package at its
        upstream version (``os_packages.match_identity``), and the finding says
        that a backported fix cannot be seen this way.
        """
        if not components:
            return []
        from app.services.os_packages import match_identity, os_purl_type

        def _field(comp: Any, key: str) -> Any:
            return comp.get(key) if isinstance(comp, dict) else getattr(comp, key, None)

        lookups: list[tuple[Any, tuple[str, str, str | None], tuple[str, str, str | None]]] = []
        for comp in components:
            own = (_field(comp, "name") or "", _field(comp, "version") or "", _field(comp, "purl"))
            match_key = own
            if os_purl_type(own[2]) is not None:
                if distribution_aware:
                    continue
                match_key = match_identity(own[0], own[1], own[2], sources or {}) or own
            lookups.append((comp, own, match_key))
        try:
            matches = await self._local_vulnerability_matches([key for _, _, key in lookups])
        except Exception:  # noqa: BLE001 - the import keeps its SBOM without matches
            log.warning("scan_service.local_vuln_match_failed", scan_id=scan_id, exc_info=True)
            return []

        findings: list[ScanFindingDocument] = []
        seen: set[tuple[str, str, str]] = set()
        for comp, own, match_key in lookups:
            name, version, _purl = own
            by_upstream = match_key != own
            for vuln_id in matches.get(match_key, []):
                if (name, version, vuln_id) in seen:
                    continue
                seen.add((name, version, vuln_id))
                description = None
                if by_upstream:
                    description = (
                        f"Matched as {match_key[0]} {match_key[1]}, the upstream source of this "
                        "distribution package. Hecate has no advisories of the distribution: it may "
                        "have fixed this by backport. A distro-aware scanner (Grype) can tell."
                    )
                findings.append(ScanFindingDocument(
                    scan_id=scan_id,
                    target_id=target_id,
                    vulnerability_id=vuln_id,
                    matched_from="sbom-import",
                    scanner="sbom-import",
                    package_name=name,
                    package_version=version,
                    package_type=_field(comp, "type") or "",
                    severity="unknown",
                    title=f"Matched from local DB for {name}",
                    description=description,
                ))
        return findings

    async def _local_vulnerability_matches(
        self,
        components: Iterable[tuple[str, str, str | None]],
        vuln_collection: Any = None,
    ) -> dict[tuple[str, str, str | None], list[str]]:
        """Vulnerabilities in the local DB affecting each ``(name, version, purl)``, newest first.

        The rule of "Affected in your scans" and the dashboard's SBOM hits: the
        advisory's product slug equals the package's, its vendor fits the package
        (a registry package only takes entries of its registry or its own
        namespace) and the version lies in the entry's ranges. A shared name is no
        match: the former wildcard search on product names handed a package called
        ``console`` the newest Citrix NetScaler Console CVE.
        """
        from app.services.inventory_matcher import _slug
        from app.services.sbom_ecosystem import (
            affected_entries_by_slug,
            allowed_vendor_slugs,
            component_in_affected_range,
        )
        from app.services.vulnerability_service import _get_impacted_products_or_build

        by_slug: dict[str, list[tuple[str, str, str | None]]] = {}
        for name, version, purl in components:
            if not (name and version):
                continue
            slug = _slug(name)
            if slug and (name, version, purl) not in by_slug.get(slug, ()):
                by_slug.setdefault(slug, []).append((name, version, purl))
        if not by_slug:
            return {}
        if vuln_collection is None:
            from app.db.mongo import get_database

            vuln_collection = (await get_database())[settings.mongo_vulnerabilities_collection]

        allowed = {comp: allowed_vendor_slugs(comp[2], comp[0]) for comps in by_slug.values() for comp in comps}
        memo: dict[tuple[str, tuple[str, ...]], bool] = {}
        hits: dict[tuple[str, str, str | None], list[tuple[datetime, str]]] = {}
        slugs = sorted(by_slug)
        for start in range(0, len(slugs), _LOCAL_MATCH_SLUG_BATCH):
            cursor = vuln_collection.find(
                {"product_slugs": {"$in": slugs[start:start + _LOCAL_MATCH_SLUG_BATCH]}},
                _LOCAL_MATCH_PROJECTION,
            ).limit(_LOCAL_MATCH_MAX_DOCS)
            try:
                cursor = cursor.max_time_ms(_LOCAL_MATCH_TIMEOUT_MS)
            except AttributeError:
                pass
            async for doc in cursor:
                vuln_id = doc.get("_id")
                if not isinstance(vuln_id, str):
                    continue
                entries, _ = affected_entries_by_slug(_get_impacted_products_or_build(doc))
                published = doc.get("published")
                if not isinstance(published, datetime):
                    published = _EPOCH
                elif published.tzinfo is None:
                    published = published.replace(tzinfo=UTC)
                for slug in entries.keys() & by_slug.keys():
                    for comp in by_slug[slug]:
                        if component_in_affected_range(
                            entries, name=comp[0], version=comp[1], slug=slug, allowed=allowed[comp], memo=memo,
                        ):
                            hits.setdefault(comp, []).append((published, vuln_id))
        return {
            comp: [vuln_id for _, vuln_id in sorted(found, key=lambda item: item[0], reverse=True)]
            for comp, found in hits.items()
        }

    async def _run_scan_background_inner(
        self,
        scan_id: str,
        target: str,
        target_id: str,
        target_type: str,
        scanners: list[str],
        source: str,
        started_at: datetime,
        source_archive_base64: str | None = None,
    ) -> None:
        """Inner scan logic, separated to allow CancelledError handling in the wrapper."""

        all_findings: list[ScanFindingDocument] = []
        all_components: list[ScanSbomComponentDocument] = []
        unique_component_keys: set[tuple[str, str]] = set()
        errors: list[str] = []
        scan_metadata: dict[str, Any] = {}
        # Per-scanner SBOM row count (raw, not deduped — the breakdown shows
        # how much each scanner contributed before cross-scanner merge).
        scanner_sbom_rows: dict[str, int] = {s: 0 for s in scanners}
        # Per-scanner error message; concatenated with "; " when multiple.
        scanner_errors: dict[str, str] = {}
        # Token for a source checkout cloned once via /prepare-source and shared
        # across all scanner fan-out calls. Read by the _run_single_scanner
        # closure; stays None for container images and uploaded-archive scans.
        source_token: str | None = None
        trufflehog_verification: bool | None = None
        no_external_lookups = False
        # govulncheck reports of this scan: their package / module level
        # entries become reachability VEX once every scanner has stored its
        # findings (see app/services/reachability.py).
        govulncheck_reports: list[dict[str, Any]] = []

        def _record_scanner_error(scanner_name: str, message: str) -> None:
            errors.append(f"{scanner_name}: {message}")
            prev = scanner_errors.get(scanner_name)
            scanner_errors[scanner_name] = f"{prev}; {message}" if prev else message

        async def _run_single_scanner(scanner_name: str) -> None:
            """Run one scanner via the sidecar, parse & store results immediately."""
            nonlocal scan_metadata
            try:
                results, metadata = await self._call_scanner_sidecar(
                    target=target,
                    target_type=target_type,
                    scanners=[scanner_name],
                    source_archive_base64=source_archive_base64,
                    source_token=source_token,
                    trufflehog_verification=trufflehog_verification if scanner_name == "trufflehog" else None,
                    no_external_lookups=no_external_lookups,
                )
                if metadata and not scan_metadata:
                    scan_metadata = metadata
            except httpx.TimeoutException as exc:
                # str(httpx.ReadTimeout()) is "" — record a meaningful message
                # so the banner doesn't render as a bare "scanner: ".
                http_timeout = self._resolve_sidecar_http_timeout([scanner_name])
                msg = f"sidecar HTTP {type(exc).__name__} after {http_timeout}s"
                _record_scanner_error(scanner_name, msg)
                log.warning("scan_service.scanner_call_timeout", scanner=scanner_name, error=msg)
                return
            except Exception as exc:
                msg = str(exc).strip() or repr(exc).strip() or type(exc).__name__
                _record_scanner_error(scanner_name, msg)
                log.warning("scan_service.scanner_call_failed", scanner=scanner_name, error=msg)
                return

            for result in results:
                report = result.get("report", {})
                scanner_error = result.get("error")

                if scanner_error:
                    msg = str(scanner_error).strip() or "unknown scanner error"
                    _record_scanner_error(scanner_name, msg)
                    continue
                if not report:
                    continue

                fmt = result.get("format", "")
                findings: list[ScanFindingDocument] = []
                components: list[ScanSbomComponentDocument] = []

                try:
                    if fmt == "trivy-json":
                        findings, components, _ = parse_trivy_json(report, scan_id, target_id)
                    elif fmt == "grype-json":
                        findings, _ = parse_grype_json(report, scan_id, target_id)
                    elif fmt == "cyclonedx-json":
                        components, _ = parse_cyclonedx_sbom(report, scan_id, target_id)
                    elif fmt == "osv-json":
                        findings, _ = parse_osv_json(report, scan_id, target_id)
                    elif fmt == "hecate-json":
                        findings, components, _ = parse_hecate_json(report, scan_id, target_id)
                    elif fmt == "dockle-json":
                        findings, compliance_summary = parse_dockle_json(report, scan_id, target_id)
                        await self.scan_repo.update_fields(scan_id, {
                            "compliance_summary": compliance_summary,
                        })
                    elif fmt == "semgrep-json":
                        findings, _ = parse_semgrep_json(report, scan_id, target_id)
                    elif fmt == "devskim-sarif":
                        findings, _ = parse_sarif(report, scan_id, target_id, scanner_name="devskim")
                    elif fmt == "trufflehog-json":
                        findings, _ = parse_trufflehog_json(report, scan_id, target_id)
                    elif fmt == "govulncheck-json":
                        findings, _ = parse_govulncheck_json(report, scan_id, target_id)
                        govulncheck_reports.append(report)
                        for module in (report.get("modules") or [])[:3]:
                            if isinstance(module, dict) and module.get("error"):
                                _record_scanner_error(scanner_name, f"{module.get('dir') or '.'}: {module['error']}")
                    elif fmt == "dive-json":
                        layer_doc = parse_dive_json(report, scan_id, target_id)
                        await self.layer_repo.insert(layer_doc)
                        await self.scan_repo.update_fields(scan_id, {
                            "layer_analysis_available": True,
                        })
                    else:
                        log.warning("scan_service.unknown_format", scanner=scanner_name, format=fmt)
                        continue
                except Exception as exc:
                    log.warning("scan_service.parse_failed", scanner=scanner_name, error=str(exc))
                    _record_scanner_error(scanner_name, f"parse error: {exc}")
                    continue

                # Store this scanner's results immediately so the frontend can see them
                if findings:
                    await self.finding_repo.bulk_insert(findings)
                    all_findings.extend(findings)
                if components:
                    await self.sbom_repo.bulk_insert(components)
                    all_components.extend(components)
                    scanner_sbom_rows[scanner_name] = scanner_sbom_rows.get(scanner_name, 0) + len(components)
                    for comp in components:
                        unique_component_keys.add((comp.name, comp.version))

                # Update running summary so polling sees incremental progress
                current_summary = self._compute_summary(all_findings)
                await self.scan_repo.update_status(
                    scan_id, "running",
                    summary=current_summary,
                    sbom_component_count=len(unique_component_keys),
                )

        # For URL source repos (no uploaded archive), clone once via
        # /prepare-source and share the checkout across every scanner instead of
        # cloning per scanner (the old behaviour caused N concurrent clones of
        # the same repo, intermittently tripping the clone timeout under
        # contention and failing the whole scan). Container images and
        # uploaded-archive scans keep their existing path.
        use_shared_checkout = target_type == "source_repo" and not source_archive_base64
        # The target's lookup settings: TruffleHog verification (None leaves it to
        # the sidecar's default) and "no external lookups". Checks have no target.
        if not is_check_target(target_id):
            try:
                target_doc = await self.target_repo.get(target_id) or {}
                trufflehog_verification = target_doc.get("trufflehog_verification")
                no_external_lookups = bool(target_doc.get("no_external_lookups"))
            except Exception as exc:  # noqa: BLE001
                log.warning("scan_service.target_lookup_failed", target_id=target_id, error=str(exc))
        if no_external_lookups:
            # Kept on the scan, so its results (no provenance, no release age) read right later.
            await self.scan_repo.update_fields(scan_id, {"no_external_lookups": True})
        try:
            if use_shared_checkout:
                source_token, clone_err = await self._prepare_source_checkout(target, target_type)
                if clone_err:
                    # One clean banner line (not one per scanner); mark every
                    # requested scanner's breakdown row as errored without going
                    # through _record_scanner_error (which would add N banner
                    # lines). Skip the fan-out entirely.
                    errors.append(f"Failed to clone repository: {clone_err}")
                    for s in scanners:
                        scanner_errors[s] = "repository clone failed"
                    log.warning("scan_service.prepare_source_failed", scan_id=scan_id, error=clone_err)
                else:
                    # Run all scanners concurrently — each stores results as it finishes
                    await asyncio.gather(*[_run_single_scanner(s) for s in scanners], return_exceptions=True)
            else:
                # Run all scanners concurrently — each stores results as it finishes
                await asyncio.gather(*[_run_single_scanner(s) for s in scanners], return_exceptions=True)
        finally:
            if source_token:
                await self._cleanup_source_checkout(source_token)

        # Native libraries inside prebuilt packages (sharp's libvips): added to the
        # SBOM with their CVEs before the severity and scope passes below. Not
        # without external lookups: it downloads the carrier package from npm.
        bundled_components, bundled_findings = (
            ([], []) if no_external_lookups
            else await self._add_bundled_libraries(scan_id, target_id, all_components)
        )
        all_components.extend(bundled_components)
        all_findings.extend(bundled_findings)
        unique_component_keys.update((c.name, c.version) for c in bundled_components)

        # CVE fallback: try to match findings without CVE against local vulnerability DB
        await self._match_cve_for_unmatched_findings(scan_id, all_findings, all_components)

        # Fix version correction: replace scanner-reported downgrade fixes with correct versions from vuln DB
        await self._fix_downgrade_fix_versions(scan_id, all_findings)

        # Severity override: prefer local vuln DB severity over scanner-reported severity
        await self._override_severity_from_vuln_db(scan_id, all_findings)

        # Dependency scope (runtime / dev / optional) from the SBOM onto the findings
        await self._apply_dependency_scopes(scan_id, all_components, all_findings)

        # Final dedup pass: remove cross-scanner duplicates from DB
        # (findings dedup happens at display time via frontend merge; SBOM needs cleanup)
        # Recompute final summary after all scanners
        final_summary = self._compute_summary(all_findings)
        finished_at = datetime.now(tz=UTC)
        duration = (finished_at - started_at).total_seconds()
        # Skip empty / whitespace-only entries so a malformed input can't
        # produce a bare "scanner: " banner.
        non_empty_errors = [e for e in errors if e and e.strip()]
        error_text = "; ".join(non_empty_errors) if non_empty_errors else None
        status = "completed" if not errors or all_findings or all_components else "failed"

        sbom_component_count = len(unique_component_keys)
        await self.scan_repo.update_status(
            scan_id, status,
            finished_at=finished_at,
            duration_seconds=duration,
            summary=final_summary,
            sbom_component_count=sbom_component_count,
            error=error_text,
        )
        # Build per-scanner breakdown (after severity override so counts reflect
        # the final values shown to the user). Includes scanners that returned
        # nothing so the UI table has a row per requested scanner.
        scanner_breakdown: list[dict[str, Any]] = []
        for s in scanners:
            sev_buckets = {"critical": 0, "high": 0, "medium": 0, "low": 0, "negligible": 0, "unknown": 0}
            findings_total = 0
            for f in all_findings:
                if f.scanner != s:
                    continue
                findings_total += 1
                sev = (f.severity or "unknown").lower()
                if sev in sev_buckets:
                    sev_buckets[sev] += 1
                else:
                    sev_buckets["unknown"] += 1
            sbom_rows = scanner_sbom_rows.get(s, 0)
            err_msg = scanner_errors.get(s)
            if err_msg:
                status_label = "error"
            elif findings_total or sbom_rows:
                status_label = "ok"
            else:
                status_label = "empty"
            scanner_breakdown.append({
                "scanner": s,
                "status": status_label,
                "findings_total": findings_total,
                "by_severity": sev_buckets,
                "sbom_components": sbom_rows,
                "error_message": err_msg,
            })

        # Persist scanner-reported metadata (commit SHA, image digest)
        meta_update: dict[str, Any] = {
            "summary_version": 4,
            "severity_overridden": True,
            "sbom_row_count": len(all_components),
            "sbom_count_version": 2,
            "scanner_breakdown": scanner_breakdown,
        }
        if scan_metadata.get("commit_sha"):
            meta_update["commit_sha"] = scan_metadata["commit_sha"]
        if scan_metadata.get("image_digest"):
            # Store full image ref with digest: image@sha256:...
            digest = scan_metadata["image_digest"]
            base_ref = target.split("@")[0].rsplit(":", 1)[0] if target_type == "container_image" else target
            meta_update["image_ref"] = f"{base_ref}@{digest}"
        try:
            from app.db.mongo import get_database
            db = await get_database()
            await db[settings.mongo_scans_collection].update_one(
                {"_id": ObjectId(scan_id)},
                {"$set": meta_update},
            )
        except Exception:
            pass
        await self.target_repo.update_last_scan(target_id, finished_at)
        # Update denormalized scan state on target
        if status == "completed":
            await self.target_repo.update_scan_state(
                target_id,
                latest_summary=final_summary.model_dump(),
                latest_scan_id=scan_id,
                has_running_scan=False,
            )
            if not is_check_target(target_id):
                await self.refresh_findings_rollup(target_id, scan_id)
        else:
            await self._clear_running_state(target_id, scan_id)

        # Persist fingerprint for change detection on future auto-scans
        if scan_metadata.get("image_digest"):
            await self.target_repo.update_last_fingerprint(target_id, image_digest=scan_metadata["image_digest"])
        if scan_metadata.get("commit_sha"):
            await self.target_repo.update_last_fingerprint(target_id, commit_sha=scan_metadata["commit_sha"])

        # A check has no target: no earlier scan to carry from, no VEX sources or
        # rules, no registry lookups and no notifications. Only the report.
        is_check = is_check_target(target_id)

        # VEX carry-forward: copy VEX annotations from previous scan
        if not is_check:
            await self._carry_forward_from_previous(target_id, scan_id)

        # Reachability between carry-forward and the VEX sources: govulncheck's
        # evidence fills empty findings and replaces its own or a VEX rule's
        # status (rules run inside apply_vex_sources and only fill empty or
        # rule-set ones, so they can't undo it); a VEX source may still
        # replace it, and hand-set / imported / MCP statuses always win.
        await self._apply_govulncheck_reachability(scan_id, govulncheck_reports)

        # VEX sources come after the carry-forward: they may update what it
        # copied from the previous scan, and fill in the new findings.
        if not is_check:
            await self.apply_vex_sources(target_id)

        # Release age / unmaintained / npm publisher change on the SBOM
        # components: registry lookups, so they run behind the scan (and not at
        # all for a target without external lookups).
        if status == "completed" and not is_check and not no_external_lookups:
            self._schedule_release_info(scan_id)

        # Evaluate license compliance if a default policy exists
        try:
            from app.repositories.license_policy_repository import LicensePolicyRepository
            from app.services.license_compliance_service import LicenseComplianceService

            lp_repo = await LicensePolicyRepository.create()
            lc_service = LicenseComplianceService(lp_repo, self.sbom_repo)
            lc_summary = await lc_service.compute_summary(scan_id)
            if lc_summary:
                from app.db.mongo import get_database as _get_db
                _db = await _get_db()
                await _db[settings.mongo_scans_collection].update_one(
                    {"_id": ObjectId(scan_id)},
                    {"$set": {"license_compliance_summary": lc_summary}},
                )
        except Exception:
            log.warning("scan_service.license_compliance_failed", scan_id=scan_id, exc_info=True)

        log.info(
            "scan_service.scan_completed",
            scan_id=scan_id,
            target=target,
            findings=len(all_findings),
            sbom_components=sbom_component_count,
            sbom_rows=len(all_components),
            duration_seconds=round(duration, 2),
        )

        await self.audit_service.record_event(
            "sca-scan",
            status=status,
            started_at=started_at,
            finished_at=finished_at,
            metadata={"target": target, "type": target_type, "scanners": scanners, "source": source, "check": is_check},
            result={
                "scan_id": scan_id,
                "findings_count": len(all_findings),
                "sbom_component_count": sbom_component_count,
                "summary": final_summary.model_dump(),
            },
            error=error_text,
        )

        try:
            if is_check:
                return
            notifier = get_notification_service()

            # -- Classify findings by category --
            _SEV_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "negligible": 1, "unknown": 0}
            _NON_VULN = {"malicious-indicator", "compliance-check", "sast-finding", "secret-finding"}
            vuln_findings = [f for f in all_findings if f.package_type not in _NON_VULN]
            alert_findings = [f for f in all_findings if f.package_type == "malicious-indicator"]
            sast_findings = [f for f in all_findings if f.package_type == "sast-finding"]
            secret_findings = [f for f in all_findings if f.package_type == "secret-finding"]
            compliance_findings = [f for f in all_findings if f.package_type == "compliance-check"]

            def _sev_counts(findings: list) -> dict[str, int]:
                c = {"critical": 0, "high": 0, "medium": 0, "low": 0}
                for f in findings:
                    s = (f.severity or "").lower()
                    if s in c:
                        c[s] += 1
                return c

            # -- Top vulnerability findings (sorted by severity/CVSS, top 10) --
            top_sorted = sorted(
                vuln_findings,
                key=lambda f: (-_SEV_RANK.get(f.severity, 0), -(f.cvss_score or 0)),
            )[:10]
            top_findings = [
                {
                    "id": f.vulnerability_id or "N/A",
                    "severity": f.severity or "N/A",
                    "cvss": str(f.cvss_score) if f.cvss_score is not None else "N/A",
                    "package": f.package_name or "N/A",
                    "version": f.package_version or "N/A",
                    "fix": f.fix_version or "N/A",
                    "title": (f.title[:120] + "\u2026") if f.title and len(f.title) > 120 else (f.title or "N/A"),
                }
                for f in top_sorted
            ]

            # -- Top alert / SAST / secret findings (top 5 each) --
            _top = lambda lst: sorted(lst, key=lambda f: -_SEV_RANK.get(f.severity, 0))[:5]
            _trunc = lambda s, n=120: (s[:n] + "\u2026") if s and len(s) > n else (s or "N/A")

            top_alerts = [
                {"severity": f.severity or "N/A", "package": f.package_name or "N/A", "title": _trunc(f.title)}
                for f in _top(alert_findings)
            ]
            top_sast = [
                {"severity": f.severity or "N/A", "title": _trunc(f.title), "file": f.package_path or f.package_name or "N/A"}
                for f in _top(sast_findings)
            ]
            top_secrets = [
                {
                    "severity": f.severity or "N/A",
                    "detector": f.package_name or "N/A",
                    "file": f.package_path or "N/A",
                    "verified": "Yes" if f.severity == "critical" else "No",
                }
                for f in _top(secret_findings)
            ]

            # -- License info from SBOM components --
            license_set: set[str] = set()
            for c in all_components:
                if c.licenses:
                    license_set.update(c.licenses)

            # -- Fetch license compliance summary from scan document --
            lc_sum: dict[str, int] = {}
            try:
                from app.db.mongo import get_database as _get_db2
                _db2 = await _get_db2()
                scan_doc = await _db2[settings.mongo_scans_collection].find_one(
                    {"_id": ObjectId(scan_id)}, {"license_compliance_summary": 1}
                )
                if scan_doc and scan_doc.get("license_compliance_summary"):
                    lc_sum = scan_doc["license_compliance_summary"]
            except Exception:
                pass

            alerts_sev = _sev_counts(alert_findings)
            sast_sev = _sev_counts(sast_findings)
            compliance_sev = _sev_counts(compliance_findings)

            await notifier.notify_scan_completed(
                scan_id=scan_id,
                target=target,
                target_type=target_type,
                status=status,
                findings_count=len(vuln_findings),
                duration_seconds=round(duration, 2),
                summary={
                    "critical": final_summary.critical,
                    "high": final_summary.high,
                    "medium": final_summary.medium,
                    "low": final_summary.low,
                    "negligible": final_summary.negligible,
                    "unknown": final_summary.unknown,
                },
                scanners=scanners,
                source=source,
                branch=scan_metadata.get("branch"),
                commit_sha=scan_metadata.get("commit_sha"),
                image_ref=scan_metadata.get("image_digest"),
                error=error_text,
                sbom_component_count=sbom_component_count,
                top_findings=top_findings,
                alerts_summary={"total": len(alert_findings), **alerts_sev},
                sast_summary={"total": len(sast_findings), **sast_sev},
                secrets_summary={
                    "total": len(secret_findings),
                    "verified": sum(1 for f in secret_findings if f.severity == "critical"),
                    "unverified": sum(1 for f in secret_findings if f.severity != "critical"),
                },
                compliance_summary={"total": len(compliance_findings), **compliance_sev},
                license_summary=lc_sum,
                licenses=", ".join(sorted(license_set)[:20]) if license_set else None,
                top_alerts=top_alerts,
                top_sast=top_sast,
                top_secrets=top_secrets,
            )
        except Exception:
            pass

    async def _get_deduped_summary(self, scan: dict[str, Any]) -> dict[str, Any]:
        """Return the deduped summary for a scan, lazily correcting if needed."""
        if scan.get("summary_version") == 4:
            return scan.get("summary", {})
        # Recompute from findings with dedup
        scan_id = str(scan.get("_id", ""))
        _, findings = await self.finding_repo.list_by_scan(scan_id, limit=10000)
        nv = self._normalize_ver
        sev_rank = self._SEV_RANK
        counts: dict[str, int] = {
            "critical": 0, "high": 0, "medium": 0, "low": 0, "negligible": 0, "unknown": 0,
        }
        # Exclude non-vulnerability findings from summary
        _excluded = ("malicious-indicator", "compliance-check", "sast-finding", "secret-finding")
        findings = [f for f in findings if f.get("package_type") not in _excluded]
        # Dedup by CVE ID only (same CVE across packages = 1 vulnerability).
        # For no-CVE findings, fall back to package_name:version key.
        keyed: dict[str, str] = {}
        no_cve: list[dict[str, Any]] = []
        for f in findings:
            vuln_id = f.get("vulnerability_id", "")
            if not vuln_id:
                no_cve.append(f)
                continue
            dedup_key = vuln_id
            prev = keyed.get(dedup_key)
            sev = f.get("severity", "unknown")
            if prev is None or sev_rank.get(sev, 5) < sev_rank.get(prev, 5):
                keyed[dedup_key] = sev

        # Build fix index for merging no-CVE findings
        fix_index: dict[str, str] = {}
        for f in findings:
            vuln_id = f.get("vulnerability_id", "")
            fix_ver = f.get("fix_version", "")
            if vuln_id and fix_ver:
                idx_key = f"{f.get('package_name', '')}:{nv(f.get('package_version', ''))}:{nv(fix_ver)}"
                if idx_key not in fix_index:
                    fix_index[idx_key] = vuln_id

        for f in no_cve:
            ver = nv(f.get("package_version", ""))
            fix = nv(f.get("fix_version", "")) if f.get("fix_version") else ""
            if fix:
                idx_key = f"{f.get('package_name', '')}:{ver}:{fix}"
                if idx_key in fix_index:
                    continue
            dedup_key = f":{f.get('package_name', '')}:{ver}"
            prev = keyed.get(dedup_key)
            sev = f.get("severity", "unknown")
            if prev is None or sev_rank.get(sev, 5) < sev_rank.get(prev, 5):
                keyed[dedup_key] = sev

        for sev in keyed.values():
            key = sev if sev in counts else "unknown"
            counts[key] += 1
        summary = {**counts, "total": len(keyed)}
        # Persist corrected summary so we don't recompute next time
        await self.scan_repo.update_status(
            scan_id, scan.get("status", "completed"),
            summary=ScanSummary(**summary),
        )
        try:
            from app.db.mongo import get_database
            db = await get_database()
            await db[settings.mongo_scans_collection].update_one(
                {"_id": ObjectId(scan_id)},
                {"$set": {"summary_version": 4}},
            )
        except Exception:
            pass
        return summary

    async def _system_links(self) -> dict[str, str]:
        """target id -> id of the inventory system it reports for; empty on any error."""
        from app.services.inventory_system_service import get_inventory_system_service

        try:
            return await (await get_inventory_system_service().repo()).target_links()
        except Exception:  # noqa: BLE001 - the target list stands without the links
            log.warning("scan_service.system_links_failed", exc_info=True)
            return {}

    async def list_targets(
        self,
        type_filter: str | None = None,
        group_filter: str | None = None,
        limit: int = 50,
        offset: int = 0,
        include_systems: bool = True,
        retired: bool | None = False,
    ) -> tuple[int, list[dict[str, Any]]]:
        """Targets, newest first. ``include_systems=False`` leaves out the ones an inventory system holds;
        ``retired``: False leaves retired targets out, True lists only them, None both."""
        links = await self._system_links()
        total, items = await self.target_repo.list_targets(
            type_filter=type_filter, group_filter=group_filter, limit=limit, offset=offset,
            exclude_ids=None if include_systems else list(links), retired=retired,
        )
        for item in items:
            item["system_id"] = links.get(str(item.get("target_id") or item.get("_id") or ""))
        # Denormalized fields are on the target documents; fill defaults for un-migrated ones
        for item in items:
            item.setdefault("latest_summary", None)
            item.setdefault("latest_scan_id", None)
            item.setdefault("has_running_scan", False)
            item.setdefault("running_scan_id", None)
            item.setdefault("running_scan_status", None)
        return total, items

    async def get_target(self, target_id: str) -> dict[str, Any] | None:
        target = await self.target_repo.get(target_id)
        if target:
            target["system_id"] = (await self._system_links()).get(target_id)
            latest = await self.scan_repo.get_latest_by_target(target_id)
            if latest:
                target["latest_summary"] = await self._get_deduped_summary(latest)
                target["latest_scan_id"] = str(latest.get("_id", ""))
            target["has_running_scan"] = await self.scan_repo.has_running_scan(target_id)
            if target.get("has_running_scan"):
                result = await self.scan_repo.get_running_scan_id(target_id)
                if result:
                    target["running_scan_id"], target["running_scan_status"] = result
        return target

    async def resolve_target_id(self, raw: str) -> str | None:
        """Resolve a possibly non-canonical target id to the stored ``_id``.

        Accepts percent-encoding variants, scheme-less forms, trailing slashes,
        and (last resort) case differences. Staged so the least-lossy
        normalization wins: each stage must produce exactly ONE candidate to be
        authoritative — e.g. a pasted ``https://ghcr.io/foo/`` resolves to the
        repo target at the scheme-preserving stage even when a scheme-less
        image target ``ghcr.io/foo`` also exists. Ambiguity → ``None``.
        """
        raw = (raw or "").strip()
        if not raw:
            return None
        # Stage 0: exact hit — covers all canonical traffic, no extra queries.
        if await self.target_repo.get(raw) is not None:
            return raw

        stored_ids = await self.target_repo.list_ids()
        if not stored_ids:
            return None

        stages = (
            ("unquoted", _normalize_target_id(raw, strip_scheme=False), False, False),
            ("schemeless", _normalize_target_id(raw, strip_scheme=True), True, False),
            ("casefolded", _normalize_target_id(raw, strip_scheme=True).casefold(), True, True),
        )
        for stage, needle, strip_scheme, casefold in stages:
            if not needle:
                continue
            candidates = []
            for stored in stored_ids:
                key = _normalize_target_id(stored, strip_scheme=strip_scheme)
                if casefold:
                    key = key.casefold()
                if key == needle:
                    candidates.append(stored)
            if len(candidates) == 1:
                return candidates[0]
            if len(candidates) > 1:
                log.warning(
                    "scan_service.target_resolution_ambiguous",
                    raw=raw,
                    stage=stage,
                    candidates=candidates,
                )
                return None
        return None

    async def delete_target(self, target_id: str) -> bool:
        """Delete a target immediately; cascade-clean its scan data in the background.

        Deleting the target row is a single fast document delete, so it runs first —
        the target disappears from listings right away. The child collections (scans,
        findings, SBOM components, layer analyses) can hold millions of rows for a
        long-lived target, so their cleanup runs concurrently as a background task
        instead of blocking the request.
        """
        deleted = await self.target_repo.delete(target_id)
        if not deleted:
            return False
        from app.services.inventory_system_service import get_inventory_system_service

        await get_inventory_system_service().target_deleted(target_id)
        task = asyncio.create_task(self._cleanup_target_data(target_id))
        _target_cleanup_tasks.add(task)
        task.add_done_callback(_target_cleanup_tasks.discard)
        return True

    async def _cleanup_target_data(self, target_id: str) -> None:
        """Delete scans/findings/SBOM components/layer analyses for a (possibly already
        deleted) target_id. Safe to call more than once for the same target_id."""
        start = time.monotonic()
        try:
            if self.rollup_repo is not None:
                await self.rollup_repo.delete_by_target(target_id)
                _bump_rollup_generation()
            findings, sbom, scans, layers = await asyncio.gather(
                self.finding_repo.delete_by_target(target_id),
                self.sbom_repo.delete_by_target(target_id),
                self.scan_repo.delete_by_target(target_id),
                self.layer_repo.delete_by_target(target_id),
            )
            log.info(
                "scan_service.target_cleanup_completed",
                target_id=target_id,
                duration_s=round(time.monotonic() - start, 2),
                findings_deleted=findings,
                sbom_deleted=sbom,
                scans_deleted=scans,
                layers_deleted=layers,
            )
        except Exception as exc:
            log.error("scan_service.target_cleanup_failed", target_id=target_id, error=str(exc))

    async def reconcile_orphaned_target_data(self) -> int:
        """Delete scan data left behind by a crash between the target-row delete and
        the background cascade cleanup finishing. Idempotent; safe to run repeatedly."""
        live_target_ids = set(await self.target_repo.list_ids())
        orphan_ids: set[str] = set()
        for repo in (self.finding_repo, self.sbom_repo, self.scan_repo, self.layer_repo):
            distinct_ids = await repo.collection.distinct("target_id")
            orphan_ids.update(tid for tid in distinct_ids if tid and tid not in live_target_ids)

        if not orphan_ids:
            return 0

        await asyncio.gather(*(self._cleanup_target_data(tid) for tid in orphan_ids))
        return len(orphan_ids)

    async def purge_expired_checks(self, now: datetime | None = None) -> int:
        """Delete checks past their expiry with their findings, SBOM and layer rows."""
        deleted = 0
        for scan_id in await self.scan_repo.list_expired_checks(now or datetime.now(tz=UTC)):
            try:
                if await self.delete_scan(scan_id):
                    deleted += 1
            except Exception:
                log.warning("scan_service.check_purge_failed", scan_id=scan_id, exc_info=True)
        return deleted

    async def purge_scan_history(self, keep: int | None = None, limit: int = 1000) -> int:
        """Delete the scans past the newest ``keep`` completed ones of each target (at most ``limit``).

        ``keep`` defaults to SCA_SCAN_HISTORY_KEEP; 0 keeps every scan. Release scans stay.
        """
        keep = settings.sca_scan_history_keep if keep is None else keep
        if keep <= 0:
            return 0
        scan_ids: list[str] = []
        for target in await self.scan_repo.list_scan_history(keep):
            scan_ids.extend(scans_past_history(target["scans"], keep))
            if len(scan_ids) >= limit:
                break
        deleted = 0
        for scan_id in scan_ids[:limit]:
            try:
                if await self.delete_scan(scan_id):
                    deleted += 1
            except Exception:
                log.warning("scan_service.history_purge_failed", scan_id=scan_id, exc_info=True)
        return deleted

    async def delete_scan(self, scan_id: str) -> bool:
        """Delete a single scan and its associated findings and SBOM components."""
        # Look up the scan to find its target_id before deletion
        scan = await self.scan_repo.get(scan_id)
        target_id = scan.get("target_id") if scan else None

        await self.finding_repo.delete_by_scan(scan_id)
        await self.sbom_repo.delete_by_scan(scan_id)
        await self.layer_repo.delete_by_scan(scan_id)
        deleted = await self.scan_repo.delete(scan_id)
        if self.rollup_repo is not None:
            await self.rollup_repo.delete_by_scan(scan_id)
            _bump_rollup_generation()

        # Decrement the target's scan count and refresh denormalized state
        if deleted and target_id and not is_check_target(target_id):
            await self.target_repo.decrement_scan_count(target_id)
            # Re-derive latest scan state after deletion
            latest = await self.scan_repo.get_latest_by_target(target_id)
            if latest:
                summary = await self._get_deduped_summary(latest)
                await self.target_repo.update_scan_state(
                    target_id, latest_summary=summary,
                    latest_scan_id=str(latest.get("_id", "")),
                )
            else:
                await self.target_repo.update_scan_state(target_id, None, None)

        return deleted

    async def list_scans(
        self,
        target_id: str | None = None,
        status: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[int, list[dict[str, Any]]]:
        total, items = await self.scan_repo.list_all(
            target_id=target_id, status=status, limit=limit, offset=offset
        )
        # Enrich with target name, repository_url + deduped summary
        for item in items:
            tid = item.get("target_id")
            if tid and (not item.get("target_name") or not item.get("repository_url")):
                target = await self.target_repo.get(tid)
                if target:
                    if not item.get("target_name"):
                        item["target_name"] = target.get("name") or tid
                    if not item.get("repository_url") and target.get("repository_url"):
                        item["repository_url"] = target["repository_url"]
            if item.get("status") == "completed":
                item["summary"] = await self._get_deduped_summary(item)
        return total, items

    async def get_scan(self, scan_id: str) -> dict[str, Any] | None:
        scan = await self.scan_repo.get(scan_id)
        if scan:
            tid = scan.get("target_id")
            if tid:
                target = await self.target_repo.get(tid)
                if target:
                    if not scan.get("target_name"):
                        scan["target_name"] = target.get("name") or tid
                    if not scan.get("repository_url") and target.get("repository_url"):
                        scan["repository_url"] = target["repository_url"]
            scan["summary"] = await self._get_deduped_summary(scan)
        return scan

    async def get_layer_analysis(self, scan_id: str) -> dict[str, Any] | None:
        """Get Dive layer analysis for a scan."""
        return await self.layer_repo.get_by_scan(scan_id)

    async def list_scan_ai_analyses(self, limit: int = 20, offset: int = 0) -> dict[str, Any]:
        """List scans that have at least one AI analysis, newest analysis first."""
        from app.db.mongo import get_database
        db = await get_database()
        coll = db[settings.mongo_scans_collection]
        query = {"ai_analysis": {"$ne": None}, "target_id": not_check_target()}
        try:
            total = await coll.count_documents(query)
            cursor = (
                coll.find(query, {
                    "_id": 1,
                    "target_id": 1,
                    "target_name": 1,
                    "commit_sha": 1,
                    "image_ref": 1,
                    "ai_analysis": 1,
                    "ai_analyses": 1,
                })
                .sort("ai_analysis.generatedAt", -1)
                .skip(offset)
                .limit(limit)
            )
            items: list[dict[str, Any]] = []
            async for doc in cursor:
                ai = doc.get("ai_analysis") or {}
                items.append({
                    "type": "scan",
                    "scan_id": str(doc.get("_id", "")),
                    "target_id": doc.get("target_id"),
                    "target_name": doc.get("target_name"),
                    "commit_sha": doc.get("commit_sha"),
                    "image_ref": doc.get("image_ref"),
                    "provider": ai.get("provider"),
                    "model": ai.get("model"),
                    "language": ai.get("language"),
                    "summary": ai.get("summary", ""),
                    "timestamp": ai.get("generatedAt"),
                    "triggeredBy": ai.get("triggeredBy"),
                    "tokenUsage": ai.get("tokenUsage"),
                    "analysisCount": len(doc.get("ai_analyses") or []),
                })
            return {"items": items, "total": total, "limit": limit, "offset": offset}
        except Exception:
            return {"items": [], "total": 0, "limit": limit, "offset": offset}

    async def save_scan_ai_analysis(self, scan_id: str, assessment: dict[str, Any]) -> bool:
        """Append an AI analysis to the scan's ai_analyses array and mirror into ai_analysis."""
        from app.db.mongo import get_database
        db = await get_database()
        try:
            oid = ObjectId(scan_id)
        except Exception:
            return False
        result = await db[settings.mongo_scans_collection].update_one(
            {"_id": oid},
            [
                {
                    "$set": {
                        "ai_analyses": {
                            "$concatArrays": [
                                {"$cond": [{"$isArray": "$ai_analyses"}, "$ai_analyses", []]},
                                [assessment],
                            ]
                        },
                        "ai_analysis": assessment,
                    }
                }
            ],
        )
        return result.modified_count > 0

    async def save_attack_chain(self, scan_id: str, narrative: dict[str, Any]) -> bool:
        """Append a Cross-CVE Attack Chain narrative to the scan's attack_chains array and
        mirror it into attack_chain (latest). Same MongoDB pattern as save_scan_ai_analysis.
        """
        from app.db.mongo import get_database
        db = await get_database()
        try:
            oid = ObjectId(scan_id)
        except Exception:
            return False
        result = await db[settings.mongo_scans_collection].update_one(
            {"_id": oid},
            [
                {
                    "$set": {
                        "attack_chains": {
                            "$concatArrays": [
                                {"$cond": [{"$isArray": "$attack_chains"}, "$attack_chains", []]},
                                [narrative],
                            ]
                        },
                        "attack_chain": narrative,
                    }
                }
            ],
        )
        return result.modified_count > 0

    async def get_scan_findings(
        self,
        scan_id: str,
        severity: str | None = None,
        limit: int = 100,
        offset: int = 0,
        include_dismissed: bool = False,
    ) -> tuple[int, list[dict[str, Any]]]:
        # Lazy severity override for scans completed before the override was added
        await self._lazy_severity_override(scan_id)

        total, items = await self.finding_repo.list_by_scan(
            scan_id, severity=severity, limit=limit, offset=offset, include_dismissed=include_dismissed
        )

        # Lazy fix-version correction for scans completed before the correction pass was added.
        # Detect any findings with downgrade fix versions and correct them now.
        needs_correction = [
            item for item in items
            if item.get("fix_version") and item.get("package_version") and item.get("vulnerability_id")
            and self._is_downgrade(item.get("package_version", ""), item.get("fix_version", ""))
        ]
        if needs_correction:
            # Convert dicts to ScanFindingDocument-like objects for the correction method
            from app.models.scan import ScanFindingDocument as SFD
            docs = [
                SFD(
                    scan_id=str(item.get("scan_id", scan_id)),
                    target_id=str(item.get("target_id", "")),
                    scanner=item.get("scanner", ""),
                    package_name=item.get("package_name", ""),
                    package_version=item.get("package_version", ""),
                    vulnerability_id=item.get("vulnerability_id"),
                    fix_version=item.get("fix_version"),
                    package_type=item.get("package_type", ""),
                    severity=item.get("severity", "unknown"),
                )
                for item in needs_correction
            ]
            await self._fix_downgrade_fix_versions(scan_id, docs)
            # Re-fetch with corrected data
            total, items = await self.finding_repo.list_by_scan(
                scan_id, severity=severity, limit=limit, offset=offset, include_dismissed=include_dismissed
            )

        # Read-time enrichment: surface advisory unaffected/patched versions as a
        # fix hint (always fresh from the vuln DB; never persisted on the finding).
        await self._enrich_advisory_fix_versions(items)

        return total, items

    async def _enrich_advisory_fix_versions(self, items: list[dict[str, Any]]) -> None:
        """Attach `advisory_fix_versions` to each finding from the vuln DB advisory.

        For every finding with a `vulnerability_id`, look up the matching
        vulnerability document and collect the `unaffectedVersions` +
        `patchedVersions` of the impacted-products entry whose product matches
        the finding's package (see `advisory_fixed_versions`). Read-only — the
        value is not written back to the finding document.
        """
        from app.db.mongo import get_database

        ids = {item.get("vulnerability_id") for item in items if item.get("vulnerability_id")}
        if not ids:
            return

        db = await get_database()
        vuln_col = db[settings.mongo_vulnerabilities_collection]
        try:
            cursor = vuln_col.find(
                {"_id": {"$in": list(ids)}},
                {"_id": 1, "impactedProducts": 1, "impacted_products": 1},
            )
        except Exception as exc:  # pragma: no cover - defensive
            log.warning("scan_service.advisory_fix_lookup_failed", error=str(exc))
            return

        # vuln_id -> list of impacted-product entries (camelCase preferred)
        impacted_by_vuln: dict[str, list[dict[str, Any]]] = {}
        async for doc in cursor:
            entries = doc.get("impactedProducts") or doc.get("impacted_products") or []
            if isinstance(entries, list):
                impacted_by_vuln[doc["_id"]] = entries

        if not impacted_by_vuln:
            return

        for item in items:
            vuln_id = item.get("vulnerability_id")
            entries = impacted_by_vuln.get(vuln_id) if vuln_id else None
            if not entries:
                continue
            fixed = advisory_fixed_versions(entries, item.get("package_name", ""))
            if fixed:
                item["advisory_fix_versions"] = fixed

    async def _lazy_severity_override(self, scan_id: str) -> None:
        """One-time severity override for existing scans that predate the override feature."""
        from app.db.mongo import get_database
        db = await get_database()
        scan_col = db[settings.mongo_scans_collection]
        scan_doc = await scan_col.find_one({"_id": ObjectId(scan_id)}, {"severity_overridden": 1})
        if not scan_doc or scan_doc.get("severity_overridden"):
            return
        # Fetch all findings for this scan, build ScanFindingDocument objects, run override
        _, all_items = await self.finding_repo.list_by_scan(scan_id, limit=10000)
        docs = [
            ScanFindingDocument(
                scan_id=str(item.get("scan_id", scan_id)),
                target_id=str(item.get("target_id", "")),
                scanner=item.get("scanner", ""),
                package_name=item.get("package_name", ""),
                package_version=item.get("package_version", ""),
                vulnerability_id=item.get("vulnerability_id"),
                fix_version=item.get("fix_version"),
                package_type=item.get("package_type", ""),
                severity=item.get("severity", "unknown"),
                cvss_score=item.get("cvss_score"),
            )
            for item in all_items
        ]
        await self._override_severity_from_vuln_db(scan_id, docs)
        # Mark as done + invalidate summary cache
        await scan_col.update_one(
            {"_id": ObjectId(scan_id)},
            {"$set": {"severity_overridden": True, "summary_version": 0}},
        )

    @staticmethod
    def _is_downgrade(package_version: str, fix_version: str) -> bool:
        """Return True if fix_version major is less than package_version major."""
        try:
            return int(fix_version.split(".")[0]) < int(package_version.split(".")[0])
        except (ValueError, IndexError):
            return False

    async def get_global_findings(
        self,
        search: str | None = None,
        severity: str | None = None,
        target_id: str | None = None,
        sort_by: str = "cvss_score",
        sort_order: str = "desc",
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[int, list[dict[str, Any]]]:
        """Get consolidated findings from the latest completed scan of each target."""
        scan_ids = await self.scan_repo.get_latest_completed_scan_ids(target_id=target_id)
        if not scan_ids:
            return 0, []
        params = {
            "search": search, "severity": severity, "sort_by": sort_by,
            "sort_order": sort_order, "limit": limit, "offset": offset,
        }
        if await self._rollup_ready(scan_ids):
            key = _cache_key(scan_ids, "findings", tuple(sorted(params.items())))
            cached = _cache_get(key)
            if cached is not None:
                return cached
            try:
                result = await self.rollup_repo.list_consolidated(scan_ids, **params)
                await self._attach_finding_urls(result[1])
            except PyMongoError as exc:
                log.warning("scan_service.rollup_findings_failed", error=str(exc))
            else:
                _cache_put(key, result)
                return result
        return await self.finding_repo.list_across_scans_consolidated(scan_ids, **params)

    # --- Findings rollup (scan_findings_current) ---

    async def refresh_findings_rollup(self, target_id: str, scan_id: str) -> None:
        """The target's rollup rows become those of ``scan_id``, its latest completed scan.

        Stamps the scan (``findings_rollup``) and takes the stamp off the
        target's other scans, so a stamp always means "these rows are in".
        Fail-soft: without rows the next read fills them in or takes the old path.
        """
        if self.rollup_repo is None:
            return
        lock = _rollup_locks.setdefault(target_id, asyncio.Lock())
        try:
            async with lock:
                findings = [
                    f async for f in self.finding_repo.collection.find(
                        {"scan_id": scan_id, "package_type": {"$nin": list(NON_VULN_TYPES)}}, FINDING_PROJECTION,
                    )
                ]
                await self.rollup_repo.replace_target(target_id, rollup_rows(findings, target_id, scan_id))
                oid = ObjectId(scan_id)
                await self.scan_repo.collection.update_many(
                    {"target_id": target_id, "_id": {"$ne": oid}, "findings_rollup": {"$exists": True}},
                    {"$unset": {"findings_rollup": ""}},
                )
                await self.scan_repo.collection.update_one({"_id": oid}, {"$set": {"findings_rollup": ROLLUP_VERSION}})
        except Exception:  # noqa: BLE001 - the rollup is a cache of scan_findings
            log.warning("scan_service.rollup_refresh_failed", target_id=target_id, scan_id=scan_id, exc_info=True)
        finally:
            _bump_rollup_generation()

    async def _unrolled_scans(self, scan_ids: list[str]) -> list[dict[str, Any]]:
        """The scans among ``scan_ids`` whose rollup rows are not (or not in this version) there."""
        object_ids = [ObjectId(s) for s in scan_ids if ObjectId.is_valid(s)]
        cursor = self.scan_repo.collection.find(
            {"_id": {"$in": object_ids}, "findings_rollup": {"$ne": ROLLUP_VERSION}},
            {"target_id": 1},
        )
        return [doc async for doc in cursor]

    async def _rollup_ready(self, scan_ids: list[str]) -> bool:
        """Whether the rollup holds every one of these scans, filling in a few if not."""
        if self.rollup_repo is None or not scan_ids:
            return False
        try:
            missing = await self._unrolled_scans(scan_ids)
        except Exception as exc:  # noqa: BLE001
            log.warning("scan_service.rollup_check_failed", error=str(exc))
            return False
        if not missing:
            return True
        if len(missing) > ROLLUP_LAZY_LIMIT:
            self.start_rollup_backfill()
            return False
        for doc in missing:
            await self.refresh_findings_rollup(str(doc.get("target_id") or ""), str(doc["_id"]))
        return True

    def start_rollup_backfill(self) -> None:
        """Fill the rollup for every latest scan without rows, once, in the background."""
        global _rollup_backfill_task
        if self.rollup_repo is None or (_rollup_backfill_task is not None and not _rollup_backfill_task.done()):
            return
        _rollup_backfill_task = asyncio.create_task(self.backfill_findings_rollup())

    async def backfill_findings_rollup(self) -> int:
        """Rollup rows for every target's latest completed scan that has none. Returns how many."""
        if self.rollup_repo is None:
            return 0
        start = time.monotonic()
        try:
            missing = await self._unrolled_scans(await self.scan_repo.get_latest_completed_scan_ids())
        except Exception as exc:  # noqa: BLE001
            log.warning("scan_service.rollup_backfill_failed", error=str(exc))
            return 0
        for doc in missing:
            await self.refresh_findings_rollup(str(doc.get("target_id") or ""), str(doc["_id"]))
        if missing:
            log.info(
                "scan_service.rollup_backfilled", scans=len(missing), duration_s=round(time.monotonic() - start, 1),
            )
        return len(missing)

    async def _coverage_finding_pairs(self, scan_ids: list[str]) -> list[tuple[str, str]]:
        """``(vulnerability_id, scan_id)`` of every finding with an id in these scans.

        Package vulnerabilities come from the rollup when it holds every scan;
        the other kinds (malicious indicators, SAST, secrets, compliance) are
        few and read through the (scan_id, package_type) index.
        """
        if await self._rollup_ready(scan_ids):
            pairs = await self.rollup_repo.vulnerability_scan_pairs(scan_ids)
            query: dict[str, Any] = {
                "scan_id": {"$in": scan_ids},
                "package_type": {"$in": list(NON_VULN_TYPES)},
                "vulnerability_id": {"$ne": None},
            }
        else:
            pairs = []
            query = {"scan_id": {"$in": scan_ids}, "vulnerability_id": {"$ne": None}}
        async for f in self.finding_repo.collection.find(query, {"vulnerability_id": 1, "scan_id": 1}):
            vid, sid = f.get("vulnerability_id"), f.get("scan_id")
            if isinstance(vid, str) and vid and isinstance(sid, str):
                pairs.append((vid, sid))
        return pairs

    def current_views_changed(self) -> None:
        """Targets were retired or brought back: drop what caches the current scans."""
        from app.services.stack_index import invalidate_stack_index

        invalidate_coverage_state()
        invalidate_stack_index()
        _bump_rollup_generation()

    async def set_target_retired(self, target_id: str, retired: bool) -> bool:
        """Retire a target by hand or bring it back. False when nothing changed."""
        changed = await self.target_repo.set_retired(
            [target_id], datetime.now(UTC) if retired else None, "manual" if retired else None,
        )
        if changed:
            self.current_views_changed()
        return bool(changed)

    async def _attach_finding_urls(self, items: list[dict[str, Any]]) -> None:
        """Advisory URLs for one page of the consolidated list, read from ``scan_findings``.

        The rollup rows leave them out (they are most of a row's size); one
        query per page, each key in one of its scans, through the scan_id index.
        """
        clauses = []
        for item in items:
            targets = item.get("targets") or []
            if not targets:
                continue
            clauses.append({
                "scan_id": targets[0].get("scan_id"),
                **{key: item.get(key) for key in ("vulnerability_id", "package_name", "package_version")},
            })
        if not clauses:
            return
        found: dict[tuple[Any, Any, Any], list[str]] = {}
        cursor = self.finding_repo.collection.find(
            {"$or": clauses, "urls.0": {"$exists": True}},
            {"_id": 0, "vulnerability_id": 1, "package_name": 1, "package_version": 1, "urls": 1},
        )
        async for f in cursor:
            key = (f.get("vulnerability_id"), f.get("package_name"), f.get("package_version"))
            if key not in found and isinstance(f.get("urls"), list):
                found[key] = [u for u in f["urls"] if isinstance(u, str)]
        for item in items:
            item["urls"] = found.get((item.get("vulnerability_id"), item.get("package_name"), item.get("package_version")), [])

    async def get_latest_completed_scan_ids(
        self, target_id: str | None = None
    ) -> list[str]:
        """Get the latest completed scan ID for each target."""
        return await self.scan_repo.get_latest_completed_scan_ids(target_id=target_id)

    async def _load_coverage_state(self) -> CoverageState:
        """The latest completed scan per target, read once and cached.

        Module-level and shared by every ``ScanService`` (one is built per
        request): the dashboard asks for the coverage maps, the today summary,
        the attention panel and the advisories page at the same time, and all
        of them read the same state. A lock keeps a cold cache from being built
        by each of them.
        """
        global _coverage_state, _coverage_state_at
        if _coverage_state is not None and time.monotonic() - _coverage_state_at < COVERAGE_CACHE_SECONDS:
            return _coverage_state
        async with _coverage_lock:
            if _coverage_state is not None and time.monotonic() - _coverage_state_at < COVERAGE_CACHE_SECONDS:
                return _coverage_state
            state = await self._build_coverage_state()
            _coverage_state, _coverage_state_at = state, time.monotonic()
            return state

    async def _build_coverage_state(self) -> CoverageState:
        from app.services.inventory_matcher import _slug
        from app.services.sbom_ecosystem import allowed_vendor_slugs

        state = CoverageState()
        scan_ids = await self.scan_repo.get_latest_completed_scan_ids()
        if not scan_ids:
            return state

        # created_at + target name per scan, for "most recent" selection and the
        # target-name label on each chip.
        try:
            object_ids = [ObjectId(s) for s in scan_ids if ObjectId.is_valid(s)]
            async for doc in self.scan_repo.collection.find(
                {"_id": {"$in": object_ids}},
                {"created_at": 1, "target_name": 1, "target_id": 1},
            ):
                sid = str(doc["_id"])
                state.created[sid] = doc.get("created_at") or _EPOCH
                label = doc.get("target_name") or doc.get("target_id")
                if isinstance(label, str) and label:
                    state.scan_targets[sid] = label
        except Exception as exc:  # noqa: BLE001 - coverage is best-effort
            log.warning("scan_service.coverage_created_lookup_failed", error=str(exc))

        try:
            for vid, sid in await self._coverage_finding_pairs(scan_ids):
                state.cve_scan[vid] = state.newer(state.cve_scan.get(vid), sid)
        except Exception as exc:  # noqa: BLE001
            log.warning("scan_service.coverage_findings_failed", error=str(exc))

        # SBOM components keyed by package slug, with what the version check
        # needs. Several scanners report the same package: one entry per
        # (slug, name, version, purl, scan).
        try:
            seen: set[tuple[str, str, str, str, str]] = set()
            versions_per: dict[tuple[str, str], set[str]] = {}
            capped: set[tuple[str, str]] = set()
            async for c in self.sbom_repo.collection.find(
                {"scan_id": {"$in": scan_ids}},
                {"name": 1, "version": 1, "scan_id": 1, "purl": 1, "type": 1},
            ):
                name = c.get("name")
                version = c.get("version")
                sid = c.get("scan_id")
                if not (isinstance(name, str) and name and isinstance(version, str) and version
                        and isinstance(sid, str)):
                    continue
                slug = _slug(name)
                if not slug:
                    continue
                purl = c.get("purl") if isinstance(c.get("purl"), str) else ""
                ptype = c.get("type") if isinstance(c.get("type"), str) else ""
                key = (slug, name, version, purl or ptype, sid)
                if key in seen:
                    continue
                versions = versions_per.setdefault((slug, sid), set())
                if version not in versions and len(versions) >= COVERAGE_MAX_VERSIONS_PER_SLUG_SCAN:
                    capped.add((slug, sid))
                    continue
                versions.add(version)
                seen.add(key)
                state.sbom_by_slug.setdefault(slug, []).append(IndexedComponent(
                    name=name,
                    version=version,
                    allowed=allowed_vendor_slugs(purl or None, name, ptype or None),
                    scan_id=sid,
                ))
            if capped:
                log.warning(
                    "scan_service.coverage_versions_capped",
                    count=len(capped),
                    limit=COVERAGE_MAX_VERSIONS_PER_SLUG_SCAN,
                    sample=sorted(capped)[:5],
                )
        except Exception as exc:  # noqa: BLE001
            log.warning("scan_service.coverage_sbom_failed", error=str(exc))
        return state

    async def get_dashboard_coverage(self) -> dict[str, dict[str, str]]:
        """Compact cross-reference maps for the dashboard / advisories SCA highlight.

        Returns ``{"cveScan": {cve_id: scanId}, "scanTargets": {scanId: targetName}}``:
        ``cveScan`` maps each finding's ``vulnerability_id`` in the latest
        completed scan per target to the **most-recent** scan that found it. SBOM
        hits are not in here: a package name says nothing about the version, so
        the CVE rows carry a version-checked ``sbomScanId`` instead
        (:meth:`sbom_version_hits`). Cached for 5 min.
        """
        state = await self._load_coverage_state()
        return {"cveScan": state.cve_scan, "scanTargets": state.scan_targets}

    async def sbom_version_hits(self, vuln_docs: Iterable[Mapping[str, Any]]) -> dict[str, str]:
        """vuln_id -> most-recent scan whose SBOM ships a package at an affected version.

        Each document needs ``vuln_id`` and its impacted products
        (``impactedProducts``, else ``impacted_products``). Same rule as the sbom
        pass of :meth:`affected_scan_targets_for_vuln` (version inside the
        advisory's range, registry packages only for a fitting vendor), run
        against the cached SBOM index of the latest completed scan per target:
        no MongoDB query per CVE. Fail-soft: any error means no hits.
        """
        from app.services.sbom_ecosystem import affected_entries_by_slug, component_in_affected_range

        try:
            state = await self._load_coverage_state()
            if not state.sbom_by_slug:
                return {}
            hits: dict[str, str] = {}
            memo: dict[tuple[str, tuple[str, ...]], bool] = {}
            deadline = time.monotonic() + SBOM_HITS_BUDGET_SECONDS
            for doc in vuln_docs:
                if time.monotonic() > deadline:
                    # Runs on the event loop: past the budget the remaining
                    # rows get no SBOM chip instead of stalling every request.
                    log.warning("scan_service.sbom_version_hits_budget_exceeded", hits=len(hits))
                    break
                vuln_id = doc.get("vuln_id") or doc.get("vulnId")
                if not isinstance(vuln_id, str) or not vuln_id:
                    continue
                impacted = doc.get("impactedProducts") or doc.get("impacted_products")
                if not isinstance(impacted, list) or not impacted:
                    continue
                entries_by_slug, _ = affected_entries_by_slug(impacted)
                best: str | None = None
                for slug in entries_by_slug.keys() & state.sbom_by_slug.keys():
                    for comp in state.sbom_by_slug[slug]:
                        if comp.scan_id == best:
                            continue
                        if component_in_affected_range(
                            entries_by_slug,
                            name=comp.name,
                            version=comp.version,
                            slug=slug,
                            allowed=comp.allowed,
                            memo=memo,
                        ):
                            best = state.newer(best, comp.scan_id)
                if best:
                    hits[vuln_id] = best
            return hits
        except Exception as exc:  # noqa: BLE001 - never break the dashboard
            log.warning("scan_service.sbom_version_hits_failed", error=str(exc))
            return {}

    async def sbom_vulnerability_ids(self, vuln_collection: Any = None) -> set[str]:
        """Every vulnerability with a package of a latest scan's SBOM at a version it covers.

        The SBOM side of the vulnerability list's **Only my stack** filter
        (app/services/stack_index.py, cached there): the rule of
        :meth:`sbom_version_hits`, but from the packages towards the advisories.
        One indexed ``product_slugs $in`` query per batch of package slugs, the
        version check in Python. Rejected records count for nothing.
        """
        from app.services.sbom_ecosystem import affected_entries_by_slug, component_in_affected_range
        from app.services.vulnerability_service import _get_impacted_products_or_build

        state = await self._load_coverage_state()
        if not state.sbom_by_slug:
            return set()
        if vuln_collection is None:
            from app.db.mongo import get_database

            vuln_collection = (await get_database())[settings.mongo_vulnerabilities_collection]
        hits: set[str] = set()
        memo: dict[tuple[str, tuple[str, ...]], bool] = {}
        slugs = sorted(state.sbom_by_slug)
        read = 0
        for start in range(0, len(slugs), _LOCAL_MATCH_SLUG_BATCH):
            batch = slugs[start:start + _LOCAL_MATCH_SLUG_BATCH]
            cursor = vuln_collection.find(
                {"product_slugs": {"$in": batch}}, {**_LOCAL_MATCH_PROJECTION, "rejected": 1},
            )
            try:
                cursor = cursor.max_time_ms(_STACK_SBOM_TIMEOUT_MS)
            except AttributeError:
                pass
            async for doc in cursor:
                read += 1
                if read % 200 == 0:
                    await asyncio.sleep(0)  # long runs must not hold the event loop
                vuln_id = doc.get("_id")
                if not isinstance(vuln_id, str) or doc.get("rejected"):
                    continue
                entries, _ = affected_entries_by_slug(_get_impacted_products_or_build(doc))
                if any(
                    component_in_affected_range(
                        entries, name=comp.name, version=comp.version, slug=slug, allowed=comp.allowed, memo=memo,
                    )
                    for slug in entries.keys() & state.sbom_by_slug.keys()
                    for comp in state.sbom_by_slug[slug]
                ):
                    hits.add(vuln_id)
        return hits

    async def get_badge_counts(self) -> dict[str, int]:
        """Return lightweight counts for tab badges (findings, SBOM, licenses, alerts).

        The licenses badge counts SPDX **atoms**, not raw license strings —
        a component declared as ``"MIT OR Apache-2.0"`` contributes two
        atoms to the badge so the number matches the row count on the
        Licenses tab (which does the same split via
        ``LicenseComplianceService.get_license_overview`` →
        ``split_spdx_expression``). Without this split, compound
        expressions inflated the badge — observed mismatch was
        524 (raw) vs 495 (atom) on production data.
        """
        from app.services.license_compliance_service import split_spdx_expression

        scan_ids = await self.scan_repo.get_latest_completed_scan_ids()
        if not scan_ids:
            return {"findings": 0, "sbom": 0, "licenses": 0, "alerts": 0}
        key = _cache_key(scan_ids, "badges")
        cached = _cache_get(key)
        if cached is not None:
            return dict(cached)
        counts = await self._badge_counts(scan_ids, split_spdx_expression)
        _cache_put(key, dict(counts))
        return counts

    async def _findings_count(self, scan_ids: list[str]) -> int:
        if await self._rollup_ready(scan_ids):
            try:
                return await self.rollup_repo.count_consolidated(scan_ids)
            except PyMongoError as exc:
                log.warning("scan_service.rollup_count_failed", error=str(exc))
        return await self.finding_repo.count_consolidated(scan_ids)

    async def _badge_counts(self, scan_ids: list[str], split_spdx_expression: Any) -> dict[str, int]:
        findings_count, sbom_count, raw_licenses, alerts_count = await asyncio.gather(
            self._findings_count(scan_ids),
            self.sbom_repo.count_consolidated(scan_ids),
            self.sbom_repo.list_distinct_raw_licenses(scan_ids),
            self.finding_repo.count_alerts_consolidated(scan_ids),
        )
        license_atoms: set[str] = set()
        for expr in raw_licenses:
            for atom in split_spdx_expression(expr):
                license_atoms.add(atom)
        return {
            "findings": findings_count,
            "sbom": sbom_count,
            "licenses": len(license_atoms),
            "alerts": alerts_count,
        }

    async def get_global_alerts(
        self,
        *,
        search: str | None = None,
        severity: str | None = None,
        category: str | None = None,
        target_id: str | None = None,
        sort_by: str = "severity",
        sort_order: str = "desc",
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[int, list[dict[str, Any]]]:
        """Aggregate malicious-indicator findings from the latest completed scan of each target."""
        scan_ids = await self.scan_repo.get_latest_completed_scan_ids(target_id=target_id)
        if not scan_ids:
            return 0, []
        return await self.finding_repo.list_alerts_across_scans(
            scan_ids,
            search=search,
            severity=severity,
            category=category,
            sort_by=sort_by,
            sort_order=sort_order,
            limit=limit,
            offset=offset,
        )

    async def get_global_sbom(
        self,
        search: str | None = None,
        type_filter: str | None = None,
        target_id: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[int, list[dict[str, Any]]]:
        """Get consolidated SBOM components from the latest completed scan of each target."""
        scan_ids = await self.scan_repo.get_latest_completed_scan_ids(target_id=target_id)
        if not scan_ids:
            return 0, []
        return await self.sbom_repo.list_across_scans_consolidated(
            scan_ids, search=search, type_filter=type_filter, limit=limit, offset=offset
        )

    async def get_sbom_facets(
        self, target_id: str | None = None
    ) -> dict[str, list[tuple[str, int]]]:
        """Return ecosystem/license/type facet counts across all latest-completed-scan components."""
        scan_ids = await self.scan_repo.get_latest_completed_scan_ids(target_id=target_id)
        if not scan_ids:
            return {"ecosystems": [], "licenses": [], "types": []}
        return await self.sbom_repo.get_consolidated_facets(scan_ids)

    async def get_scan_sbom(
        self,
        scan_id: str,
        search: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[int, list[dict[str, Any]]]:
        return await self.sbom_repo.list_by_scan(scan_id, search=search, limit=limit, offset=offset)

    async def export_sbom(
        self, scan_id: str, fmt: str, *, include_vulnerabilities: bool = False,
    ) -> tuple[dict[str, Any], str]:
        """Build SBOM document in the requested format. Returns (document, filename).

        ``include_vulnerabilities`` (CycloneDX only) adds the scan's
        vulnerability findings, dismissed ones left out, with the CWEs of
        Hecate's records of them.
        """
        from app.services.sbom_export import build_cyclonedx_json, build_spdx_json
        from app.services.vex_export import MAX_EXPORT_FINDINGS

        scan = await self.scan_repo.get(scan_id)
        if not scan:
            raise ValueError(f"Scan {scan_id} not found")

        target = await self.target_repo.get(scan.get("target_id", ""))
        components = await self.sbom_repo.list_all_by_scan(scan_id)

        target_name = (target.get("name", "") if target else scan.get("target_name", "unknown"))
        safe_name = target_name.replace("/", "-").replace(":", "-").replace(" ", "-")
        date_str = datetime.now(tz=UTC).strftime("%Y%m%d")

        if fmt == "spdx-json":
            doc = build_spdx_json(scan, target, components)
            filename = f"{safe_name}-sbom-{date_str}.spdx.json"
        elif include_vulnerabilities:
            _, findings = await self.finding_repo.list_by_scan(
                scan_id, limit=MAX_EXPORT_FINDINGS, include_dismissed=False,
            )
            cwes = await self._cwes_for_vulnerabilities(
                {f["vulnerability_id"] for f in findings if isinstance(f.get("vulnerability_id"), str)}
            )
            doc = build_cyclonedx_json(scan, target, components, findings=findings, cwes=cwes)
            filename = f"{safe_name}-sbom-vulnerabilities-{date_str}.cdx.json"
        else:
            doc = build_cyclonedx_json(scan, target, components)
            filename = f"{safe_name}-sbom-{date_str}.cdx.json"

        return doc, filename

    async def _cwes_for_vulnerabilities(self, ids: set[str]) -> dict[str, list[str]]:
        """vulnerability id -> CWE ids from the vulnerability records; empty on any error.

        Indexed ``_id`` lookups with a server-side time limit (the collection is
        tens of GB); an export without CWEs beats a failed one.
        """
        from app.db.mongo import get_database

        if not ids:
            return {}
        out: dict[str, list[str]] = {}
        try:
            db = await get_database()
            cursor = db[settings.mongo_vulnerabilities_collection].find(
                {"_id": {"$in": sorted(ids)}}, {"_id": 1, "cwes": 1},
            ).max_time_ms(5000)
            async for doc in cursor:
                cwes = [c for c in doc.get("cwes") or [] if isinstance(c, str)]
                if cwes:
                    out[str(doc["_id"])] = cwes
        except Exception as exc:  # noqa: BLE001 - fail-soft, see docstring
            log.warning("scan_service.export_cwe_lookup_failed", error=str(exc))
        return out

    async def export_findings_sonarqube(
        self, scan_id: str, file_path_prefix: str = "",
    ) -> tuple[dict[str, Any], str]:
        """Export scan findings as SonarQube external issues JSON. Returns (document, filename).

        ``file_path_prefix`` is prepended to every generated file path so that
        paths like ``Dockerfile`` become ``backend/Dockerfile`` and match the
        files SonarQube has actually indexed.
        """
        scan = await self.scan_repo.get(scan_id)
        if not scan:
            raise ValueError(f"Scan {scan_id} not found")

        _, findings = await self.finding_repo.list_by_scan(scan_id, limit=5000, include_dismissed=False)

        # SonarQube impact severity (new format)
        impact_map = {
            "critical": "HIGH",
            "high": "HIGH",
            "medium": "MEDIUM",
            "low": "LOW",
            "negligible": "LOW",
            "unknown": "LOW",
        }

        # Fallback file paths by package type when package_path is absent
        package_type_files: dict[str, str] = {
            "npm": "package.json",
            "yarn": "yarn.lock",
            "pnpm": "pnpm-lock.yaml",
            "pip": "requirements.txt",
            "pipenv": "Pipfile.lock",
            "poetry": "pyproject.toml",
            "go-module": "go.sum",
            "gomod": "go.sum",
            "cargo": "Cargo.lock",
            "gem": "Gemfile.lock",
            "bundler": "Gemfile.lock",
            "composer": "composer.lock",
            "nuget": "packages.config",
            "maven": "pom.xml",
            "gradle": "build.gradle",
            "pub": "pubspec.lock",
            "hex": "mix.lock",
            "cocoapods": "Podfile.lock",
            "swift": "Package.resolved",
        }

        prefix = file_path_prefix.strip("/")

        rules: dict[str, dict[str, Any]] = {}
        issues: list[dict[str, Any]] = []
        for f in findings:
            vuln_id = f.get("vulnerability_id") or f.get("title") or "unknown"
            raw_sev = f.get("severity", "unknown")
            impact_sev = impact_map.get(raw_sev, "LOW")
            pkg_name = f.get("package_name", "unknown")
            pkg_version = f.get("package_version", "")
            title = f.get("title") or vuln_id

            # Build descriptive message
            parts = [title]
            if pkg_name != "unknown":
                version_str = f" {pkg_version}" if pkg_version else ""
                parts.append(f"in {pkg_name}{version_str}")
            fix = f.get("fix_version")
            if fix:
                parts.append(f"(fix: {fix})")
            message = " ".join(parts)

            # Determine file path — must be repo-relative for SonarQube to index
            file_path = f.get("package_path") or ""
            if not file_path or file_path.startswith("/"):
                pkg_type = (f.get("package_type") or "").lower()
                file_path = package_type_files.get(pkg_type, "Dockerfile")
            if prefix and not file_path.startswith(prefix):
                file_path = f"{prefix}/{file_path}"

            # Collect unique rules (deduplicated by vuln_id)
            if vuln_id not in rules:
                rules[vuln_id] = {
                    "id": vuln_id,
                    "name": title,
                    "description": f.get("description") or title,
                    "engineId": "hecate",
                    "cleanCodeAttribute": "TRUSTWORTHY",
                    "impacts": [
                        {"softwareQuality": "SECURITY", "severity": impact_sev},
                    ],
                }

            issues.append({
                "ruleId": vuln_id,
                "effortMinutes": 30 if impact_sev == "HIGH" else 15,
                "primaryLocation": {
                    "message": message,
                    "filePath": file_path,
                },
            })

        target = await self.target_repo.get(scan.get("target_id", ""))
        target_name = (target.get("name", "") if target else scan.get("target_name", "unknown"))
        safe_name = target_name.replace("/", "-").replace(":", "-").replace(" ", "-")
        date_str = datetime.now(tz=UTC).strftime("%Y%m%d")
        filename = f"{safe_name}-sonarqube-{date_str}.json"

        return {"rules": list(rules.values()), "issues": issues}, filename

    async def find_by_cve(
        self, cve_id: str, limit: int = 50, offset: int = 0
    ) -> tuple[int, list[dict[str, Any]]]:
        return await self.finding_repo.find_by_cve(cve_id, limit=limit, offset=offset)

    async def get_target_sbom_diff(self, target_id: str, list_cap: int = 50) -> dict[str, Any]:
        """SBOM delta for a target, always showing the most recent real change.

        Classifies each component as added (new name+version, name absent
        before), updated (name present in both but a new version), or removed
        (name+version gone, name absent now). Fetches up to
        ``SBOM_DIFF_LOOKBACK_LIMIT + 1`` recent completed scans and walks back
        pairwise (latest vs. its predecessor, then that predecessor vs. its
        own predecessor, ...) until a pair whose SBOM actually differs is
        found, or the lookback window is exhausted. ``changed_scan_id`` /
        ``changed_scan_at`` / ``changed_commit_sha`` describe the newer scan
        of that pair (the scan the diff lists below are about);
        ``previous_scan_id`` / ``previous_scan_at`` its predecessor.
        ``latest_scan_id`` / ``latest_scan_at`` / ``latest_commit_sha`` and
        ``component_total`` always describe the target's true most-recent
        completed scan, regardless of where the changed pair was found. With
        fewer than two completed scans the response is a baseline payload (no
        diff lists).
        """
        recent = await self.scan_repo.get_recent_completed(target_id, n=SBOM_DIFF_LOOKBACK_LIMIT + 1)
        base: dict[str, Any] = {
            "target_id": target_id,
            "latest_scan_id": None,
            "latest_scan_at": None,
            "latest_commit_sha": None,
            "changed_scan_id": None,
            "changed_scan_at": None,
            "changed_commit_sha": None,
            "previous_scan_id": None,
            "previous_scan_at": None,
            "component_total": 0,
            "added_count": 0,
            "removed_count": 0,
            "updated_count": 0,
            "added": [],
            "removed": [],
            "updated": [],
        }
        if not recent:
            return base

        latest = recent[0]
        base["latest_scan_id"] = str(latest.get("_id"))
        base["latest_scan_at"] = latest.get("started_at")
        base["latest_commit_sha"] = latest.get("commit_sha")
        # Default: the changed scan is the latest scan itself. Overwritten
        # below only if an unchanged trailing run pushes it further back.
        base["changed_scan_id"] = base["latest_scan_id"]
        base["changed_scan_at"] = base["latest_scan_at"]
        base["changed_commit_sha"] = base["latest_commit_sha"]

        latest_rows = await self.sbom_repo.list_all_by_scan(str(latest.get("_id")))
        newer_by_name, newer_pairs = _index_sbom_rows(latest_rows)
        base["component_total"] = len(newer_pairs)

        if len(recent) < 2:
            return base

        # Walk back pairwise, reusing each iteration's "older" fetch as the
        # next iteration's "newer" side — every scan's SBOM is fetched at
        # most once regardless of how far back the walk goes.
        newer_scan = latest
        for older_scan in recent[1:]:
            older_rows = await self.sbom_repo.list_all_by_scan(str(older_scan.get("_id")))
            older_by_name, older_pairs = _index_sbom_rows(older_rows)

            added, updated, removed = _classify_sbom_diff(
                newer_by_name, newer_pairs, older_by_name, older_pairs
            )

            if added or updated or removed:
                base["changed_scan_id"] = str(newer_scan.get("_id"))
                base["changed_scan_at"] = newer_scan.get("started_at")
                base["changed_commit_sha"] = newer_scan.get("commit_sha")
                base["previous_scan_id"] = str(older_scan.get("_id"))
                base["previous_scan_at"] = older_scan.get("started_at")
                base["added_count"] = len(added)
                base["updated_count"] = len(updated)
                base["removed_count"] = len(removed)
                base["added"] = added[:list_cap]
                base["updated"] = updated[:list_cap]
                base["removed"] = removed[:list_cap]
                return base

            # No diff for this pair — step back one scan and keep looking.
            newer_scan = older_scan
            newer_by_name, newer_pairs = older_by_name, older_pairs

        # Exhausted the lookback window with no diff anywhere: fall back to
        # the true latest/previous pair so the existing "no changes since the
        # previous scan" copy still applies.
        base["previous_scan_id"] = str(recent[1].get("_id"))
        base["previous_scan_at"] = recent[1].get("started_at")
        return base

    async def affected_scan_targets_for_vuln(
        self,
        vuln_ids: list[str],
        *,
        impacted_products: list[dict[str, Any]] | None = None,
        limit: int = 25,
    ) -> list[dict[str, Any]]:
        """The affected targets, each with its kind and exposure, internet-facing first.

        "Where does the nginx with the RCE run, and is it exposed": the rows of
        :meth:`_affected_scan_target_rows`, with what the target says it is.
        """
        rows = await self._affected_scan_target_rows(vuln_ids, impacted_products=impacted_products, limit=limit)
        return await self._with_target_classification(rows)

    async def _with_target_classification(self, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Add ``kind`` / ``exposure`` from the target documents; internet-facing rows first (stable)."""
        target_ids = list({row["targetId"] for row in rows if row.get("targetId")})
        classes: dict[str, dict[str, Any]] = {}
        if target_ids:
            try:
                cursor = self.target_repo.collection.find({"_id": {"$in": target_ids}}, {"kind": 1, "exposure": 1})
                async for doc in cursor:
                    classes[doc["_id"]] = doc
            except Exception as exc:  # noqa: BLE001 - the rows are still worth showing
                log.warning("scan_service.target_classification_failed", error=str(exc))
        for row in rows:
            doc = classes.get(row.get("targetId"), {})
            row["kind"] = doc.get("kind")
            row["exposure"] = doc.get("exposure")
        rows.sort(key=lambda row: row.get("exposure") != "internet")
        return rows

    async def _affected_scan_target_rows(
        self,
        vuln_ids: list[str],
        *,
        impacted_products: list[dict[str, Any]] | None = None,
        limit: int = 25,
    ) -> list[dict[str, Any]]:
        """Scan targets affected by a CVE, deduped to one row per target+package.

        Mirrors `InventoryService.affected_inventory_for_vuln` for the SCA side:
        powers the "Affected in your scans" block on the vulnerability detail
        page. Two passes, findings first:

        1. **finding** — confirmed scan findings matching the CVE / aliases.
        2. **sbom** — when `impacted_products` is given, the CVE's affected
           packages are also matched against each target's latest-scan SBOM,
           verifying the installed version falls in the CVE's affected range
           (reusing the inventory version matcher). Catches a CVE whose package
           sits in your SBOM but was never flagged because the scan predates the
           advisory. SBOM-only rows carry `matchType="sbom"` and no scanner/fix.

        Resolves each target's name from the (denormalised) scan document,
        falling back to the target document.
        """
        from app.services.inventory_matcher import _slug
        from app.services.sbom_ecosystem import affected_entries_by_slug, component_in_affected_range

        scan_name_cache: dict[str, str | None] = {}
        target_name_cache: dict[str, str | None] = {}

        async def _resolve_target_name(scan_id: str | None, target_id: str) -> str:
            if scan_id:
                if scan_id not in scan_name_cache:
                    scan = await self.scan_repo.get(scan_id)
                    scan_name_cache[scan_id] = scan.get("target_name") if scan else None
                name = scan_name_cache.get(scan_id)
                if name:
                    return name
            if target_id not in target_name_cache:
                target = await self.target_repo.get(target_id)
                target_name_cache[target_id] = target.get("name") if target else None
            return target_name_cache.get(target_id) or target_id

        results: list[dict[str, Any]] = []
        # Tracks (target_id, package-slug) already shown so an SBOM hit never
        # duplicates a confirmed finding for the same package on the same target.
        covered: set[tuple[str, str]] = set()

        # --- Pass 1: confirmed findings ---
        ids = [i for i in {v for v in vuln_ids if v} if i]
        if ids:
            _, findings = await self.finding_repo.find_by_vulnerability_ids(
                ids, limit=max(limit * 4, limit), offset=0
            )
            seen_findings: set[tuple[str, str, str]] = set()
            for f in findings:
                target_id = f.get("target_id") or ""
                pkg = f.get("package_name") or ""
                ver = f.get("package_version") or ""
                key = (target_id, pkg, ver)
                if key in seen_findings:
                    continue
                seen_findings.add(key)
                covered.add((target_id, _slug(pkg)))
                scan_id = str(f.get("scan_id") or "") or None
                target_name = await _resolve_target_name(scan_id, target_id)
                results.append({
                    "scanId": scan_id or "",
                    "targetId": target_id,
                    "targetName": target_name,
                    "packageName": pkg,
                    "packageVersion": ver,
                    "severity": f.get("severity") or "unknown",
                    "scanner": f.get("scanner") or "",
                    "fixVersion": f.get("fix_version"),
                    "cvssScore": f.get("cvss_score"),
                    "matchType": "finding",
                })
                if len(results) >= limit:
                    return results

        # --- Pass 2: SBOM components at an affected version (stale-scan catch) ---
        if not impacted_products:
            return results

        entries_by_slug, candidate_names = affected_entries_by_slug(impacted_products)
        if not entries_by_slug:
            return results

        latest_scan_ids = await self.scan_repo.get_latest_completed_scan_ids()
        components = await self.sbom_repo.find_components_in_scans(
            latest_scan_ids, list(candidate_names)
        )
        seen_sbom: set[tuple[str, str, str]] = set()
        for comp in components:
            name = comp.get("name") or ""
            version = comp.get("version") or ""
            slug = _slug(name)
            if not component_in_affected_range(
                entries_by_slug, name=name, version=version, purl=comp.get("purl"),
                package_type=comp.get("type"), slug=slug,
            ):
                continue
            target_id = comp.get("target_id") or ""
            if (target_id, slug) in covered:
                continue
            key = (target_id, name, version)
            if key in seen_sbom:
                continue
            seen_sbom.add(key)
            scan_id = str(comp.get("scan_id") or "") or None
            target_name = await _resolve_target_name(scan_id, target_id)
            results.append({
                "scanId": scan_id or "",
                "targetId": target_id,
                "targetName": target_name,
                "packageName": name,
                "packageVersion": version,
                "severity": "unknown",
                "scanner": "",
                "fixVersion": None,
                "cvssScore": None,
                "matchType": "sbom",
            })
            if len(results) >= limit:
                break
        return results

    async def get_target_history(
        self, target_id: str, limit: int = 30, since: datetime | None = None, offset: int = 0,
    ) -> list[dict[str, Any]]:
        return await self.scan_repo.get_history(target_id, limit=limit, since=since, offset=offset)

    async def count_target_history(self, target_id: str, since: datetime | None = None) -> int:
        return await self.scan_repo.count_history(target_id, since=since)

    async def compare_scans(
        self, scan_id_a: str, scan_id_b: str
    ) -> dict[str, Any]:
        """Compare two scans and return added/removed/unchanged findings."""
        scan_a = await self.scan_repo.get(scan_id_a)
        scan_b = await self.scan_repo.get(scan_id_b)
        if not scan_a or not scan_b:
            return {"error": "One or both scans not found"}

        _, findings_a_list = await self.finding_repo.list_by_scan(scan_id_a, limit=5000)
        _, findings_b_list = await self.finding_repo.list_by_scan(scan_id_b, limit=5000)

        def _finding_key(f: dict[str, Any]) -> str:
            vuln_id = f.get("vulnerability_id") or f.get("title") or str(f.get("_id", ""))
            return f"{vuln_id}:{f.get('package_name', '')}:{f.get('package_version', '')}"

        def _finding_summary(f: dict[str, Any]) -> dict[str, Any]:
            return {
                "vulnerability_id": f.get("vulnerability_id"),
                "package_name": f.get("package_name", ""),
                "package_version": f.get("package_version", ""),
                "severity": f.get("severity", "unknown"),
                "fix_version": f.get("fix_version"),
            }

        set_a = {_finding_key(f): f for f in findings_a_list}
        set_b = {_finding_key(f): f for f in findings_b_list}

        keys_a = set(set_a.keys())
        keys_b = set(set_b.keys())

        raw_added = {k: set_b[k] for k in (keys_b - keys_a)}
        raw_removed = {k: set_a[k] for k in (keys_a - keys_b)}
        unchanged_count = len(keys_a & keys_b)

        # Detect "changed" findings: same package+version in both added and removed
        # but with a different vulnerability_id (e.g., CVE assigned after previous scan)
        def _pkg_key(f: dict[str, Any]) -> str:
            return f"{f.get('package_name', '')}:{f.get('package_version', '')}"

        added_by_pkg: dict[str, list[str]] = {}
        for k, f in raw_added.items():
            added_by_pkg.setdefault(_pkg_key(f), []).append(k)

        removed_by_pkg: dict[str, list[str]] = {}
        for k, f in raw_removed.items():
            removed_by_pkg.setdefault(_pkg_key(f), []).append(k)

        changed: list[dict[str, Any]] = []
        changed_added_keys: set[str] = set()
        changed_removed_keys: set[str] = set()

        for pkg in set(added_by_pkg) & set(removed_by_pkg):
            a_keys = removed_by_pkg[pkg]
            b_keys = added_by_pkg[pkg]
            pairs = min(len(a_keys), len(b_keys))
            for i in range(pairs):
                changed.append({
                    "before": _finding_summary(raw_removed[a_keys[i]]),
                    "after": _finding_summary(raw_added[b_keys[i]]),
                })
                changed_removed_keys.add(a_keys[i])
                changed_added_keys.add(b_keys[i])

        added = [_finding_summary(raw_added[k]) for k in raw_added if k not in changed_added_keys]
        removed = [_finding_summary(raw_removed[k]) for k in raw_removed if k not in changed_removed_keys]

        summary_a = scan_a.get("summary", {})
        summary_b = scan_b.get("summary", {})

        return {
            "scan_id_a": scan_id_a,
            "scan_id_b": scan_id_b,
            "summary_a": summary_a,
            "summary_b": summary_b,
            "added": added,
            "removed": removed,
            "changed": changed,
            "unchanged_count": unchanged_count,
        }

    VALID_SCANNERS = VALID_SCANNERS

    async def update_target_auto_scan(self, target_id: str, auto_scan: bool) -> bool:
        """Update auto_scan flag on a target."""
        return await self.target_repo.update_auto_scan(target_id, auto_scan)

    async def update_target_no_external_lookups(self, target_id: str, enabled: bool) -> bool:
        """Turn "no external lookups" on or off for a target's next scans."""
        return await self.target_repo.update_no_external_lookups(target_id, enabled)

    async def update_target_trufflehog_verification(self, target_id: str, verify: bool | None) -> bool:
        """Override (True/False) or reset (None) TruffleHog's secret verification for a target."""
        return await self.target_repo.update_trufflehog_verification(target_id, verify)

    async def update_target_scanners(self, target_id: str, scanners: list[str]) -> bool:
        """Update default scanners on a target."""
        if not scanners:
            raise ValueError("At least one scanner must be selected")
        invalid = set(scanners) - self.VALID_SCANNERS
        if invalid:
            raise ValueError(f"Invalid scanners: {', '.join(sorted(invalid))}")
        return await self.target_repo.update_scanners(target_id, scanners)

    async def rename_target(self, target_id: str, name: str) -> bool:
        """Rename a target and the copy of its name on its scans.

        Scans carry ``target_name`` themselves (scan lists, notifications, the
        dashboard's scan chips), so they follow the rename.
        """
        if not await self.target_repo.update_name(target_id, name):
            return False
        try:
            await self.scan_repo.collection.update_many({"target_id": target_id}, {"$set": {"target_name": name}})
        except Exception as exc:
            log.warning("scan_service.rename_scans_failed", target_id=target_id, error=str(exc))
        return True

    async def update_target_group(self, target_id: str, group: str | None) -> bool:
        """Set or clear the application/group name for a target."""
        return await self.target_repo.update_group(target_id, group)

    async def list_target_groups(self) -> list[dict[str, Any]]:
        """List distinct application groups with rolled-up severity totals."""
        # Pull every target with its enriched latest_summary in a single pass.
        total, items = await self.list_targets(limit=10000, offset=0)
        buckets: dict[str | None, dict[str, Any]] = {}
        for item in items:
            raw_group = item.get("group") or None
            bucket = buckets.setdefault(
                raw_group,
                {
                    "group": raw_group,
                    "target_count": 0,
                    "latest_summary": {
                        "critical": 0, "high": 0, "medium": 0, "low": 0,
                        "negligible": 0, "unknown": 0, "total": 0,
                    },
                },
            )
            bucket["target_count"] += 1
            summary = item.get("latest_summary") or {}
            for key in ("critical", "high", "medium", "low", "negligible", "unknown", "total"):
                bucket["latest_summary"][key] += int(summary.get(key) or 0)
        # Sort: named groups alphabetically, ungrouped (None) last
        return sorted(
            buckets.values(),
            key=lambda b: (b["group"] is None, (b["group"] or "").lower()),
        )

    async def list_auto_scan_targets(self) -> list[dict[str, Any]]:
        """List all targets with auto_scan enabled."""
        return await self.target_repo.list_auto_scan_targets()

    async def cancel_scan(self, scan_id: str) -> bool:
        """Cancel a running scan. Returns True if cancelled."""
        task = _running_scan_tasks.get(scan_id)
        if task and not task.done():
            task.cancel()
            return True
        # Task not tracked (e.g. server restarted) — just update status
        scan = await self.scan_repo.get(scan_id)
        if not scan or scan.get("status") not in ("running", "pending"):
            return False
        await self._mark_cancelled(scan)
        return True

    async def _mark_cancelled(self, scan: dict[str, Any], reason: str | None = None) -> None:
        """Cancel a scan that has no task left to cancel."""
        from app.services.event_bus import publish_job_failed

        scan_id = str(scan["_id"])
        finished_at = datetime.now(tz=UTC)
        started = _as_utc(scan.get("started_at"), finished_at)
        await self.scan_repo.update_status(scan_id, "cancelled", finished_at=finished_at,
                                           duration_seconds=(finished_at - started).total_seconds(),
                                           error=reason)
        await self.finding_repo.delete_by_scan(scan_id)
        await self.sbom_repo.delete_by_scan(scan_id)
        target_id = scan.get("target_id")
        if target_id:
            await self._clear_running_state(target_id, scan_id)
        publish_job_failed(f"sca_scan_{scan_id}", started, finished_at, error=reason or "cancelled")

    def _max_runtime_seconds(self, scanners: list[str]) -> int:
        """How long a running scan may take before the watchdog cancels it.

        Scanners run side by side, so the bound is the slowest one's sidecar
        timeout, plus the resource wait, the shared clone and some slack.
        """
        if settings.sca_scan_max_runtime_seconds > 0:
            return settings.sca_scan_max_runtime_seconds
        return (
            _RESOURCE_WAIT_SECONDS
            + self._resolve_sidecar_http_timeout(["git-clone"])
            + self._resolve_sidecar_http_timeout(scanners)
            + _RUNTIME_SLACK_SECONDS
        )

    async def cancel_stale_scans(
        self,
        *,
        grace_seconds: int = STALE_SCAN_GRACE_SECONDS,
        orphan_reason: str = ORPHAN_CANCEL_REASON,
    ) -> int:
        """Cancel scans that can no longer finish. Returns how many.

        Scan tasks live only in this process, so a scan still marked running or
        pending without a task (a restart, a lost task) never ends by itself.
        A tracked scan running past its maximum runtime is cancelled through
        its task. Pending scans with a task are only queued and left alone.
        """
        now = datetime.now(tz=UTC)
        cancelled = 0
        for scan in await self.scan_repo.list_active():
            scan_id = str(scan["_id"])
            task = _running_scan_tasks.get(scan_id)
            if task is None or task.done():
                created = _as_utc(scan.get("created_at"), _as_utc(scan.get("started_at"), now))
                if (now - created).total_seconds() < grace_seconds:
                    continue
                await self._mark_cancelled(scan, orphan_reason)
                log.warning("scan_service.stale_scan_cancelled", scan_id=scan_id, reason="orphaned")
                cancelled += 1
                continue
            if scan.get("status") != "running":
                continue
            limit = self._max_runtime_seconds(scan.get("scanners") or [])
            started = _as_utc(scan.get("started_at"), now)
            if (now - started).total_seconds() > limit:
                _cancel_reasons[scan_id] = (
                    f"Cancelled: the scan exceeded its maximum runtime of {limit // 60} minutes."
                )
                task.cancel()
                log.warning("scan_service.stale_scan_cancelled", scan_id=scan_id, reason="max_runtime",
                            limit_seconds=limit)
                cancelled += 1
        return cancelled

    async def get_scanner_stats(self) -> dict[str, Any]:
        """Fetch resource stats from the scanner sidecar.

        On transient failure (timeout / connection error) returns the
        last-good response with ``stale=True`` and ``staleSeconds`` instead
        of an error envelope, so the frontend live charts keep streaming
        while the sidecar recovers from saturation. Falls through to the
        existing ``{"error": ...}`` shape only when there is no fresh-enough
        cached value.
        """
        def _camel(s: str) -> str:
            parts = s.split("_")
            return parts[0] + "".join(p.capitalize() for p in parts[1:])

        try:
            url = f"{settings.sca_scanner_url}/stats"
            async with scanner_client(timeout=10) as client:
                resp = await client.get(url)
                resp.raise_for_status()
                data = resp.json()
                fresh = {_camel(k): v for k, v in data.items()}
                self._last_stats = fresh
                self._last_stats_at = time.monotonic()
                return fresh
        except Exception as exc:
            log.warning("scan_service.scanner_stats_failed", error=str(exc))
            if self._last_stats is not None and self._last_stats_at is not None:
                age = time.monotonic() - self._last_stats_at
                if age < 60:
                    return {**self._last_stats, "stale": True, "staleSeconds": int(age)}
            return {"error": str(exc)}

    async def check_target_changed(self, target: str, target_type: str, target_doc: dict[str, Any]) -> bool:
        """Call scanner sidecar /check and compare with stored fingerprint.

        Returns True if changed. When the /check call fails or returns no
        current fingerprint, treats the target as unchanged whenever a
        stored fingerprint exists — rescanning the same SHA we already
        scanned is wasteful, and a transient /check failure is no evidence
        of change. Only fail-open (return True) when we have neither a
        current nor a previous fingerprint to compare against.

        Side-effect: persists the result on the target via
        ``ScanTargetRepository.update_last_check`` so the SCA Scans →
        Scanner tab can show a per-target diagnostics table.
        """
        data: dict[str, Any] = {}
        check_failed = False
        check_error: str | None = None
        check_timeout_seconds = 90
        try:
            url = f"{settings.sca_scanner_url}/check"
            async with scanner_client(timeout=check_timeout_seconds) as client:
                resp = await client.post(url, json={"target": target, "type": target_type})
                resp.raise_for_status()
                data = resp.json()
            # Sidecar returns error=<sanitized stderr> when the probe subprocess
            # failed (auth rejected, registry unreachable, DNS, manifest unknown).
            # Surface it so the Auto-scan diagnostics ERROR column shows the
            # reason instead of "—".
            sidecar_error = data.get("error")
            if isinstance(sidecar_error, str) and sidecar_error:
                check_error = sidecar_error
        except httpx.TimeoutException as exc:
            # str(httpx.ReadTimeout()) is the empty string, so the legacy
            # `str(exc) or type(exc).__name__` fallback rendered as a bare
            # "ReadTimeout" with no context. Spell out what timed out and
            # the budget that was exceeded so operators can tell apart a
            # sidecar hang from a quick subprocess failure at a glance.
            check_failed = True
            check_error = f"sidecar HTTP {type(exc).__name__} after {check_timeout_seconds}s"
            log.warning("scan_service.change_check_failed", target=target, error=check_error)
        except Exception as exc:
            check_failed = True
            check_error = str(exc) or repr(exc) or type(exc).__name__
            log.warning("scan_service.change_check_failed", target=target, error=check_error)

        # Extract current and previous fingerprints
        if target_type == "container_image":
            current = data.get("current_digest")
            previous = target_doc.get("last_image_digest")
        elif target_type == "source_repo":
            current = data.get("current_commit_sha")
            previous = target_doc.get("last_commit_sha")
        else:
            return True

        verdict: str
        result: bool
        # Happy path: both fingerprints available — compare directly
        if current and previous:
            result = current != previous
            verdict = "changed" if result else "unchanged"
            # Log the comparison at INFO so operators can verify the scanner is
            # returning a sensible current fingerprint. Without this, a bug where
            # ls-remote returns a stale SHA would silently skip every run.
            log.info(
                "scan_service.change_check_compared",
                target=target,
                target_type=target_type,
                current=current,
                previous=previous,
                changed=result,
            )
        # Valid current fingerprint but no previous → first scan needed
        elif current and not previous:
            verdict = "first_scan"
            result = True
        # /check failed or returned None; previous fingerprint exists → skip
        elif previous:
            verdict = "check_failed_skipped"
            result = False
            log.info(
                "scan_service.change_check_fallback_unchanged",
                target=target,
                reason="check_failed_using_previous_fingerprint" if check_failed else "no_current_fingerprint",
            )
        # No previous fingerprint at all → fail-open so the first scan can run
        else:
            verdict = "check_failed_scanned"
            result = True
            log.info(
                "scan_service.change_check_fallback_changed",
                target=target,
                reason="no_previous_fingerprint",
            )

        try:
            await self.target_repo.update_last_check(
                target,
                verdict=verdict,
                current_fingerprint=current if isinstance(current, str) and current else None,
                error=check_error,
            )
        except Exception as exc:  # noqa: BLE001 — diagnostics persist must never break the scheduler
            log.warning(
                "scan_service.update_last_check_failed",
                target=target,
                error=str(exc),
            )

        return result

    # --- Private helpers ---

    # Finding types whose `package_name` field does NOT identify a software package and
    # must NOT participate in CVE-by-package auto-matching. TruffleHog reuses the field
    # for detector names ("GCP", "PrivateKey"), Semgrep for rule check_ids, Dockle for
    # CIS rule codes, and the Hecate malware detector for typosquat candidates. Substring-
    # matching those against the `products` index sorted by `published desc` produces
    # spurious links (e.g. TruffleHog "GCP" → MAL-2026-3173 / `gcp-internal-research-poc`).
    _NON_PACKAGE_FINDING_TYPES = frozenset({
        "secret-finding",
        "sast-finding",
        "compliance-check",
        "malicious-indicator",
    })

    async def _match_cve_for_unmatched_findings(
        self,
        scan_id: str,
        findings: list[ScanFindingDocument],
        components: Iterable[Any] = (),
    ) -> None:
        """Give findings without a CVE the newest local vulnerability that affects their package.

        Version- and vendor-checked (:meth:`_local_vulnerability_matches`). The
        package's purl comes from the scan's SBOM rows, else from the finding's
        package type, so a registry package keeps its ecosystem's vendor rule.
        """
        from app.services.sbom_ecosystem import PACKAGE_TYPE_PURL_TYPE

        unmatched = [
            f for f in findings
            if not f.vulnerability_id
            and f.package_type not in self._NON_PACKAGE_FINDING_TYPES
            and f.package_name
        ]
        if not unmatched:
            return

        purls = {
            (c.name, c.version): c.purl
            for c in components
            if getattr(c, "purl", None) and getattr(c, "name", None)
        }

        def _key(finding: ScanFindingDocument) -> tuple[str, str, str | None]:
            purl = purls.get((finding.package_name, finding.package_version))
            if not purl:
                eco = PACKAGE_TYPE_PURL_TYPE.get((finding.package_type or "").strip().lower())
                purl = f"pkg:{eco}/{finding.package_name}" if eco else None
            return (finding.package_name, finding.package_version or "", purl)

        try:
            matches = await self._local_vulnerability_matches(_key(f) for f in unmatched)
        except Exception:  # noqa: BLE001 - the findings stay without a CVE
            log.warning("scan_service.cve_fallback_failed", scan_id=scan_id, exc_info=True)
            return

        matched_count = 0
        for finding in unmatched:
            found = matches.get(_key(finding))
            cve_id = found[0] if found else None
            if cve_id:
                finding.vulnerability_id = cve_id
                finding.matched_from = "auto"
                matched_count += 1
                # Update in DB
                await self.finding_repo.update_vulnerability_id(
                    str(finding.scan_id), finding.package_name, finding.package_version,
                    cve_id, matched_from="auto",
                )

        if matched_count > 0:
            log.info("scan_service.cve_fallback_matched", scan_id=scan_id, matched=matched_count, total_unmatched=len(unmatched))

    async def _fix_downgrade_fix_versions(
        self, scan_id: str, findings: list[ScanFindingDocument]
    ) -> None:
        """
        For findings where the scanner-reported fix_version is a downgrade (fix major < pkg major),
        look up the vulnerability's productVersions / cpeConfigurations to find the correct fix.
        If no valid version is found, clear fix_version (fixState stays 'fixed').
        """
        from app.repositories.vulnerability_repository import VulnerabilityRepository

        # Collect unique (pkg_name, pkg_version, vuln_id) combos that need correction
        to_fix: list[tuple[str, str, str]] = []
        seen: set[tuple[str, str]] = set()
        for f in findings:
            if not f.fix_version or not f.vulnerability_id or not f.package_version:
                continue
            try:
                pkg_major = int(f.package_version.split(".")[0])
                fix_major = int(f.fix_version.split(".")[0])
            except (ValueError, IndexError):
                continue
            if fix_major >= pkg_major:
                continue  # Not a downgrade
            key = (f.package_name, f.package_version)
            if key not in seen:
                seen.add(key)
                to_fix.append((f.package_name, f.package_version, f.vulnerability_id))

        if not to_fix:
            return

        vuln_repo = await VulnerabilityRepository.create()
        vuln_cache: dict[str, dict[str, Any]] = {}
        fixed_count = 0

        for pkg_name, pkg_version, vuln_id in to_fix:
            try:
                pkg_major = int(pkg_version.split(".")[0])
            except (ValueError, IndexError):
                continue

            if vuln_id not in vuln_cache:
                vuln_cache[vuln_id] = await vuln_repo.get_version_data(vuln_id)

            vdata = vuln_cache[vuln_id]
            # Prefer productVersions (range strings, more commonly populated)
            correct_fix = self._extract_fix_from_product_versions(
                vdata.get("productVersions", []), pkg_major
            )
            # Fall back to CPE configuration nodes
            if correct_fix is None:
                correct_fix = self._extract_fix_from_cpe(
                    vdata.get("cpeConfigurations", []), pkg_major
                )
            await self.finding_repo.update_fix_version(scan_id, pkg_name, pkg_version, correct_fix)
            fixed_count += 1

        if fixed_count > 0:
            log.info("scan_service.fix_version_corrected", scan_id=scan_id, corrected=fixed_count)

    @staticmethod
    def _extract_fix_from_product_versions(product_versions: list[str], pkg_major: int) -> str | None:
        """
        Parse productVersions range strings and find the upper bound for pkg_major.
        Handles formats:
          "0 <6.0.6"          -> fix = 6.0.6
          "7.0.0 <7.0.5"      -> fix = 7.0.5
          ">= 7.0.0, < 7.0.5" -> fix = 7.0.5
          "< 7.0.5"           -> fix = 7.0.5
          "7.0.0, <= 7.0.4"   -> fix = 7.0.4 (inclusive end — no bump for now)
        """
        import re
        best: str | None = None
        # Specificity: prefer ranges that also have a same-major start (most specific)
        best_specific = False

        for entry in product_versions:
            if not isinstance(entry, str):
                continue
            # Extract all version-like tokens preceded by optional operator
            tokens = re.findall(r"([<>]=?)\s*([\d]+\.[\d.]+)", entry)
            end_ver: str | None = None
            start_major: int | None = None
            for op, ver in tokens:
                try:
                    major = int(ver.split(".")[0])
                except (ValueError, IndexError):
                    continue
                if op in ("<", "<=") and major == pkg_major:
                    end_ver = ver
                elif op in (">", ">="):
                    start_major = major

            # Also handle bare "start <end" format (no operator on start, e.g. "0 <6.0.6")
            if end_ver is None:
                bare = re.match(r"^([\d.]+)\s+<\s*([\d]+\.[\d.]+)$", entry.strip())
                if bare:
                    try:
                        end_major = int(bare.group(2).split(".")[0])
                        if end_major == pkg_major:
                            end_ver = bare.group(2)
                            try:
                                start_major = int(bare.group(1).split(".")[0])
                            except (ValueError, IndexError):
                                pass
                    except (ValueError, IndexError):
                        pass

            if end_ver is None:
                continue

            is_specific = (start_major is not None and start_major == pkg_major)
            if best is None or (is_specific and not best_specific):
                best = end_ver
                best_specific = is_specific

        return best

    @staticmethod
    def _extract_fix_from_cpe(cpe_configurations: list[dict[str, Any]], pkg_major: int) -> str | None:
        """
        Walk CPE configuration nodes and find a versionEndExcluding / versionEndIncluding
        whose major version matches pkg_major. Returns the fix version or None.
        """
        def walk_nodes(nodes: list[dict[str, Any]]) -> str | None:
            for node in nodes:
                for match in node.get("matches", []):
                    for end_field in ("versionEndExcluding", "versionEndIncluding"):
                        end_ver = match.get(end_field)
                        if not end_ver:
                            continue
                        try:
                            if int(end_ver.split(".")[0]) == pkg_major:
                                return end_ver
                        except (ValueError, IndexError):
                            continue
                result = walk_nodes(node.get("nodes", []))
                if result:
                    return result
            return None

        return walk_nodes(cpe_configurations)

    async def _override_severity_from_vuln_db(
        self, scan_id: str, findings: list[ScanFindingDocument]
    ) -> None:
        """Override scanner-reported severity with local vulnerability DB severity.

        The local DB (NVD/EUVD) is considered more accurate than scanner output.
        Also corrects CVE mappings using GHSA alias lookup when a scanner's
        reported CVE doesn't exist locally but its GHSA advisory does.
        """
        import re
        from app.db.mongo import get_database

        db = await get_database()
        vuln_col = db[settings.mongo_vulnerabilities_collection]

        # --- Phase 1: GHSA alias-based CVE correction ---
        ghsa_pattern = re.compile(r"GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}", re.IGNORECASE)

        # Build map: finding index -> GHSA IDs extracted from data_source + urls
        finding_ghsa: dict[int, list[str]] = {}
        all_ghsa_ids: set[str] = set()
        for idx, f in enumerate(findings):
            ghsa_ids: list[str] = []
            for text in [f.data_source or ""] + (f.urls or []):
                for m in ghsa_pattern.finditer(text):
                    gid = m.group(0).upper()
                    if gid not in ghsa_ids:
                        ghsa_ids.append(gid)
            if ghsa_ids:
                finding_ghsa[idx] = ghsa_ids
                all_ghsa_ids.update(ghsa_ids)

        # Lookup GHSA -> CVE mapping from aliases
        ghsa_to_cve: dict[str, tuple[str, str | None, float | None]] = {}
        if all_ghsa_ids:
            cursor = vuln_col.find(
                {"aliases": {"$in": list(all_ghsa_ids)}},
                {"_id": 1, "aliases": 1, "cvss.severity": 1, "cvss.base_score": 1},
            )
            async for doc in cursor:
                cve_id = doc["_id"]
                cvss = doc.get("cvss", {})
                sev = cvss.get("severity")
                score = cvss.get("base_score")
                for alias in doc.get("aliases", []):
                    if isinstance(alias, str) and alias.upper() in all_ghsa_ids:
                        ghsa_to_cve[alias.upper()] = (
                            cve_id,
                            sev.lower() if isinstance(sev, str) else None,
                            score,
                        )

        # Correct findings where GHSA resolves to a different CVE than reported
        cve_corrected = 0
        for idx, ghsa_ids in finding_ghsa.items():
            f = findings[idx]
            for gid in ghsa_ids:
                if gid not in ghsa_to_cve:
                    continue
                real_cve, db_sev, db_score = ghsa_to_cve[gid]
                if f.vulnerability_id and f.vulnerability_id != real_cve:
                    # Check if the scanner-reported CVE's products match the finding's package
                    existing = await vuln_col.find_one(
                        {"_id": f.vulnerability_id}, {"_id": 1, "products": 1}
                    )
                    if existing:
                        existing_products = [p.lower() for p in (existing.get("products") or [])]
                        pkg_lower = f.package_name.lower()
                        # If the existing CVE's products contain the package name, it's likely correct
                        if pkg_lower in existing_products:
                            break
                        # Products don't match — check if GHSA-resolved CVE's products match better
                        ghsa_cve_doc = await vuln_col.find_one(
                            {"_id": real_cve}, {"_id": 1, "products": 1}
                        )
                        ghsa_products = [p.lower() for p in (ghsa_cve_doc.get("products") or [])] if ghsa_cve_doc else []
                        if pkg_lower not in ghsa_products:
                            # Neither matches well — keep scanner's original mapping
                            break
                    log.info(
                        "scan_service.ghsa_cve_correction",
                        scan_id=scan_id,
                        ghsa=gid,
                        old_cve=f.vulnerability_id,
                        new_cve=real_cve,
                        package=f.package_name,
                    )
                    old_vuln_id = f.vulnerability_id
                    f.vulnerability_id = real_cve
                    if db_sev:
                        f.severity = db_sev
                    if db_score is not None:
                        f.cvss_score = db_score
                    # Update in DB
                    await self.finding_repo.collection.update_many(
                        {"scan_id": scan_id, "vulnerability_id": old_vuln_id,
                         "package_name": f.package_name},
                        {"$set": {
                            "vulnerability_id": real_cve,
                            **({"severity": db_sev} if db_sev else {}),
                            **({"cvss_score": db_score} if db_score is not None else {}),
                        }},
                    )
                    cve_corrected += 1
                    break
        if cve_corrected:
            log.info("scan_service.ghsa_corrections", scan_id=scan_id, corrected=cve_corrected)

        # --- Phase 2: Severity override from local vuln DB ---
        cve_ids = {f.vulnerability_id for f in findings if f.vulnerability_id}
        if not cve_ids:
            return

        severity_map: dict[str, tuple[str, float | None]] = {}
        cursor = vuln_col.find(
            {"_id": {"$in": list(cve_ids)}},
            {"_id": 1, "cvss.severity": 1, "cvss.base_score": 1},
        )
        async for doc in cursor:
            cve_id = doc["_id"]
            cvss = doc.get("cvss", {})
            sev = cvss.get("severity")
            score = cvss.get("base_score")
            if sev and isinstance(sev, str):
                severity_map[cve_id] = (sev.lower(), score)

        if not severity_map:
            return

        updated_count = 0
        for f in findings:
            if not f.vulnerability_id or f.vulnerability_id not in severity_map:
                continue
            db_sev, db_score = severity_map[f.vulnerability_id]
            if db_sev and db_sev != f.severity:
                f.severity = db_sev
                if db_score is not None:
                    f.cvss_score = db_score
                updated_count += 1

        if updated_count > 0:
            for cve_id, (db_sev, db_score) in severity_map.items():
                update_fields: dict[str, Any] = {"severity": db_sev}
                if db_score is not None:
                    update_fields["cvss_score"] = db_score
                await self.finding_repo.collection.update_many(
                    {"scan_id": scan_id, "vulnerability_id": cve_id},
                    {"$set": update_fields},
                )
            log.info(
                "scan_service.severity_override",
                scan_id=scan_id,
                overridden=updated_count,
                total_with_cve=len(cve_ids),
            )

    async def _wait_for_scanner_resources(self, scan_id: str) -> None:
        """Poll scanner /stats until memory and disk are sufficient, or timeout."""
        min_mem = settings.sca_min_free_memory_mb * 1024 * 1024
        min_disk = settings.sca_min_free_disk_mb * 1024 * 1024
        max_wait = _RESOURCE_WAIT_SECONDS
        retry_interval = 30

        waited = 0
        while waited < max_wait:
            try:
                url = f"{settings.sca_scanner_url}/stats"
                async with scanner_client(timeout=5) as client:
                    resp = await client.get(url)
                    resp.raise_for_status()
                    data = resp.json()

                mem_free = data.get("memory_limit_bytes", 0) - data.get("memory_used_bytes", 0)
                disk_free = data.get("tmp_disk_free_bytes", 0)
                active = data.get("active_scans", 0)

                if mem_free >= min_mem and disk_free >= min_disk:
                    return  # Resources OK

                # If no other scan is active, proceed anyway (run alone)
                if active == 0:
                    log.warning("scan_service.resource_low_but_solo", scan_id=scan_id,
                                mem_free_mb=mem_free // (1024 * 1024),
                                disk_free_mb=disk_free // (1024 * 1024))
                    return

                log.info("scan_service.waiting_for_resources", scan_id=scan_id,
                         mem_free_mb=mem_free // (1024 * 1024),
                         disk_free_mb=disk_free // (1024 * 1024),
                         active_scans=active, waited_seconds=waited)
            except Exception as exc:
                log.warning("scan_service.resource_check_failed", scan_id=scan_id, error=str(exc))
                return  # Fail-open

            await asyncio.sleep(retry_interval)
            waited += retry_interval

        log.warning("scan_service.resource_wait_timeout", scan_id=scan_id, waited_seconds=waited)

    @staticmethod
    def _resolve_sidecar_http_timeout(scanners: list[str]) -> int:
        """Derive the HTTP read timeout for a sidecar call from per-scanner
        env-var overrides (`<SCANNER>_TIMEOUT_SECONDS`), so bumping a single
        scanner's subprocess budget doesn't also require bumping the global
        `SCA_SCANNER_TIMEOUT_SECONDS`. Returns
        `max(SCA_SCANNER_TIMEOUT_SECONDS, max(per_scanner) + 60s)`."""
        configured: list[int] = []
        for s in scanners:
            # Normalise hyphens to underscores so `osv-scanner` resolves the same
            # `OSV_SCANNER_TIMEOUT_SECONDS` key the scanner sidecar reads (see
            # `_scanner_timeout` in scanner/app/scanners.py).
            raw = os.environ.get(f"{s.upper().replace('-', '_')}_TIMEOUT_SECONDS")
            if not raw:
                continue
            try:
                val = int(raw)
            except ValueError:
                continue
            if val > 0:
                configured.append(val)
        floor = settings.sca_scanner_timeout_seconds
        if not configured:
            return floor
        return max(floor, max(configured) + 60)

    async def _call_scanner_sidecar(
        self,
        target: str,
        target_type: str,
        scanners: list[str],
        source_archive_base64: str | None = None,
        source_token: str | None = None,
        trufflehog_verification: bool | None = None,
        no_external_lookups: bool = False,
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        """Call the scanner sidecar HTTP API. Returns (results, metadata).

        `source_token` (from /prepare-source) and `source_archive_base64` are
        mutually exclusive — the token points the sidecar at a checkout cloned
        once for the whole scan instead of cloning per scanner.
        `trufflehog_verification` is sent only when the target overrides the
        sidecar's TRUFFLEHOG_NO_VERIFICATION."""
        url = f"{settings.sca_scanner_url}/scan"
        payload = {
            "target": target,
            "type": target_type,
            "scanners": scanners,
        }
        if source_archive_base64:
            payload["sourceArchiveBase64"] = source_archive_base64
        if source_token:
            payload["sourceToken"] = source_token
        if trufflehog_verification is not None:
            payload["trufflehogVerification"] = trufflehog_verification
        if no_external_lookups:
            payload["noExternalLookups"] = True
        timeout = self._resolve_sidecar_http_timeout(scanners)
        async with scanner_client(timeout=timeout) as client:
            response = await client.post(url, json=payload)
            response.raise_for_status()
            data = response.json()
            return data.get("results", []), data.get("metadata") or {}

    async def _prepare_source_checkout(
        self, target: str, target_type: str
    ) -> tuple[str | None, str | None]:
        """Clone a source repo once on the sidecar and return (sourceToken, error).

        Returns (token, None) on success, (None, error) on clone failure or an
        unreachable sidecar. The HTTP timeout reuses `_resolve_sidecar_http_timeout`
        keyed on the synthetic "git-clone" scanner so it resolves to
        max(SCA_SCANNER_TIMEOUT_SECONDS, GIT_CLONE_TIMEOUT_SECONDS + 60) — i.e.
        raising the clone budget above the floor widens this automatically."""
        url = f"{settings.sca_scanner_url}/prepare-source"
        timeout = self._resolve_sidecar_http_timeout(["git-clone"])
        try:
            async with scanner_client(timeout=timeout) as client:
                response = await client.post(url, json={"target": target, "type": target_type})
                response.raise_for_status()
                data = response.json()
        except Exception as exc:  # noqa: BLE001 — surface any failure as a clone error
            return None, str(exc).strip() or repr(exc)
        return data.get("sourceToken"), data.get("error")

    async def _cleanup_source_checkout(self, source_token: str) -> None:
        """Release a prepared source checkout on the sidecar. Best-effort — the
        sidecar's idle reaper reclaims it if this call fails."""
        url = f"{settings.sca_scanner_url}/cleanup-source"
        try:
            async with scanner_client(timeout=30) as client:
                await client.post(url, json={"sourceToken": source_token})
        except Exception as exc:  # noqa: BLE001 — cleanup is best-effort
            log.warning("scan_service.cleanup_source_failed", error=str(exc))

    @staticmethod
    def _derive_target_id(target: str, target_type: str) -> str:
        """Derive a stable target ID from the target reference."""
        # For container images, strip the tag to group all tags of the same image
        if target_type == "container_image":
            # Remove tag/digest suffix: registry/repo:tag -> registry/repo
            parts = target.split("@")[0]  # Remove digest
            parts = parts.rsplit(":", 1)
            if len(parts) == 2 and "/" in parts[0]:
                return parts[0]  # Has tag, strip it
            return target  # No tag, use as-is
        return target

    @staticmethod
    def _derive_target_name(target: str) -> str:
        """Derive a human-readable name from the target reference."""
        # For URLs, use the path
        if "://" in target:
            parsed = urlparse(target)
            path = parsed.path.strip("/")
            return path.split("/")[-1] if "/" in path else path
        # For image refs, use the last path segment
        parts = target.split("@")[0].rsplit(":", 1)[0]
        if "/" in parts:
            return parts.split("/")[-1]
        return parts

    @staticmethod
    def _extract_registry(target: str) -> str | None:
        """Extract registry host from image reference."""
        parts = target.split("/")
        if len(parts) >= 2 and ("." in parts[0] or ":" in parts[0]):
            return parts[0]
        return None

    @staticmethod
    def _deduplicate_findings(findings: list[ScanFindingDocument]) -> list[ScanFindingDocument]:
        """Remove duplicate findings (same CVE + package, keep first scanner's report)."""
        seen: set[str] = set()
        deduped: list[ScanFindingDocument] = []
        for f in findings:
            key = f"{f.vulnerability_id or ''}:{f.package_name}:{f.package_version}"
            if key in seen:
                continue
            seen.add(key)
            deduped.append(f)
        return deduped

    @staticmethod
    @staticmethod
    def _normalize_ver(v: str) -> str:
        if v.startswith("go"):
            return v[2:]
        if v.startswith("v"):
            return v[1:]
        return v

    _SEV_RANK: dict[str, int] = {
        "critical": 0, "high": 1, "medium": 2, "low": 3, "negligible": 4, "unknown": 5,
    }

    @staticmethod
    def _compute_summary(findings: list[ScanFindingDocument]) -> ScanSummary:
        counts: dict[str, int] = {
            "critical": 0, "high": 0, "medium": 0, "low": 0, "negligible": 0, "unknown": 0,
        }
        nv = ScanService._normalize_ver
        sev_rank = ScanService._SEV_RANK
        # Exclude non-vulnerability findings from vulnerability summary
        _excluded = ("malicious-indicator", "compliance-check", "sast-finding", "secret-finding")
        vuln_findings = [f for f in findings if f.package_type not in _excluded]
        # Dedup by CVE ID only (same CVE in multiple packages = 1 vulnerability).
        # For no-CVE findings, fall back to package_name:version key.
        # When the same CVE appears at different severities, take the highest.
        keyed: dict[str, str] = {}  # dedup_key -> severity
        no_cve: list[ScanFindingDocument] = []
        for f in vuln_findings:
            if not f.vulnerability_id:
                no_cve.append(f)
                continue
            dedup_key = f.vulnerability_id
            prev = keyed.get(dedup_key)
            if prev is None or sev_rank.get(f.severity, 5) < sev_rank.get(prev, 5):
                keyed[dedup_key] = f.severity

        # Second pass: merge no-CVE findings if same pkg+ver+fix exists with a CVE
        fix_index: dict[str, str] = {}  # "pkg:ver:fix" -> dedup_key (with CVE)
        for f in findings:
            if f.vulnerability_id and f.fix_version:
                idx_key = f"{f.package_name}:{nv(f.package_version)}:{nv(f.fix_version)}"
                if idx_key not in fix_index:
                    fix_index[idx_key] = f.vulnerability_id

        for f in no_cve:
            ver = nv(f.package_version)
            fix = nv(f.fix_version) if f.fix_version else ""
            if fix:
                idx_key = f"{f.package_name}:{ver}:{fix}"
                if idx_key in fix_index:
                    continue  # merged into CVE entry
            dedup_key = f":{f.package_name}:{ver}"
            prev = keyed.get(dedup_key)
            if prev is None or sev_rank.get(f.severity, 5) < sev_rank.get(prev, 5):
                keyed[dedup_key] = f.severity

        for sev in keyed.values():
            key = sev if sev in counts else "unknown"
            counts[key] += 1
        total = len(keyed)
        return ScanSummary(
            critical=counts["critical"],
            high=counts["high"],
            medium=counts["medium"],
            low=counts["low"],
            negligible=counts["negligible"],
            unknown=counts["unknown"],
            total=total,
        )


async def get_scan_service() -> ScanService:
    target_repo = await ScanTargetRepository.create()
    scan_repo = await ScanRepository.create()
    finding_repo = await ScanFindingRepository.create()
    sbom_repo = await ScanSbomRepository.create()
    layer_repo = await ScanLayerRepository.create()
    log_repo = await IngestionLogRepository.create()
    audit_service = AuditService(log_repo)
    rollup_repo = await ScanFindingRollupRepository.create()
    return ScanService(target_repo, scan_repo, finding_repo, sbom_repo, layer_repo, audit_service, rollup_repo)
