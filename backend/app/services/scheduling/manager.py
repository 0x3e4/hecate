from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any

import structlog
from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.cron import CronTrigger
from apscheduler.triggers.interval import IntervalTrigger

from app.core.config import settings
from app.db.opensearch import opensearch_bulk_mode
from app.services.ingestion.cert_feed_pipeline import CertFeedPipeline
from app.services.ingestion.circl_pipeline import CirclPipeline
from app.services.ingestion.cpe_pipeline import CPEPipeline
from app.services.ingestion.ghsa_pipeline import GhsaPipeline
from app.services.ingestion.osv_pipeline import OsvPipeline
from app.services.ingestion.euvd_pipeline import run_ingestion
from app.services.ingestion.kev_pipeline import KevPipeline
from app.services.ingestion.nvd_pipeline import NVDPipeline
from app.services.ingestion.job_tracker import JobTracker
from app.services.capec_service import get_capec_service
from app.services.cwe_service import get_cwe_service
from app.repositories.ingestion_state_repository import IngestionStateRepository
from app.services.event_bus import publish_new_vulnerabilities
from app.services.notification_service import get_notification_service
from app.services.sca_malware_watch_service import get_sca_malware_watch_service
from app.services.scan_service import get_scan_service

log = structlog.get_logger()


async def _notify_sync_failed(job_name: str, error: str) -> None:
    """Fire-and-forget notification for sync failures."""
    try:
        notifier = get_notification_service()
        await notifier.notify_sync_failed(job_name=job_name, error=error)
    except Exception:
        pass


async def _notify_new_vulnerabilities(job_name: str, inserted: int) -> None:
    """Fire-and-forget notification when new vulnerabilities are ingested."""
    if inserted <= 0:
        return
    # Publish SSE event so dashboards / lists refresh in real-time
    publish_new_vulnerabilities(source=job_name, count=inserted)
    try:
        notifier = get_notification_service()
        await notifier.notify_new_vulnerabilities_event(source=job_name, inserted=inserted)
    except Exception:
        pass


async def _evaluate_watch_rules_after_pipeline(
    source: str,
    pipeline_started_at: datetime | None = None,
) -> None:
    """Evaluate watch rules after any pipeline that may have changed vulnerability data.

    Unlike _notify_new_vulnerabilities, this always runs regardless of insert/update
    counts, because enrichment pipelines (CIRCL, KEV) modify existing documents in
    ways that can match watch rules.

    ``pipeline_started_at`` is used as the time-filter lower bound to ensure
    documents updated DURING a long-running pipeline are not missed when shorter
    concurrent pipelines advance the rule's ``last_evaluated_at`` watermark.
    """
    try:
        notifier = get_notification_service()
        await notifier.evaluate_watch_rules(pipeline_started_at=pipeline_started_at)
    except Exception:
        log.warning("scheduler.watch_rule_evaluation_failed", source=source, exc_info=True)


class SchedulerManager:
    def __init__(self) -> None:
        self.scheduler = AsyncIOScheduler(timezone=settings.scheduler_timezone)
        self._bootstrapped = False
        self._bootstrap_task: asyncio.Task[None] | None = None

    @property
    def bootstrapped(self) -> bool:
        return self._bootstrapped

    async def start(self) -> None:
        if not settings.scheduler_enabled:
            log.info("scheduler.disabled")
            return

        if not self.scheduler.running:
            self._schedule_jobs()
            self.scheduler.start()
            log.info("scheduler.started")
        else:
            log.info("scheduler.already_running")

        if settings.ingestion_bootstrap_on_startup and not self._bootstrapped:
            if self._bootstrap_task is None or self._bootstrap_task.done():
                self._bootstrap_task = asyncio.create_task(
                    self._run_bootstrap_jobs(),
                    name="scheduler-bootstrap",
                )

        # Independent of the one-shot initial-sync bootstrap, kick off catch-up
        # syncs for the slow weekly catalogs (CWE + CAPEC) when their on-disk
        # data has drifted past the staleness threshold. Wall-clock CronTrigger
        # handles the steady-state schedule, but if the backend was last
        # restarted just before the cron fire-time and stays up past the next
        # scheduled slot, this is the only way to guarantee a fresh catalog
        # without waiting another full week.
        asyncio.create_task(_run_catalog_catchup_jobs(), name="scheduler-catalog-catchup")

        # Bootstrap auto-scan after a short delay so services are ready
        if settings.sca_enabled and settings.sca_auto_scan_enabled:
            asyncio.create_task(
                _delayed_auto_scan_bootstrap(),
                name="bootstrap-auto-scan",
            )

        # Evaluate watch rules shortly after startup to cover the gap between
        # container restart and the first scheduled pipeline run.
        if settings.notifications_enabled:
            asyncio.create_task(
                _delayed_watch_rule_evaluation(),
                name="bootstrap-watch-rules",
            )

    def _schedule_jobs(self) -> None:
        self.scheduler.add_job(
            _scheduled_euvd_ingestion,
            trigger=IntervalTrigger(minutes=settings.scheduler_euvd_interval_minutes),
            id="euvd_ingestion",
            replace_existing=True,
        )

        self.scheduler.add_job(
            _scheduled_cpe_sync,
            trigger=IntervalTrigger(minutes=settings.scheduler_cpe_interval_minutes),
            id="cpe_sync",
            replace_existing=True,
        )

        self.scheduler.add_job(
            _scheduled_nvd_sync,
            trigger=IntervalTrigger(minutes=settings.scheduler_nvd_interval_minutes),
            id="nvd_sync",
            replace_existing=True,
        )

        self.scheduler.add_job(
            _scheduled_kev_sync,
            trigger=IntervalTrigger(minutes=settings.scheduler_kev_interval_minutes),
            id="kev_sync",
            replace_existing=True,
        )

        # CWE + CAPEC use CronTrigger (wall-clock) instead of IntervalTrigger
        # because IntervalTrigger resets to "now + N days" on every backend
        # startup. Frequent redeploys inside the 7-day window silently kept
        # the catalog frozen at its initial fetched_at — observed in prod with
        # CAPEC stuck at 73 days old. Wall-clock cron survives restarts.
        self.scheduler.add_job(
            _scheduled_cwe_sync,
            trigger=CronTrigger(
                day_of_week=settings.scheduler_cwe_cron_day_of_week,
                hour=settings.scheduler_cwe_cron_hour,
                timezone=settings.scheduler_timezone,
            ),
            id="cwe_sync",
            replace_existing=True,
        )

        self.scheduler.add_job(
            _scheduled_capec_sync,
            trigger=CronTrigger(
                day_of_week=settings.scheduler_capec_cron_day_of_week,
                hour=settings.scheduler_capec_cron_hour,
                timezone=settings.scheduler_timezone,
            ),
            id="capec_sync",
            replace_existing=True,
        )

        self.scheduler.add_job(
            _scheduled_circl_sync,
            trigger=IntervalTrigger(minutes=settings.scheduler_circl_interval_minutes),
            id="circl_sync",
            replace_existing=True,
        )

        # Followed services: status pages, security feeds and CERT mentions
        if settings.services_watch_enabled:
            self.scheduler.add_job(
                _scheduled_service_watch,
                trigger=IntervalTrigger(minutes=settings.scheduler_service_watch_minutes),
                id="service_watch",
                replace_existing=True,
                max_instances=1,
                coalesce=True,
            )

        if settings.cert_feeds_enabled:
            # The dashboard signal needs a few days of history, so the first run does not wait for the interval.
            self.scheduler.add_job(
                _scheduled_cert_feeds_sync,
                trigger=IntervalTrigger(minutes=settings.scheduler_cert_feeds_interval_minutes),
                id="cert_feeds_sync",
                next_run_time=datetime.now(tz=UTC) + timedelta(minutes=2),
                replace_existing=True,
            )

        if settings.csaf_enabled:
            self.scheduler.add_job(
                _scheduled_csaf_sync,
                trigger=IntervalTrigger(minutes=settings.scheduler_csaf_interval_minutes),
                id="csaf_sync",
                next_run_time=datetime.now(tz=UTC) + timedelta(minutes=3),
                replace_existing=True,
                max_instances=1,
                coalesce=True,
            )

        if settings.remediation_enabled:
            self.scheduler.add_job(
                _scheduled_remediation_sync,
                trigger=IntervalTrigger(minutes=settings.scheduler_remediation_minutes),
                id="remediation_sync",
                next_run_time=datetime.now(tz=UTC) + timedelta(minutes=4),
                replace_existing=True,
                max_instances=1,
                coalesce=True,
            )

        if settings.notifications_enabled:
            # Weekly digests: each rule names its own weekday and hour, this looks every hour.
            self.scheduler.add_job(
                _scheduled_digest_rules,
                trigger=CronTrigger(minute=2, timezone=_digest_timezone()),
                id="weekly_digest",
                replace_existing=True,
                max_instances=1,
                coalesce=True,
            )

        # System lists Hecate fetches itself: each source has its own interval, this only looks for due ones.
        self.scheduler.add_job(
            _scheduled_inventory_list_pull,
            trigger=IntervalTrigger(minutes=settings.scheduler_inventory_list_sources_check_minutes),
            id="inventory_list_pull",
            next_run_time=datetime.now(tz=UTC) + timedelta(minutes=1),
            replace_existing=True,
            max_instances=1,
            coalesce=True,
        )

        # Systems that stopped reporting (system notification rules). Cheap when no such rule exists.
        if settings.notifications_enabled:
            self.scheduler.add_job(
                _scheduled_system_stale_check,
                trigger=IntervalTrigger(minutes=settings.scheduler_inventory_system_watch_minutes),
                id="inventory_system_watch",
                next_run_time=datetime.now(tz=UTC) + timedelta(minutes=2),
                replace_existing=True,
                max_instances=1,
                coalesce=True,
            )

        if settings.nuclei_templates_enabled:
            self.scheduler.add_job(
                _scheduled_nuclei_templates_sync,
                trigger=IntervalTrigger(minutes=settings.scheduler_nuclei_templates_interval_minutes),
                id="nuclei_templates_sync",
                next_run_time=datetime.now(tz=UTC) + timedelta(minutes=3),
                replace_existing=True,
            )

        if settings.vulncheck_api_token:
            self.scheduler.add_job(
                _scheduled_vulncheck_kev_sync,
                trigger=IntervalTrigger(minutes=settings.scheduler_vulncheck_kev_interval_minutes),
                id="vulncheck_kev_sync",
                next_run_time=datetime.now(tz=UTC) + timedelta(minutes=4),
                replace_existing=True,
            )

        self.scheduler.add_job(
            _scheduled_ghsa_sync,
            trigger=IntervalTrigger(minutes=settings.scheduler_ghsa_interval_minutes),
            id="ghsa_sync",
            replace_existing=True,
        )

        self.scheduler.add_job(
            _scheduled_osv_sync,
            trigger=IntervalTrigger(minutes=settings.scheduler_osv_interval_minutes),
            id="osv_sync",
            replace_existing=True,
        )

        # EUVD weekly full sync
        if settings.scheduler_euvd_full_sync_enabled:
            self.scheduler.add_job(
                _scheduled_euvd_full_sync,
                trigger=CronTrigger(
                    day_of_week=settings.scheduler_euvd_full_sync_cron_day_of_week,
                    hour=settings.scheduler_euvd_full_sync_cron_hour,
                    minute=0,
                    timezone=settings.scheduler_timezone,
                ),
                id="euvd_full_sync",
                replace_existing=True,
            )

        # SCA auto-scan
        if settings.sca_enabled and settings.sca_auto_scan_enabled:
            self.scheduler.add_job(
                _scheduled_auto_scans,
                trigger=IntervalTrigger(minutes=settings.sca_auto_scan_interval_minutes),
                id="sca_auto_scan",
                replace_existing=True,
            )

        # Cancel scans that lost their task or ran past their maximum runtime
        if settings.sca_enabled:
            self.scheduler.add_job(
                _scheduled_stale_scan_watchdog,
                trigger=IntervalTrigger(minutes=5),
                id="sca_stale_scan_watchdog",
                replace_existing=True,
            )
            # Checks (scans without a target) are deleted once they expire.
            self.scheduler.add_job(
                _scheduled_check_cleanup,
                trigger=IntervalTrigger(hours=1),
                id="sca_check_cleanup",
                replace_existing=True,
            )
            # Scan history past SCA_SCAN_HISTORY_KEEP completed scans per target (off when 0).
            if settings.sca_scan_history_keep > 0:
                self.scheduler.add_job(
                    _scheduled_scan_history_cleanup,
                    trigger=IntervalTrigger(hours=1),
                    id="sca_scan_history_cleanup",
                    replace_existing=True,
                )

        # NVD weekly full sync
        if settings.scheduler_nvd_full_sync_enabled:
            self.scheduler.add_job(
                _scheduled_nvd_full_sync,
                trigger=CronTrigger(
                    day_of_week=settings.scheduler_nvd_full_sync_cron_day_of_week,
                    hour=settings.scheduler_nvd_full_sync_cron_hour,
                    minute=0,
                    timezone=settings.scheduler_timezone,
                ),
                id="nvd_full_sync",
                replace_existing=True,
            )

        # OSV weekly full sync
        if settings.scheduler_osv_full_sync_enabled:
            self.scheduler.add_job(
                _scheduled_osv_full_sync,
                trigger=CronTrigger(
                    day_of_week=settings.scheduler_osv_full_sync_cron_day_of_week,
                    hour=settings.scheduler_osv_full_sync_cron_hour,
                    minute=0,
                    timezone=settings.scheduler_timezone,
                ),
                id="osv_full_sync",
                replace_existing=True,
            )

    async def shutdown(self) -> None:
        if self._bootstrap_task is not None and not self._bootstrap_task.done():
            self._bootstrap_task.cancel()
            try:
                await self._bootstrap_task
            except asyncio.CancelledError:
                pass

        if not self.scheduler.running:
            return
        self.scheduler.shutdown(wait=False)
        log.info("scheduler.stopped")

    async def _run_bootstrap_jobs(self) -> None:
        log.info("scheduler.initial_sync_start")
        job_configs = (
            ("euvd", "euvd_initial_sync", _initial_euvd_ingestion, "bootstrap-euvd"),
            ("cpe", "cpe_initial_sync", _initial_cpe_sync, "bootstrap-cpe"),
            ("nvd", "nvd_initial_sync", _initial_nvd_sync, "bootstrap-nvd"),
            ("kev", "kev_initial_sync", _initial_kev_sync, "bootstrap-kev"),
            ("cwe", "cwe_initial_sync", _initial_cwe_sync, "bootstrap-cwe"),
            ("capec", "capec_initial_sync", _initial_capec_sync, "bootstrap-capec"),
            ("ghsa", "ghsa_initial_sync", _initial_ghsa_sync, "bootstrap-ghsa"),
            ("osv", "osv_initial_sync", _initial_osv_sync, "bootstrap-osv"),
        )

        tasks: list[tuple[str, asyncio.Task[None]]] = []
        for label, job_name, job_fn, task_name in job_configs:
            completed = await _initial_sync_already_completed(job_name)
            if completed:
                log.info(f"scheduler.initial_sync_{label}_already_completed")
                continue
            tasks.append((label, asyncio.create_task(job_fn(), name=task_name)))

        if not tasks:
            log.info("scheduler.initial_sync_already_completed")
            self._bootstrapped = True
            return

        results = await asyncio.gather(*(task for _, task in tasks), return_exceptions=True)
        for (label, _), result in zip(tasks, results, strict=True):
            if isinstance(result, asyncio.CancelledError):
                raise result
            if isinstance(result, Exception):
                log.exception(f"scheduler.initial_sync_{label}_failed", error=str(result))
            else:
                log.info(f"scheduler.initial_sync_{label}_completed")

        self._bootstrapped = True
        log.info("scheduler.initial_sync_complete")


_scheduler_manager: SchedulerManager | None = None


def get_scheduler() -> SchedulerManager:
    global _scheduler_manager
    if _scheduler_manager is None:
        _scheduler_manager = SchedulerManager()
    return _scheduler_manager


async def _scheduled_cpe_sync() -> None:
    if settings.ingestion_bootstrap_on_startup:
        completed = await _initial_sync_already_completed("cpe_initial_sync")
        if not completed:
            log.info("scheduler.cpe_sync_skipped_initial_sync_incomplete")
            return
    await _execute_cpe_sync(limit=None, initial_sync=False)


async def _initial_cpe_sync() -> None:
    await _execute_cpe_sync(limit=0, initial_sync=True)


async def _execute_cpe_sync(*, limit: int | None, initial_sync: bool) -> None:
    pipeline = CPEPipeline()
    try:
        with opensearch_bulk_mode():
            result = await pipeline.sync(limit=limit, initial_sync=initial_sync)
        event = "scheduler.cpe_sync_completed" if not initial_sync else "scheduler.cpe_initial_sync_completed"
        log.info(event, **result)
    except Exception as exc:  # noqa: BLE001
        event = "scheduler.cpe_sync_failed" if not initial_sync else "scheduler.cpe_initial_sync_failed"
        log.exception(event, error=str(exc))
        await _notify_sync_failed("cpe_sync", str(exc))
    finally:
        await pipeline.close()

async def _scheduled_nvd_sync() -> None:
    if settings.ingestion_bootstrap_on_startup:
        completed = await _initial_sync_already_completed("nvd_initial_sync")
        if not completed:
            log.info("scheduler.nvd_sync_skipped_initial_sync_incomplete")
            return
    await _execute_nvd_sync(initial_sync=False)


async def _initial_nvd_sync() -> None:
    await _execute_nvd_sync(initial_sync=True)


async def _execute_nvd_sync(*, initial_sync: bool) -> None:
    pipeline_started_at = datetime.now(tz=UTC)
    pipeline = NVDPipeline()
    try:
        with opensearch_bulk_mode():
            result = await pipeline.sync(initial_sync=initial_sync)
        event = "scheduler.nvd_sync_completed" if not initial_sync else "scheduler.nvd_initial_sync_completed"
        log.info(event, **result)
        await _notify_new_vulnerabilities("NVD", result.get("ingested", 0))
        await _evaluate_watch_rules_after_pipeline("NVD", pipeline_started_at)
    except Exception as exc:  # noqa: BLE001
        event = "scheduler.nvd_sync_failed" if not initial_sync else "scheduler.nvd_initial_sync_failed"
        log.exception(event, error=str(exc))
        await _notify_sync_failed("nvd_sync", str(exc))


async def _scheduled_nvd_full_sync() -> None:
    """Weekly NVD full sync for data verification and integrity."""
    if settings.ingestion_bootstrap_on_startup:
        completed = await _initial_sync_already_completed("nvd_initial_sync")
        if not completed:
            log.info("scheduler.nvd_full_sync_skipped_initial_sync_incomplete")
            return

    log.info("scheduler.nvd_full_sync_starting")
    await _execute_nvd_sync(initial_sync=True)


async def _scheduled_kev_sync() -> None:
    if settings.ingestion_bootstrap_on_startup:
        completed = await _initial_sync_already_completed("kev_initial_sync")
        if not completed:
            log.info("scheduler.kev_sync_skipped_initial_sync_incomplete")
            return
    await _execute_kev_sync(initial_sync=False)


async def _initial_kev_sync() -> None:
    await _execute_kev_sync(initial_sync=True)


async def _execute_kev_sync(*, initial_sync: bool) -> None:
    pipeline_started_at = datetime.now(tz=UTC)
    pipeline = KevPipeline()
    try:
        with opensearch_bulk_mode():
            result = await pipeline.sync(initial_sync=initial_sync)
        event = "scheduler.kev_sync_completed" if not initial_sync else "scheduler.kev_initial_sync_completed"
        log.info(event, **result)
        await _evaluate_watch_rules_after_pipeline("KEV", pipeline_started_at)
    except Exception as exc:  # noqa: BLE001
        event = "scheduler.kev_sync_failed" if not initial_sync else "scheduler.kev_initial_sync_failed"
        log.exception(event, error=str(exc))
        await _notify_sync_failed("kev_sync", str(exc))

async def _scheduled_euvd_ingestion() -> None:
    if settings.ingestion_bootstrap_on_startup:
        completed = await _initial_sync_already_completed("euvd_initial_sync")
        if not completed:
            log.info("scheduler.euvd_ingestion_skipped_initial_sync_incomplete")
            return
    await _execute_euvd_ingestion(limit=None, initial_sync=False)


async def _initial_euvd_ingestion() -> None:
    await _execute_euvd_ingestion(limit=0, initial_sync=True)


async def _execute_euvd_ingestion(*, limit: int | None, initial_sync: bool) -> None:
    pipeline_started_at = datetime.now(tz=UTC)
    try:
        with opensearch_bulk_mode():
            result = await run_ingestion(limit=limit, initial_sync=initial_sync)
        event = (
            "scheduler.euvd_ingestion_completed"
            if not initial_sync
            else "scheduler.euvd_initial_sync_completed"
        )
        log.info(event, **result)
        await _notify_new_vulnerabilities("EUVD", result.get("ingested", 0))
        await _evaluate_watch_rules_after_pipeline("EUVD", pipeline_started_at)
    except Exception as exc:  # noqa: BLE001
        event = (
            "scheduler.euvd_ingestion_failed"
            if not initial_sync
            else "scheduler.euvd_initial_sync_failed"
        )
        log.exception(event, error=str(exc))
        await _notify_sync_failed("euvd_ingestion", str(exc))


async def _scheduled_euvd_full_sync() -> None:
    """Weekly EUVD full sync for data verification and integrity."""
    if settings.ingestion_bootstrap_on_startup:
        completed = await _initial_sync_already_completed("euvd_initial_sync")
        if not completed:
            log.info("scheduler.euvd_full_sync_skipped_initial_sync_incomplete")
            return

    log.info("scheduler.euvd_full_sync_starting")
    await _execute_euvd_ingestion(limit=None, initial_sync=True)


async def _initial_sync_already_completed(job_name: str) -> bool:
    """Return True if the given initial sync job finished successfully before."""

    try:
        state_repo = await IngestionStateRepository.create()
        state: dict[str, Any] | None = await state_repo.get_state(f"job:{job_name}")
    except Exception as exc:  # noqa: BLE001 - bootstrap should continue even if lookup fails
        log.warning(
            "scheduler.initial_sync_state_check_failed",
            job=job_name,
            error=str(exc),
        )
        return False

    if not state:
        return False
    return state.get("status") == "completed"


async def _run_catalog_catchup_jobs() -> None:
    """Kick off CWE + CAPEC syncs at startup if the on-disk data has drifted.

    Looks at the most recent successful sync (initial or scheduled) for each
    catalog. If that timestamp is older than ``interval_days × multiplier``
    or no successful run is recorded, runs the sync immediately. Logs the
    decision either way so admins can see why a sync did or didn't fire.
    """
    multiplier = settings.scheduler_catalog_stale_catchup_multiplier
    if multiplier <= 0:
        return

    catalogs = (
        ("cwe", settings.scheduler_cwe_interval_days, _execute_cwe_sync),
        ("capec", settings.scheduler_capec_interval_days, _execute_capec_sync),
    )

    for label, interval_days, executor in catalogs:
        threshold = timedelta(days=interval_days * multiplier)
        try:
            latest = await _latest_successful_sync_finished_at(
                f"{label}_sync", f"{label}_initial_sync"
            )
        except Exception as exc:  # noqa: BLE001 - never let one catalog block the other
            log.warning(
                "scheduler.catalog_catchup_state_check_failed",
                catalog=label,
                error=str(exc),
            )
            continue

        if latest is None:
            log.info(
                "scheduler.catalog_catchup_no_history",
                catalog=label,
                action="bootstrap-will-run",
            )
            continue

        age = datetime.now(UTC) - latest
        if age <= threshold:
            log.info(
                "scheduler.catalog_catchup_skipped",
                catalog=label,
                age_days=round(age.total_seconds() / 86400, 1),
                threshold_days=round(threshold.total_seconds() / 86400, 1),
            )
            continue

        log.warning(
            "scheduler.catalog_catchup_triggered",
            catalog=label,
            age_days=round(age.total_seconds() / 86400, 1),
            threshold_days=round(threshold.total_seconds() / 86400, 1),
        )
        asyncio.create_task(
            executor(initial_sync=False),  # type: ignore[arg-type]
            name=f"catalog-catchup-{label}",
        )


async def _latest_successful_sync_finished_at(*job_names: str) -> datetime | None:
    """Return the newest ``finished_at`` from successful runs of the given jobs."""

    state_repo = await IngestionStateRepository.create()
    newest: datetime | None = None
    for job_name in job_names:
        state = await state_repo.get_state(f"job:{job_name}")
        if not state or state.get("status") != "completed":
            continue
        finished_at = state.get("finished_at")
        if isinstance(finished_at, str):
            try:
                finished_at = datetime.fromisoformat(finished_at.replace("Z", "+00:00"))
            except ValueError:
                continue
        if not isinstance(finished_at, datetime):
            continue
        if finished_at.tzinfo is None:
            finished_at = finished_at.replace(tzinfo=UTC)
        if newest is None or finished_at > newest:
            newest = finished_at
    return newest


async def _initial_cwe_sync() -> None:
    """Initial CWE cache prefetch on startup."""
    await _execute_cwe_sync(initial_sync=True)


async def _scheduled_cwe_sync() -> None:
    """Scheduled CWE cache refresh job (runs weekly)."""
    await _execute_cwe_sync(initial_sync=False)


async def _execute_cwe_sync(*, initial_sync: bool) -> None:
    """Execute CWE cache refresh with job tracking."""
    state_repository = await IngestionStateRepository.create()
    tracker = JobTracker(state_repository)

    job_name = "cwe_initial_sync" if initial_sync else "cwe_sync"
    label = "CWE Initial Cache Prefetch" if initial_sync else "CWE Cache Refresh"

    ctx = await tracker.start(
        job_name,
        label=label,
        initial_sync=initial_sync,
    )

    try:
        log.info("scheduler.cwe_sync_started", initial_sync=initial_sync)
        cwe_service = get_cwe_service()

        # Clear in-memory cache
        cwe_service.clear_cache()

        # Sync ALL CWEs from MITRE API
        stats = await cwe_service.sync_all_cwes()

        # Only delete old entries if sync was successful (fetched > 0)
        deleted = 0
        if stats["fetched"] > 0:
            # Delete old MongoDB entries (older than 7 days)
            deleted = await cwe_service.clear_old_entries()
        else:
            log.warning("scheduler.cwe_sync_no_data_fetched",
                       message="Skipping deletion of old entries as no new data was fetched")

        result = {
            "fetched": stats["fetched"],
            "inserted": stats["inserted"],
            "updated": stats["updated"],
            "unchanged": stats["unchanged"],
            "failed": stats["failed"],
            "deleted_old": deleted,
            "initial_sync": initial_sync,
        }

        await tracker.finish(ctx, **result)
        log.info("scheduler.cwe_sync_completed", **result)
    except Exception as exc:  # noqa: BLE001
        error_msg = str(exc)
        await tracker.fail(ctx, error_msg)
        log.exception("scheduler.cwe_sync_failed", error=error_msg, initial_sync=initial_sync)
        await _notify_sync_failed("cwe_sync", error_msg)


async def _initial_capec_sync() -> None:
    """Initial CAPEC cache prefetch on startup."""
    await _execute_capec_sync(initial_sync=True)


async def _scheduled_capec_sync() -> None:
    """Scheduled CAPEC cache refresh job (runs weekly)."""
    await _execute_capec_sync(initial_sync=False)


async def _execute_capec_sync(*, initial_sync: bool) -> None:
    """Execute CAPEC cache refresh with job tracking."""
    state_repository = await IngestionStateRepository.create()
    tracker = JobTracker(state_repository)

    job_name = "capec_initial_sync" if initial_sync else "capec_sync"
    label = "CAPEC Initial Cache Prefetch" if initial_sync else "CAPEC Cache Refresh"

    ctx = await tracker.start(
        job_name,
        label=label,
        initial_sync=initial_sync,
    )

    try:
        log.info("scheduler.capec_sync_started", initial_sync=initial_sync)
        capec_service = get_capec_service()

        capec_service.clear_cache()

        stats = await capec_service.sync_all_capecs()

        deleted = 0
        if stats["fetched"] > 0:
            deleted = await capec_service.clear_old_entries()
        else:
            log.warning(
                "scheduler.capec_sync_no_data_fetched",
                message="Skipping deletion of old entries as no new data was fetched",
            )

        result = {
            "fetched": stats["fetched"],
            "inserted": stats["inserted"],
            "updated": stats["updated"],
            "unchanged": stats["unchanged"],
            "failed": stats["failed"],
            "deleted_old": deleted,
            "initial_sync": initial_sync,
        }

        await tracker.finish(ctx, **result)
        log.info("scheduler.capec_sync_completed", **result)
    except Exception as exc:  # noqa: BLE001
        error_msg = str(exc)
        await tracker.fail(ctx, error_msg)
        log.exception("scheduler.capec_sync_failed", error=error_msg, initial_sync=initial_sync)
        await _notify_sync_failed("capec_sync", error_msg)


async def _scheduled_csaf_sync() -> None:
    """Scheduled CSAF read: every enabled source, new and changed documents only."""
    from app.services.csaf_service import get_csaf_service

    try:
        result = await get_csaf_service().sync_all()
        log.info("scheduler.csaf_sync_completed", **result)
    except Exception as exc:  # noqa: BLE001
        log.exception("scheduler.csaf_sync_failed", error=str(exc))
        await _notify_sync_failed("csaf_sync", str(exc))


async def _scheduled_remediation_sync() -> None:
    """Rebuild the fix-first list from the latest scans and the inventory."""
    from app.services.remediation_service import get_remediation_service

    try:
        await get_remediation_service().sync()
    except Exception as exc:  # noqa: BLE001
        log.exception("scheduler.remediation_sync_failed", error=str(exc))


def _digest_timezone() -> str:
    import os

    return os.environ.get("TZ") or "UTC"


async def _scheduled_digest_rules() -> None:
    from app.services.notification_service import get_notification_service

    sent = await get_notification_service().evaluate_digest_rules()
    if sent:
        log.info("scheduler.weekly_digest_sent", sent=sent)


async def _scheduled_nuclei_templates_sync() -> None:
    """Scheduled Nuclei template index sync. Writes only exploit_signals, never a vulnerability document."""
    from app.services.ingestion.nuclei_templates import NucleiTemplatesPipeline

    pipeline = NucleiTemplatesPipeline()
    try:
        result = await pipeline.sync()
        log.info("scheduler.nuclei_templates_sync_completed", **result)
    except Exception as exc:  # noqa: BLE001
        log.exception("scheduler.nuclei_templates_sync_failed", error=str(exc))
        await _notify_sync_failed("nuclei_templates_sync", str(exc))
    finally:
        await pipeline.close()


async def _scheduled_vulncheck_kev_sync() -> None:
    """Scheduled VulnCheck KEV sync. Writes only exploit_signals, never a vulnerability document."""
    from app.services.ingestion.vulncheck_kev import VulnCheckKevPipeline

    pipeline = VulnCheckKevPipeline()
    try:
        result = await pipeline.sync()
        log.info("scheduler.vulncheck_kev_sync_completed", **result)
    except Exception as exc:  # noqa: BLE001
        log.exception("scheduler.vulncheck_kev_sync_failed", error=str(exc))
        await _notify_sync_failed("vulncheck_kev_sync", str(exc))
    finally:
        await pipeline.close()


async def _scheduled_inventory_list_pull() -> None:
    """Fetch the system lists whose interval has passed. Each failure stays on its source."""
    from app.services.inventory_list_source_service import get_inventory_list_source_service

    try:
        ran = await (await get_inventory_list_source_service()).pull_due()
        if ran:
            log.info("scheduler.inventory_list_pull_completed", sources=ran)
    except Exception as exc:  # noqa: BLE001
        log.exception("scheduler.inventory_list_pull_failed", error=str(exc))


async def _scheduled_system_stale_check() -> None:
    """Send ``system_stale`` notifications for systems that went silent since the last check."""
    from app.services.notification_service import get_notification_service

    sent = await get_notification_service().evaluate_system_stale_rules()
    if sent:
        log.info("scheduler.system_stale_notified", notifications=sent)


async def _scheduled_service_watch() -> None:
    """Read the followed services' status pages, due security feeds and new CERT mentions."""
    from app.services.followed_service_service import get_followed_service_service

    try:
        result = await (await get_followed_service_service()).poll_all()
        if result.get("changes") or result.get("failed"):
            log.info("scheduler.service_watch_completed", **result)
    except Exception as exc:  # noqa: BLE001
        log.exception("scheduler.service_watch_failed", error=str(exc))


async def _scheduled_cert_feeds_sync() -> None:
    """Scheduled CERT advisory feed sync job."""
    await _execute_cert_feeds_sync()


async def _execute_cert_feeds_sync() -> None:
    """Execute the CERT advisory feed sync. It writes no vulnerability documents, so watch rules stay out of it."""
    pipeline = CertFeedPipeline()
    try:
        result = await pipeline.sync()
        log.info("scheduler.cert_feeds_sync_completed", **result)
    except Exception as exc:  # noqa: BLE001
        log.exception("scheduler.cert_feeds_sync_failed", error=str(exc))
        await _notify_sync_failed("cert_feeds_sync", str(exc))
    finally:
        await pipeline.close()


async def _scheduled_circl_sync() -> None:
    """Scheduled CIRCL enrichment sync job."""
    await _execute_circl_sync()


async def _execute_circl_sync() -> None:
    """Execute CIRCL enrichment sync."""
    pipeline_started_at = datetime.now(tz=UTC)
    pipeline = CirclPipeline()
    try:
        with opensearch_bulk_mode():
            result = await pipeline.sync()
        log.info("scheduler.circl_sync_completed", **result)
        await _evaluate_watch_rules_after_pipeline("CIRCL", pipeline_started_at)
    except Exception as exc:  # noqa: BLE001
        log.exception("scheduler.circl_sync_failed", error=str(exc))
        await _notify_sync_failed("circl_sync", str(exc))
    finally:
        await pipeline.close()


async def _scheduled_ghsa_sync() -> None:
    """Scheduled GHSA sync job."""
    if settings.ingestion_bootstrap_on_startup:
        completed = await _initial_sync_already_completed("ghsa_initial_sync")
        if not completed:
            log.info("scheduler.ghsa_sync_skipped_initial_sync_incomplete")
            return
    await _execute_ghsa_sync(initial_sync=False)


async def _initial_ghsa_sync() -> None:
    """Initial GHSA sync on startup."""
    await _execute_ghsa_sync(initial_sync=True)


async def _execute_ghsa_sync(*, initial_sync: bool) -> None:
    """Execute GHSA sync."""
    pipeline_started_at = datetime.now(tz=UTC)
    pipeline = GhsaPipeline()
    try:
        # limit=0 for initial sync means no limit (fetch all advisories)
        limit = 0 if initial_sync else None
        with opensearch_bulk_mode():
            result = await pipeline.sync(limit=limit, initial_sync=initial_sync)
        event = "scheduler.ghsa_sync_completed" if not initial_sync else "scheduler.ghsa_initial_sync_completed"
        log.info(event, **result)
        await _notify_new_vulnerabilities("GHSA", result.get("created", 0))
        await _evaluate_watch_rules_after_pipeline("GHSA", pipeline_started_at)
    except Exception as exc:  # noqa: BLE001
        event = "scheduler.ghsa_sync_failed" if not initial_sync else "scheduler.ghsa_initial_sync_failed"
        log.exception(event, error=str(exc))
        await _notify_sync_failed("ghsa_sync", str(exc))
    finally:
        await pipeline.close()


async def _scheduled_osv_sync() -> None:
    """Scheduled OSV sync job."""
    if settings.ingestion_bootstrap_on_startup:
        completed = await _initial_sync_already_completed("osv_initial_sync")
        if not completed:
            log.info("scheduler.osv_sync_skipped_initial_sync_incomplete")
            return
    await _execute_osv_sync(initial_sync=False)


async def _initial_osv_sync() -> None:
    """Initial OSV sync on startup."""
    await _execute_osv_sync(initial_sync=True)


async def _execute_osv_sync(*, initial_sync: bool) -> None:
    """Execute OSV sync."""
    pipeline_started_at = datetime.now(tz=UTC)
    pipeline = OsvPipeline()
    try:
        limit = 0 if initial_sync else None
        with opensearch_bulk_mode():
            result = await pipeline.sync(limit=limit, initial_sync=initial_sync)
        event = "scheduler.osv_sync_completed" if not initial_sync else "scheduler.osv_initial_sync_completed"
        log.info(event, **result)
        await _notify_new_vulnerabilities("OSV", result.get("created", 0))
        await _evaluate_watch_rules_after_pipeline("OSV", pipeline_started_at)
        await _run_sca_malware_watch(pipeline_started_at)
    except Exception as exc:  # noqa: BLE001
        event = "scheduler.osv_sync_failed" if not initial_sync else "scheduler.osv_initial_sync_failed"
        log.exception(event, error=str(exc))
        await _notify_sync_failed("osv_sync", str(exc))
    finally:
        await pipeline.close()


async def _run_sca_malware_watch(_pipeline_started_at: datetime) -> None:
    """Cross-check newly arrived MAL-* records against existing SCA scan SBOMs.

    Fail-soft: errors here must not bubble up — the OSV pipeline already
    committed its state. The watcher tracks its own watermark in
    ``ingestion_state`` independently of the pipeline timestamps, so a
    single failed run doesn't lose records (the next run picks up from
    the previous successful watermark, not from this OSV run's start time).
    """
    try:
        watcher = await get_sca_malware_watch_service()
        # ``since=None`` → use the watcher's own watermark. Bootstrap path
        # silently seeds on the first call after deploy.
        await watcher.process_new_mal_records()
    except Exception as exc:  # noqa: BLE001
        log.warning("sca_malware_watch.run_failed", error=str(exc), exc_info=True)


async def _scheduled_osv_full_sync() -> None:
    """Weekly OSV full sync — re-pulls each ecosystem's all.zip.

    Heals any drift left by partial incremental syncs (cap or timeout) and
    triggers absorption of GHSA placeholders the GHSA pipeline created in
    the meantime, since `upsert_from_osv` runs the absorption pre-pass on
    every MAL- doc it inserts/updates.
    """
    if settings.ingestion_bootstrap_on_startup:
        completed = await _initial_sync_already_completed("osv_initial_sync")
        if not completed:
            log.info("scheduler.osv_full_sync_skipped_initial_sync_incomplete")
            return

    log.info("scheduler.osv_full_sync_starting")
    await _execute_osv_sync(initial_sync=True)


async def _delayed_watch_rule_evaluation() -> None:
    """Evaluate watch rules once on startup after a short delay.

    Covers the gap between container restart and the first scheduled
    pipeline run, ensuring any new vulnerabilities trigger notifications.
    """
    await asyncio.sleep(30)
    log.info("scheduler.startup_watch_rule_evaluation")
    await _evaluate_watch_rules_after_pipeline("startup")


async def _delayed_auto_scan_bootstrap() -> None:
    """Run auto-scan once on startup after a short delay."""
    await asyncio.sleep(30)
    log.info("scheduler.auto_scan_bootstrap_start")
    await _scheduled_auto_scans()


async def _scheduled_stale_scan_watchdog() -> None:
    try:
        scan_service = await get_scan_service()
        count = await scan_service.cancel_stale_scans()
        if count:
            log.info("scheduler.stale_scans_cancelled", count=count)
    except Exception as exc:  # noqa: BLE001 - the watchdog must not take the scheduler down
        log.warning("scheduler.stale_scan_watchdog_failed", error=str(exc))


async def _scheduled_check_cleanup() -> None:
    try:
        scan_service = await get_scan_service()
        count = await scan_service.purge_expired_checks()
        if count:
            log.info("scheduler.expired_checks_deleted", count=count)
    except Exception as exc:  # noqa: BLE001 - cleanup must not take the scheduler down
        log.warning("scheduler.check_cleanup_failed", error=str(exc))


async def _scheduled_scan_history_cleanup() -> None:
    try:
        scan_service = await get_scan_service()
        count = await scan_service.purge_scan_history()
        if count:
            log.info("scheduler.old_scans_deleted", count=count)
    except Exception as exc:  # noqa: BLE001 - cleanup must not take the scheduler down
        log.warning("scheduler.scan_history_cleanup_failed", error=str(exc))


async def _scheduled_auto_scans() -> None:
    """Submit scans for all targets with auto_scan enabled, skipping unchanged targets.

    Scans are staggered with a delay between submissions to avoid overwhelming
    the scanner sidecar with concurrent git clones and scanner processes.
    """
    try:
        scan_service = await get_scan_service()
        targets = await scan_service.list_auto_scan_targets()
        if not targets:
            log.info("scheduler.auto_scan_no_targets")
            return

        submitted = 0
        skipped = 0
        for target in targets:
            target_id = target.get("target_id", "")
            target_type = target.get("type", "container_image")
            target_scanners = target.get("scanners") or ["trivy", "grype", "syft"]
            try:
                changed = await scan_service.check_target_changed(target_id, target_type, target)
                if not changed:
                    log.info("scheduler.auto_scan_skipped_unchanged", target_id=target_id)
                    skipped += 1
                    continue
                await scan_service.submit_scan(
                    target=target_id,
                    target_type=target_type,
                    scanners=target_scanners,
                    source="scheduled",
                )
                submitted += 1
                # Stagger submissions so the scanner sidecar doesn't get overwhelmed
                await asyncio.sleep(10)
            except Exception as exc:  # noqa: BLE001
                log.warning("scheduler.auto_scan_target_failed", target_id=target_id, error=str(exc))

        log.info("scheduler.auto_scan_completed", targets=len(targets), submitted=submitted, skipped=skipped)
    except Exception as exc:  # noqa: BLE001
        log.exception("scheduler.auto_scan_failed", error=str(exc))
