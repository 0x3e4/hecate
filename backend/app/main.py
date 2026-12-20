from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1.routes import api_router
from app.core.config import settings
from app.core.logging_config import configure_logging
from app.core.request_audit import RequestAuditMiddleware
from app.services.scheduling.manager import get_scheduler
from app.services.ingestion.startup_cleanup import cleanup_stale_jobs
from app.services.stats_service import get_stats_service
from app.services.cwe_service import get_cwe_service

# Configure logging at module import time
configure_logging()


def _warn_on_insecure_default_secrets() -> None:
    """Log a prominent warning when a known example/placeholder secret is in use
    outside development (e.g. ``MONGO_PASSWORD=changeme`` copied from .env.example).

    A warning rather than a hard boot-refusal so an upgrade of a running instance
    is never bricked — but loud enough that it can't be missed in the logs."""
    if not settings.is_production_like():
        return
    insecure = settings.insecure_default_warnings()
    if insecure:
        import structlog

        structlog.get_logger().warning(
            "config.insecure_default_secrets",
            secrets=insecure,
            environment=settings.environment,
            hint="These secrets use a known example/placeholder value — change them before exposing this instance.",
        )


def _warn_on_auth_misconfiguration() -> None:
    """Point out OIDC settings that work in a lab but not behind a proxy or for an admin."""
    if not settings.oidc_enabled:
        return
    import structlog

    log = structlog.get_logger()
    if not settings.oidc_admin_groups.strip():
        log.warning(
            "auth.no_admin_groups",
            hint="OIDC_ADMIN_GROUPS is empty, so nobody can sign in as admin; the system password still works.",
        )
    if settings.is_production_like() and not settings.auth_public_url.strip():
        log.warning(
            "auth.public_url_unset",
            hint="Set AUTH_PUBLIC_URL to the browser-facing URL so the OIDC redirect URI and Secure cookie are right.",
        )


def create_app() -> FastAPI:
    """Application factory so tests can instantiate the app."""
    app = FastAPI(
        title="Hecate API",
        description="Vulnerability intelligence API.",
        version="1.0.0",
        openapi_url="/api/openapi.json",
        docs_url="/api/docs",
        redoc_url="/api/redoc",
    )

    # Never pair a wildcard origin with credentials (spec-violating, and it
    # let any web page drive-by read the API). With explicit origins we can
    # safely allow credentials; with the "*" default we serve wildcard reads
    # but without credentials — Hecate authenticates via headers, not cookies.
    cors_origins = [o.strip() for o in settings.cors_origins.split(",") if o.strip()]
    if not cors_origins or cors_origins == ["*"]:
        allow_origins, allow_credentials = ["*"], False
    else:
        allow_origins, allow_credentials = cors_origins, True

    app.add_middleware(
        CORSMiddleware,
        allow_origins=allow_origins,
        allow_credentials=allow_credentials,
        allow_methods=["*"],
        allow_headers=["*"],
        # So the SPA can read the write-gate and sign-in markers in cross-origin setups.
        expose_headers=["X-Write-Auth-Required", "X-Auth-Required", "X-Auth-Role-Required"],
    )
    # Added last, so it wraps CORS: binds the caller for the gates and records
    # every API write, including the ones refused before reaching a route.
    app.add_middleware(RequestAuditMiddleware)

    app.include_router(api_router, prefix=settings.api_prefix)

    # Mount MCP server (fail-closed: enabled AND either OAuth fully configured OR dev-mode auth bypass)
    #
    # The MCP_AUTH_DISABLED bypass grants every request full read+write and is a
    # DEV-ONLY escape hatch; refuse it in any production-like environment so a
    # single env var can never expose /mcp unauthenticated on a real deployment.
    _mcp_auth_bypass = settings.mcp_auth_bypass_active
    if settings.mcp_enabled and settings.mcp_auth_disabled and settings.is_production_like():
        import structlog

        structlog.get_logger().error(
            "mcp.auth_disabled_refused_in_production",
            environment=settings.environment,
            hint="MCP_AUTH_DISABLED is a dev-only bypass and is ignored outside "
            "development; configure MCP OAuth to enable /mcp here.",
        )
    _mcp_server = None
    if settings.mcp_enabled and (
        _mcp_auth_bypass
        or (
            settings.mcp_oauth_provider
            and settings.mcp_oauth_client_id
            and settings.mcp_oauth_client_secret
        )
    ):
        from app.mcp.server import create_mcp_app
        from app.mcp.oauth import router as oauth_router

        # OAuth endpoints must be on the main FastAPI app (not behind auth middleware)
        app.include_router(oauth_router)
        # MCP protocol endpoint (behind auth middleware)
        mcp_asgi, _mcp_server = create_mcp_app()
        app.mount("", mcp_asgi)

    @app.on_event("startup")
    async def _startup_scheduler() -> None:  # pragma: no cover - wiring code
        _warn_on_insecure_default_secrets()
        _warn_on_auth_misconfiguration()
        await cleanup_stale_jobs()
        await _cancel_scans_left_by_restart()
        await get_scheduler().start()
        # Start MCP session manager if MCP is enabled
        if _mcp_server is not None:
            import asyncio
            app.state.mcp_session_cm = _mcp_server.session_manager.run()
            await app.state.mcp_session_cm.__aenter__()
            if not _mcp_auth_bypass:
                # Clients registered before the restart can sign in again
                # without registering anew; their tokens are read on demand.
                from app.mcp.oauth import load_registered_clients

                await load_registered_clients()
        # Warm up caches in background to improve first page load
        import asyncio
        asyncio.create_task(_warm_stats_cache())
        asyncio.create_task(_warm_cwe_cache())
        asyncio.create_task(_backfill_target_scan_state())
        asyncio.create_task(_backfill_target_summaries_v4())
        asyncio.create_task(_backfill_sbom_component_count_v2())
        asyncio.create_task(_backfill_findings_rollup())
        asyncio.create_task(_backfill_inventory_systems())
        asyncio.create_task(_reconcile_orphaned_target_data())

    async def _cancel_scans_left_by_restart() -> None:  # pragma: no cover - crash-recovery sweep
        """Scans still running or pending from the previous process can never finish."""
        import structlog
        log = structlog.get_logger()
        try:
            from app.services.scan_service import RESTART_CANCEL_REASON, get_scan_service
            svc = await get_scan_service()
            count = await svc.cancel_stale_scans(grace_seconds=0, orphan_reason=RESTART_CANCEL_REASON)
            if count:
                log.info("startup.stale_scans_cancelled", count=count)
        except Exception as e:
            log.warning("startup.stale_scans_cancel_failed", error=str(e))

    async def _warm_stats_cache() -> None:  # pragma: no cover - cache warming
        """Warm up the stats cache on startup to improve first request performance."""
        try:
            import structlog
            log = structlog.get_logger()
            log.info("stats.cache_warming_started")
            stats_service = get_stats_service()
            await stats_service.get_overview()
            log.info("stats.cache_warming_completed")
        except Exception as e:
            import structlog
            log = structlog.get_logger()
            log.warning("stats.cache_warming_failed", error=str(e))

    async def _warm_cwe_cache() -> None:  # pragma: no cover - cache warming
        """Prefetch common CWE descriptions for AI analysis."""
        try:
            import structlog
            log = structlog.get_logger()
            log.info("cwe.cache_warming_started")
            cwe_service = get_cwe_service()
            prefetched = await cwe_service.prefetch_common_cwes()
            log.info("cwe.cache_warming_completed", prefetched=prefetched)
        except Exception as e:
            import structlog
            log = structlog.get_logger()
            log.warning("cwe.cache_warming_failed", error=str(e))

    async def _backfill_target_scan_state() -> None:  # pragma: no cover - one-time migration
        """Populate denormalized scan state on targets that don't have it yet."""
        try:
            import structlog
            log = structlog.get_logger()
            from app.services.scan_service import get_scan_service
            svc = await get_scan_service()
            count = await svc.backfill_target_scan_state()
            if count:
                log.info("startup.backfill_target_scan_state_completed", targets_updated=count)
        except Exception as e:
            import structlog
            log = structlog.get_logger()
            log.warning("startup.backfill_target_scan_state_failed", error=str(e))

    async def _backfill_target_summaries_v4() -> None:  # pragma: no cover - one-time migration
        """Re-derive target summaries using CVE-only dedup (summary_version 4)."""
        try:
            import structlog
            log = structlog.get_logger()
            from app.services.scan_service import get_scan_service
            svc = await get_scan_service()
            count = await svc.backfill_target_summaries_v4()
            if count:
                log.info("startup.backfill_target_summaries_v4_completed", targets_updated=count)
        except Exception as e:
            import structlog
            log = structlog.get_logger()
            log.warning("startup.backfill_target_summaries_v4_failed", error=str(e))

    async def _backfill_sbom_component_count_v2() -> None:  # pragma: no cover - one-time migration
        """Convert raw SBOM row counts on legacy scans to distinct (name, version)."""
        try:
            import structlog
            log = structlog.get_logger()
            from app.services.scan_service import get_scan_service
            svc = await get_scan_service()
            count = await svc.backfill_sbom_component_count_v2()
            if count:
                log.info("startup.backfill_sbom_component_count_v2_completed", scans_updated=count)
        except Exception as e:
            import structlog
            log = structlog.get_logger()
            log.warning("startup.backfill_sbom_component_count_v2_failed", error=str(e))

    async def _backfill_findings_rollup() -> None:  # pragma: no cover - idempotent migration
        """Rollup rows (scan_findings_current) for every latest scan that has none."""
        import structlog
        log = structlog.get_logger()
        try:
            from app.services.scan_service import get_scan_service
            svc = await get_scan_service()
            await svc.backfill_findings_rollup()
        except Exception as e:
            log.warning("startup.backfill_findings_rollup_failed", error=str(e))

    async def _backfill_inventory_systems() -> None:  # pragma: no cover - idempotent migration
        """SBOM-import targets that say what they are (host, node) become inventory systems."""
        from app.services.inventory_system_service import get_inventory_system_service

        await get_inventory_system_service().backfill_from_targets()

    async def _reconcile_orphaned_target_data() -> None:  # pragma: no cover - crash-recovery sweep
        """Clean up scan data left behind by a target delete interrupted mid-cascade."""
        try:
            import structlog
            log = structlog.get_logger()
            from app.services.scan_service import get_scan_service
            svc = await get_scan_service()
            count = await svc.reconcile_orphaned_target_data()
            if count:
                log.info("startup.reconcile_orphaned_target_data_completed", targets_cleaned=count)
        except Exception as e:
            import structlog
            log = structlog.get_logger()
            log.warning("startup.reconcile_orphaned_target_data_failed", error=str(e))

    @app.on_event("shutdown")
    async def _shutdown_scheduler() -> None:  # pragma: no cover - wiring code
        # Stop MCP session manager
        if hasattr(app.state, "mcp_session_cm"):
            await app.state.mcp_session_cm.__aexit__(None, None, None)
        await get_scheduler().shutdown()

    return app


app = create_app()
