from functools import lru_cache
from typing import Annotated, Any

from pydantic import Field
from pydantic.functional_validators import BeforeValidator
from pydantic_settings import BaseSettings, SettingsConfigDict


def _empty_string_to_none(value: Any) -> Any:
    if isinstance(value, str) and value.strip() == "":
        return None
    return value


OptionalInt = Annotated[int | None, BeforeValidator(_empty_string_to_none)]


class Settings(BaseSettings):
    api_prefix: str = "/api/v1"
    environment: str = "development"
    log_level: str = "INFO"
    # Comma-separated allowed CORS origins for the browser SPA. Default "*"
    # keeps wildcard read access for existing deployments but is served WITHOUT
    # `Access-Control-Allow-Credentials` (Hecate authenticates via headers, not
    # cookies, so nothing breaks). Set to explicit origin(s) — e.g.
    # "https://hecate.example.com" — to scope reads and re-enable credentials.
    cors_origins: str = "*"
    openai_api_key: str | None = None
    openai_model: str = "gpt-4o-mini"
    openai_reasoning_effort: str = "medium"
    ai_max_output_tokens: int = 16000
    anthropic_api_key: str | None = None
    anthropic_model: str = "claude-3-haiku-20240307"
    google_gemini_api_key: str | None = None
    google_gemini_model: str = "gemini-1.5-flash"
    openai_compatible_base_url: str | None = None
    openai_compatible_api_key: str | None = None
    openai_compatible_model: str = ""
    openai_compatible_label: str = "Local / OpenAI-Compatible"
    ai_response_language: str = "en"
    ai_web_search_enabled: bool = True
    ai_analysis_password: str | None = None
    ai_batch_max_vulns: int = 10
    system_password: str | None = None
    mongo_url: str = "mongodb://mongo:27017"
    mongo_username: str | None = None
    mongo_password: str | None = None
    mongo_tls: bool = False
    mongo_tls_cert_key_file: str | None = None
    mongo_db: str = "hecate"
    mongo_vulnerabilities_collection: str = "vulnerabilities"
    mongo_cpe_collection: str = "cpe_catalog"
    mongo_asset_vendors_collection: str = "asset_vendors"
    mongo_asset_products_collection: str = "asset_products"
    mongo_asset_versions_collection: str = "asset_versions"
    mongo_ingestion_state_collection: str = "ingestion_state"
    mongo_ingestion_log_collection: str = "ingestion_logs"
    mongo_kev_collection: str = "known_exploited_vulnerabilities"
    mongo_cert_advisories_collection: str = "cert_advisories"
    mongo_advisory_feeds_collection: str = "advisory_feeds"
    mongo_cwe_collection: str = "cwe_catalog"
    mongo_capec_collection: str = "capec_catalog"
    mongo_saved_searches_collection: str = "saved_searches"
    mongo_scan_targets_collection: str = "scan_targets"
    mongo_scans_collection: str = "scans"
    mongo_scan_findings_collection: str = "scan_findings"
    # One slim row per (target, vulnerability, package, version) of each target's
    # latest completed scan; the consolidated findings list reads it.
    mongo_scan_findings_current_collection: str = "scan_findings_current"
    mongo_scan_sbom_collection: str = "scan_sbom_components"
    mongo_scan_layers_collection: str = "scan_layer_analysis"
    mongo_notification_rules_collection: str = "notification_rules"
    mongo_notification_channels_collection: str = "notification_channels"
    mongo_notification_templates_collection: str = "notification_templates"
    mongo_license_policies_collection: str = "license_policies"
    mongo_environment_inventory_collection: str = "environment_inventory"
    mongo_environment_inventory_history_collection: str = "environment_inventory_history"
    mongo_inventory_systems_collection: str = "inventory_systems"
    mongo_inventory_list_sources_collection: str = "inventory_list_sources"
    mongo_followed_services_collection: str = "followed_services"
    mongo_service_events_collection: str = "service_events"
    mongo_csaf_sources_collection: str = "csaf_sources"
    mongo_csaf_documents_collection: str = "csaf_documents"
    mongo_csaf_entries_collection: str = "csaf_entries"
    mongo_remediation_items_collection: str = "remediation_items"
    mongo_malware_intel_collection: str = "malware_intel"
    mongo_app_settings_collection: str = "app_settings"
    mongo_api_tokens_collection: str = "api_tokens"
    mongo_vex_rules_collection: str = "vex_rules"
    mongo_package_releases_collection: str = "package_releases"
    mongo_exploit_signals_collection: str = "exploit_signals"
    opensearch_url: str = "https://opensearch:9200"
    opensearch_username: str | None = None
    opensearch_password: str | None = None
    opensearch_index: str = "hecate-vulnerabilities"
    opensearch_index_total_fields_limit: int = 2000
    opensearch_index_max_result_window: int = 200000
    opensearch_verify_certs: bool = False
    opensearch_ca_cert: str | None = None

    http_ca_bundle: str | None = None

    euvd_base_url: str = "https://euvdservices.enisa.europa.eu/api"
    euvd_timeout_seconds: int = 30
    euvd_page_size: int = 250
    euvd_rate_limit_seconds: float = 1.0
    euvd_max_retries: int = 3
    euvd_retry_backoff_seconds: float = 5.0
    euvd_max_records_per_run: OptionalInt = None
    vulnerability_initial_backfill_since: str | None = None

    nvd_base_url: str = "https://services.nvd.nist.gov/rest/json"
    nvd_api_key: str | None = None
    nvd_timeout_seconds: int = 60
    nvd_rate_limit_seconds: float = 6.0
    nvd_page_size: int = 2000
    nvd_max_retries: int = 5
    nvd_retry_backoff_seconds: float = 5.0
    nvd_max_records_per_run: OptionalInt = None

    cpe_base_url: str = "https://services.nvd.nist.gov/rest/json/cpes/2.0"
    cpe_max_records_per_run: OptionalInt = 10000

    kev_feed_url: str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

    cwe_base_url: str = "https://cwe-api.mitre.org/api/v1"
    cwe_timeout_seconds: int = 30
    cwe_rate_limit_seconds: float = 1.0

    capec_xml_url: str = "https://capec.mitre.org/data/xml/capec_latest.xml"
    capec_timeout_seconds: int = 60

    circl_base_url: str = "https://vulnerability.circl.lu/api"
    circl_timeout_seconds: int = 30
    circl_rate_limit_seconds: float = 1.0
    circl_max_retries: int = 3
    circl_retry_backoff_seconds: float = 3.0
    circl_max_records_per_run: OptionalInt = 1000

    # Advisory feeds, comma-separated "Name|URL" or "Name|URL|kind" entries (RSS, RDF or Atom).
    # kind is cert (default), vendor or community: CERTs and vendors count as independent voices,
    # community feeds (Mastodon accounts, blogs) are shown as context and never make a CVE trend.
    # CERT_FEEDS_EXTRA adds to this list without repeating it; the same name replaces a default.
    # Feeds added on System -> Data come on top; a name used here wins over a UI feed of that name.
    # CISA is absent on purpose: its advisory feed answers 403 to this client, and its KEV catalogue arrives anyway.
    cert_feeds_enabled: bool = True
    cert_feeds: str = (
        "CERT-FR|https://www.cert.cyber.gouv.fr/avis/feed/,"
        "CERT-EU|https://cert.europa.eu/publications/security-advisories-rss,"
        "NCSC-NL|https://advisories.ncsc.nl/rss/advisories,"
        "CCCS|https://www.cyber.gc.ca/api/cccs/atom/v1/get?feed=alerts_advisories&lang=en,"
        "JPCERT/CC|https://www.jpcert.or.jp/rss/jpcert.rdf"
    )
    cert_feeds_extra: str = ""
    cert_feeds_timeout_seconds: int = 30
    cert_feeds_rate_limit_seconds: float = 1.0
    cert_feeds_max_retries: int = 3
    cert_feeds_retry_backoff_seconds: float = 3.0
    # Per feed: linked pages read for items that name no CVE themselves.
    cert_feeds_max_page_fetches_per_run: int = 50
    # Feeds added through the UI may only point at public addresses. Set to true for an intranet feed.
    cert_feeds_allow_private_hosts: bool = False

    # Public Nuclei templates per CVE (projectdiscovery/nuclei-templates, MIT): an exploit signal.
    nuclei_templates_enabled: bool = True
    nuclei_templates_index_url: str = (
        "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json"
    )
    nuclei_templates_browse_url: str = "https://github.com/projectdiscovery/nuclei-templates/blob/main"
    nuclei_templates_timeout_seconds: int = 60

    # VulnCheck KEV (exploitation reports before CISA): off until a community token is set.
    # Its licence asks for attribution and forbids passing the data on, so it is only fetched here.
    vulncheck_api_token: str | None = None
    vulncheck_base_url: str = "https://api.vulncheck.com"
    vulncheck_timeout_seconds: int = 60

    ghsa_base_url: str = "https://api.github.com/advisories"
    ghsa_token: str | None = None
    ghsa_timeout_seconds: int = 30
    ghsa_rate_limit_seconds: float = 1.0
    ghsa_max_retries: int = 3
    ghsa_retry_backoff_seconds: float = 5.0
    ghsa_max_records_per_run: OptionalInt = 5000

    osv_base_url: str = "https://api.osv.dev/v1"
    osv_timeout_seconds: int = 30
    osv_rate_limit_seconds: float = 0.5
    osv_max_retries: int = 5
    osv_retry_backoff_seconds: float = 5.0
    # Per-run record cap for OSV incremental syncs. With the cursor logic in
    # OsvPipeline.sync (advance to max_processed_modified on cap-hit instead
    # of `now`), a cap is now safe — but None is the documented default
    # because the timeout (`INGESTION_RUNNING_TIMEOUT_MINUTES`) is the right
    # primary bound for runtime. Set a positive value only if you need to
    # throttle a noisy upstream window without raising the global timeout.
    osv_max_records_per_run: OptionalInt = None
    # Incremental OSV syncs re-read `modified_id.csv` from `cursor - N hours`.
    # A record's `modified` stamp comes from the upstream source (e.g. the OSSF
    # malicious-packages repo), but OSV regenerates the per-ecosystem export
    # only periodically — observed: MAL-2026-2144 modified 22:01, first export
    # containing it written hours later. With a wall-clock cursor such rows
    # land behind the cursor and are skipped until the weekly full sync. Rows
    # already processed at the same `modified` stamp are skipped via a small
    # memory in ingestion_state, so the overlap costs no extra API calls.
    # ~350 rows per 48 h across all ecosystems (measured 2026-10). 0 disables.
    osv_incremental_lookback_hours: int = 48
    # Concurrency knobs for the OSV initial-sync per-record loop. The producer
    # buffers `osv_initial_sync_batch_size` records, then dispatches them via
    # `asyncio.gather` with a `Semaphore(osv_initial_sync_concurrency)` cap.
    # Bookkeeping (counters, cursor, progress) stays single-threaded on the
    # producer. Incremental sync is unaffected — it processes serially because
    # the OSV REST limiter (osv_rate_limit_seconds) makes parallelism marginal.
    osv_initial_sync_concurrency: int = 16
    osv_initial_sync_batch_size: int = 32

    # deps.dev enrichment — fills in actual published versions for MAL-* OSV
    # records that ship with the conservative `introduced: "0"` range (meaning
    # "all versions"). Runs inline during OSV ingest on new MAL-* entries and
    # via `poetry run python -m app.cli enrich-mal` for backfill. No API key.
    deps_dev_base_url: str = "https://api.deps.dev/v3"
    deps_dev_timeout_seconds: int = 15
    deps_dev_rate_limit_seconds: float = 0.1  # 10 req/s default
    deps_dev_max_retries: int = 3
    deps_dev_retry_backoff_seconds: float = 2.0

    # Inventory systems: a system whose last SBOM or scanner report is older
    # than this many days is listed as "no report" (a push that stopped).
    inventory_system_stale_days: int = Field(default=3, ge=1, le=365)
    # System lists Hecate fetches itself (System -> Data). The URL guard refuses
    # hosts that resolve to private addresses unless this is set.
    inventory_list_sources_allow_private_hosts: bool = False
    inventory_list_source_timeout_seconds: int = Field(default=30, ge=5, le=300)
    # How often the scheduler looks for sources whose interval has passed.
    scheduler_inventory_list_sources_check_minutes: int = Field(default=5, ge=1, le=60)
    # How often system notification rules look for systems that stopped reporting.
    scheduler_inventory_system_watch_minutes: int = Field(default=60, ge=5, le=1440)

    # CSAF 2.0 sources (System -> Data): vendor and CERT advisories with their
    # product tree, matched against the inventory version by version. A source is
    # a provider-metadata.json, a ROLIE feed or a directory with changes.csv.
    csaf_enabled: bool = True
    scheduler_csaf_interval_minutes: int = Field(default=120, ge=15, le=10080)
    # The first read of a source goes back this far; older documents are skipped.
    csaf_initial_days: int = Field(default=90, ge=1, le=3650)
    # Documents per source and run; a run that hits it continues next time.
    csaf_max_documents_per_run: int = Field(default=500, ge=10, le=20000)
    csaf_timeout_seconds: int = Field(default=60, ge=5, le=600)
    # ROLIE feeds of large providers are big (BSI's WID feed: 52 MB).
    csaf_max_feed_mb: int = Field(default=128, ge=1, le=1024)
    csaf_max_document_mb: int = Field(default=20, ge=1, le=256)
    csaf_allow_private_hosts: bool = False
    # Documents (and their entries) not updated for this long are deleted.
    csaf_retention_days: int = Field(default=730, ge=30, le=3650)

    # Fix first: deadlines per tier, counted from when Hecate first saw the
    # vulnerability in your stack (the defaults; System -> Policies overrides them).
    remediation_enabled: bool = True
    scheduler_remediation_minutes: int = Field(default=30, ge=5, le=1440)

    # Followed services (Services page): SaaS whose public status page,
    # security feeds and CERT mentions Hecate watches. Status pages are read every
    # `scheduler_service_watch_minutes`, a service's security feeds at most every
    # `services_security_feed_minutes`.
    services_watch_enabled: bool = True
    scheduler_service_watch_minutes: int = Field(default=10, ge=2, le=1440)
    services_security_feed_minutes: int = Field(default=60, ge=10, le=1440)
    services_timeout_seconds: int = Field(default=20, ge=5, le=120)
    # Status and feed URLs are entered in the UI and may only point at public
    # addresses. Set to true for a status page on the intranet.
    services_allow_private_hosts: bool = False
    # Events older than this (and resolved) are deleted.
    services_event_retention_days: int = Field(default=180, ge=7, le=3650)

    # endoflife.date enrichment — annotates inventory items with support / EOL
    # status, latest release and "update available" hints. Uses the v1 API
    # (catalog `/products`, product `/products/{name}`). Best-effort and cached
    # (~daily TTL); never blocks a write. No API key.
    endoflife_enabled: bool = True
    endoflife_base_url: str = "https://endoflife.date/api/v1"
    endoflife_timeout_seconds: int = 15
    endoflife_rate_limit_seconds: float = 0.5
    endoflife_max_retries: int = 3
    endoflife_retry_backoff_seconds: float = 2.0
    endoflife_cache_ttl_hours: int = 24

    ingestion_user_agent: str = "hecate-ingestion/1.0"
    ingestion_running_timeout_minutes: int = 60
    ingestion_bootstrap_on_startup: bool = True
    ingestion_priority_vuln_db: str = "NVD"  # NVD or EUVD

    scheduler_enabled: bool = True
    tz: str = "UTC"
    scheduler_timezone: str = "UTC"
    scheduler_euvd_interval_minutes: int = 60
    scheduler_cpe_interval_minutes: int = 1440
    scheduler_nvd_interval_minutes: int = 10
    scheduler_kev_interval_minutes: int = 60
    # CWE and CAPEC sync use wall-clock CronTrigger (not IntervalTrigger) so the
    # next-run time is preserved across backend restarts. The old
    # `scheduler_{cwe,capec}_interval_days` settings are kept as a
    # staleness-catch-up threshold: when the catalog is older than this on
    # startup, the bootstrap path kicks off an out-of-band sync immediately.
    scheduler_cwe_interval_days: int = 7
    scheduler_capec_interval_days: int = 7
    scheduler_cwe_cron_day_of_week: str = "mon"
    scheduler_cwe_cron_hour: int = 3
    scheduler_capec_cron_day_of_week: str = "tue"
    scheduler_capec_cron_hour: int = 3
    # If the last successful sync is older than (interval × this multiplier)
    # at startup, kick off an immediate catch-up sync. Default 1.5×: covers a
    # missed weekly slot without thrashing.
    scheduler_catalog_stale_catchup_multiplier: float = 1.5
    scheduler_circl_interval_minutes: int = 120
    scheduler_cert_feeds_interval_minutes: int = 120
    scheduler_nuclei_templates_interval_minutes: int = 1440
    scheduler_vulncheck_kev_interval_minutes: int = 360
    scheduler_ghsa_interval_minutes: int = 120
    scheduler_osv_interval_minutes: int = 120

    # Full sync scheduling (weekly verification runs)
    scheduler_euvd_full_sync_enabled: bool = True
    scheduler_euvd_full_sync_cron_hour: int = 2  # 2 AM UTC
    scheduler_euvd_full_sync_cron_day_of_week: str = "sun"  # Sunday
    scheduler_nvd_full_sync_enabled: bool = True
    scheduler_nvd_full_sync_cron_hour: int = 2  # 2 AM UTC
    scheduler_nvd_full_sync_cron_day_of_week: str = "wed"  # Wednesday
    scheduler_osv_full_sync_enabled: bool = True
    scheduler_osv_full_sync_cron_hour: int = 2  # 2 AM UTC
    scheduler_osv_full_sync_cron_day_of_week: str = "fri"  # Friday

    # SCA Scanning
    sca_enabled: bool = True
    sca_api_key: str | None = None
    sca_scanner_url: str = "http://scanner:8080"
    # Sent as X-Scanner-Secret on every sidecar call. Set the same value on both
    # sides; the sidecar has no other authentication.
    sca_scanner_secret: str | None = None
    # Floor for the backend → sidecar HTTP read timeout. The per-call timeout
    # is auto-derived as max(this, max(<SCANNER>_TIMEOUT_SECONDS) + 60s) by
    # ScanService._resolve_sidecar_http_timeout, so bumping a single scanner's
    # subprocess budget doesn't require also bumping this in lock-step.
    sca_scanner_timeout_seconds: int = 2060
    sca_source_archive_max_bytes: int = 50 * 1024 * 1024
    # Most components one imported SBOM may carry. Imports land in the shared
    # coverage index that the dashboard and the search suggestions read.
    sca_sbom_import_max_components: int = 25000
    # Checks (scans without a target, see app/services/scan_checks.py) are
    # deleted this many days after they were submitted. At least 1.
    sca_check_retention_days: int = 7
    # Scan history per target: keep the newest N completed scans and delete older ones with their
    # findings and SBOM, hourly. Scans marked as a release are always kept. 0 = keep every scan.
    sca_scan_history_keep: int = Field(default=0, ge=0, le=10000)
    # Most target ids one POST /scans/targets/sync may list.
    sca_target_sync_max_ids: int = 50000
    # VEX sources: URLs a target owner attaches to a scan target, fetched and
    # applied after every scan. Public https hosts only unless allowed here.
    sca_vex_source_timeout_seconds: int = 20
    sca_vex_source_max_bytes: int = 10 * 1024 * 1024
    sca_vex_sources_allow_private_hosts: bool = False
    # Publisher of exported VEX documents (CSAF document.publisher, OpenVEX
    # author). Set them to your organisation: a CSAF consumer reads the
    # namespace as the issuer's identity. The defaults mark an unconfigured
    # instance (.invalid is a reserved TLD).
    csaf_publisher_name: str = "Hecate"
    csaf_publisher_namespace: str = "https://hecate.invalid"
    # One of: vendor, coordinator, discoverer, other, translator, user.
    csaf_publisher_category: str = "vendor"
    csaf_publisher_contact: str | None = None
    sca_auto_scan_enabled: bool = False
    sca_auto_scan_interval_minutes: int = 1440
    sca_max_concurrent_scans: int = 2
    # A running scan older than this is cancelled by the stale-scan watchdog.
    # 0 derives it per scan: resource wait + clone + sidecar timeout + slack.
    sca_scan_max_runtime_seconds: int = 0
    sca_min_free_memory_mb: int = 1024
    sca_min_free_disk_mb: int = 2048
    # Supply-chain signals on SBOM components (release age, unmaintained,
    # npm publisher change), looked up after every scan from deps.dev and the
    # registries and cached per (ecosystem, name, version). See
    # app/services/supply_chain_service.py.
    sca_release_info_enabled: bool = True
    # Native libraries inside prebuilt packages (app/services/bundled_libraries.py):
    # read from the npm registry once per carrier release, then cached.
    sca_bundled_libraries_enabled: bool = True
    sca_bundled_libraries_timeout_seconds: int = 90
    sca_bundled_libraries_max_download_mb: int = 64
    sca_bundled_libraries_registry_url: str = "https://registry.npmjs.org"
    # Imported SBOMs (hosts, Kubernetes nodes) are also matched by these sidecar
    # scanners, which know distribution advisories (backported fixes); CSV of
    # grype / trivy, empty = only Hecate's own database.
    sca_sbom_import_scanners: str = "grype"
    sca_fresh_release_days: int = 7
    sca_unmaintained_days: int = 730
    sca_release_info_cache_ttl_hours: int = 24
    sca_release_info_max_components: int = 3000
    sca_release_info_concurrency: int = 8
    sca_release_info_timeout_seconds: int = 900
    # GET /packages/check: the registry lookup of one check gives up after this
    # (the verdict then comes from local advisory data), and a client without a
    # session gets this many checks per minute (0 = no limit). Every uncached
    # check queues on the one deps.dev rate limit all users share.
    package_check_release_timeout_seconds: float = 5.0
    package_check_rate_per_minute: int = 120
    # npm only: compare the installed version's publisher with the previous
    # versions' when the installed version is at most this old (takeovers
    # publish new versions; every check costs registry requests).
    sca_publisher_check_max_age_days: int = 365
    sca_publisher_history: int = 3

    # Support page (Ko-fi donate, GitHub star, version-update indicator)
    support_page_enabled: bool = True
    # Where the sidebar's Documentation link points: the public docs, or an
    # instance's own docs image (docs/Dockerfile). Empty hides the link.
    docs_url: str = "https://docs.hecate.pw"
    # Short git SHA of the running build, injected at image build time via
    # the `HECATE_BUILD_SHA` Docker build arg (see backend/Dockerfile and
    # .github/workflows/build-images.yml). Empty in dev/local runs.
    hecate_build_sha: str = ""
    # GHCR namespace under which the three Hecate images live. Override
    # only when forking under a different owner. The image names themselves
    # (`hecate-{backend,frontend,scanner}`) are fixed in code.
    hecate_ghcr_owner: str = "0x3e4"

    # Notifications (Apprise)
    notifications_enabled: bool = False
    notifications_apprise_url: str = "http://apprise:8000"
    notifications_apprise_tags: str = "all"
    notifications_apprise_timeout: int = 10
    notifications_watch_rule_limit: int = 100

    # MCP Server
    mcp_enabled: bool = False
    mcp_oauth_provider: str | None = None  # "github" | "microsoft" | "oidc"
    mcp_oauth_client_id: str = ""
    mcp_oauth_client_secret: str = ""
    mcp_oauth_issuer: str = ""  # OIDC discovery URL; for microsoft tenant URL
    mcp_oauth_scopes: str = ""  # space-separated; empty = provider default
    mcp_write_ip_safelist: str = ""  # CSV of IPs/CIDRs
    mcp_allowed_users: str = ""  # CSV of identities/emails; empty = any IdP-authenticated
    # CSV of hosts an MCP OAuth client may use as redirect_uri. Exact match, or
    # "*.example.com" for subdomains; "*" disables the check. Plain http is only
    # accepted for loopback hosts. Add e.g. "vscode.dev" or a custom-scheme host
    # like "anysphere.cursor-mcp" (Cursor) for other clients.
    mcp_allowed_redirect_hosts: str = "claude.ai,claude.com,localhost,127.0.0.1,::1"
    mcp_rate_limit_per_minute: int = 60
    mcp_max_results: int = 50
    mcp_max_concurrent_connections: int = 20
    mcp_public_url: str = ""  # e.g. "https://sec.is.ankoe.loc" — pins OAuth issuer/resource URL
    mcp_auth_disabled: bool = False  # DEV ONLY: bypass OAuth, grant synthetic mcp:read mcp:write token
    # OAuth tokens Hecate issues to MCP clients. They are kept in MongoDB (as
    # SHA-256 hashes), so a backend restart no longer signs every client out.
    # The refresh token lapses after this many days without use; each refresh
    # replaces it. 0 = no refresh tokens (clients sign in again when the access
    # token runs out).
    mcp_access_token_ttl_hours: int = 24
    mcp_refresh_token_ttl_days: int = 30
    mongo_mcp_oauth_collection: str = "mcp_oauth"

    # OIDC login for the web app (backend-for-frontend, Authorization Code + PKCE).
    # Off until OIDC_ISSUER and OIDC_CLIENT_ID are set; without it every gate
    # behaves as before (passwords, fail-open). See docs/admin/authentication.md.
    oidc_issuer: str = ""  # e.g. https://id.example.com/realms/hecate (discovery is <issuer>/.well-known/openid-configuration)
    oidc_client_id: str = ""
    oidc_client_secret: str = ""  # empty = public client (PKCE only)
    oidc_scopes: str = "openid profile email"
    oidc_provider_label: str = "Single sign-on"  # shown on the "Sign in with …" button
    # Claim holding groups / roles. Dotted paths reach nested claims
    # (Keycloak: realm_access.roles, resource_access.<client>.roles).
    oidc_roles_claim: str = "groups"
    oidc_admin_groups: str = ""  # CSV of group / role names granting admin
    oidc_editor_groups: str = ""  # CSV granting editor
    oidc_viewer_groups: str = ""  # CSV granting viewer; empty = any signed-in user is a viewer
    # Asymmetric algorithms accepted for ID token signatures; "none" and HS* are never accepted.
    oidc_allowed_algs: str = "RS256,RS384,RS512,PS256,PS384,PS512,ES256,ES384,ES512,EdDSA"
    oidc_clock_skew_seconds: int = 60
    oidc_timeout_seconds: int = 10
    # Read the userinfo endpoint for claims the ID token lacks (Authelia sends groups only there).
    oidc_use_userinfo: bool = True
    # Send the browser to the IdP's end_session_endpoint on sign-out when it has one.
    oidc_rp_initiated_logout: bool = True
    # true: every /api/v1 read needs a session or another credential. Empty = true when OIDC is configured.
    auth_require_login: Annotated[bool | None, BeforeValidator(_empty_string_to_none)] = None
    # Public base URL of the web app (what the browser shows), used for the OIDC
    # redirect URI <url>/api/v1/auth/callback and the cookie's Secure flag. Empty =
    # derived from the request (X-Forwarded-Proto/-Host only from TRUSTED_PROXY_IPS).
    auth_public_url: str = ""
    auth_session_lifetime_hours: int = 12
    auth_session_idle_minutes: int = 120
    auth_cookie_name: str = "hecate_session"
    mongo_auth_sessions_collection: str = "auth_sessions"
    mongo_user_preferences_collection: str = "user_preferences"

    trusted_proxy_ips_raw: str | None = Field(default=None, alias="trusted_proxy_ips")
    trusted_proxy_forward_header: str = "x-forwarded-for"
    trusted_proxy_real_ip_header: str | None = "x-real-ip"

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @property
    def trusted_proxy_ips(self) -> list[str]:
        value = self.trusted_proxy_ips_raw
        if not value:
            return []
        items = [item.strip() for item in value.split(",")]
        return [item for item in items if item]

    @property
    def oidc_enabled(self) -> bool:
        """OIDC login is on once an issuer and a client id are configured."""
        return bool(self.oidc_issuer.strip() and self.oidc_client_id.strip())

    @property
    def auth_login_required(self) -> bool:
        """Whether every API read needs a session (or another credential).

        Only meaningful with OIDC: without a way to sign in, requiring it would
        lock everyone out, so it is off then whatever the variable says.
        """
        if not self.oidc_enabled:
            return False
        return True if self.auth_require_login is None else self.auth_require_login

    def is_production_like(self) -> bool:
        """True for any ENVIRONMENT that isn't a local/dev/test label."""
        return self.environment.strip().lower() not in {
            "development",
            "dev",
            "local",
            "test",
            "testing",
        }

    @property
    def mcp_auth_bypass_active(self) -> bool:
        """Whether the MCP_AUTH_DISABLED no-auth bypass is actually in effect.

        The bypass grants every MCP request full read+write with a synthetic
        identity, so it is honoured ONLY in a development-like environment. In a
        production-like ENVIRONMENT the flag is ignored (and logged), so a single
        env var can never expose ``/mcp`` unauthenticated on a real deployment.
        """
        return self.mcp_auth_disabled and not self.is_production_like()

    def insecure_default_warnings(self) -> list[str]:
        """Names of secrets left at a known example/placeholder value.

        Surfaced at startup for non-development environments so an operator who
        copied ``.env.example`` and forgot to change ``MONGO_PASSWORD=changeme``
        (etc.) gets a loud signal instead of silently shipping a default secret.
        """
        placeholders = {
            "changeme",
            "change-me",
            "changethis",
            "password",
            "secret",
            "admin",
            "hecate",
            "example",
            # Shipped example values in .env.example — flag if copied verbatim.
            "hecate-local-1337!",
        }
        checked = {
            "MONGO_PASSWORD": self.mongo_password,
            "OPENSEARCH_PASSWORD": self.opensearch_password,
            "SYSTEM_PASSWORD": self.system_password,
            "AI_ANALYSIS_PASSWORD": self.ai_analysis_password,
            "SCA_API_KEY": self.sca_api_key,
            "SCA_SCANNER_SECRET": self.sca_scanner_secret,
            "OIDC_CLIENT_SECRET": self.oidc_client_secret,
        }
        return [
            name
            for name, value in checked.items()
            if value and value.strip().lower() in placeholders
        ]


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]


settings = get_settings()
