from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, Field


class ScanSummary(BaseModel):
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    negligible: int = 0
    unknown: int = 0
    total: int = 0


class ScanTargetDocument(BaseModel):
    """Represents a scannable entity — a container image or source repo."""

    target_id: str = Field(description="Slug, e.g. 'ghcr.io/0x3e4/hecate-backend' or repo URL")
    type: str = Field(description="container_image or source_repo")
    name: str = Field(description="Human-readable name")
    # Set once someone renames the target: every scan upserts the target with the
    # name derived from its reference, and that must not undo the rename.
    name_custom: bool = Field(default=False, description="name was set by hand, keep it on re-scan")
    registry: str | None = Field(default=None, description="Registry host for container images")
    repository_url: str | None = Field(default=None, description="URL for source repos")
    description: str | None = None
    tags: list[str] = Field(default_factory=list)
    group: str | None = Field(default=None, description="Application/group name this target belongs to")
    scanners: list[str] = Field(default_factory=list, description="Scanners used for this target")
    auto_scan: bool = Field(default=True, description="Include in auto-scan scheduling")
    # Per-target write password (hashed via app.core.passwords). When set, write
    # actions scoped to this target accept this target's password as an
    # alternative to the global SYSTEM_PASSWORD admin override. Never serialised
    # to the API — ScanTargetResponse only exposes the boolean ``writePasswordSet``.
    write_password_hash: str | None = Field(default=None, description="Hashed per-target write password")
    # VEX documents (CycloneDX or OpenVEX) published for this target, e.g. by
    # the vendor of an image, applied to its findings after every scan. See
    # app/services/vex_source_service.py.
    vex_sources: list[str] = Field(default_factory=list, description="https URLs of VEX documents for this target")
    vex_source_status: dict[str, Any] | None = Field(
        default=None, description="Outcome of the last fetch: counts plus one entry per source"
    )
    # Whether TruffleHog checks the secrets it finds against their provider for
    # this target. None follows the sidecar's TRUFFLEHOG_NO_VERIFICATION.
    trufflehog_verification: bool | None = Field(
        default=None, description="TruffleHog secret verification: None = scanner default"
    )
    # Nothing about the scanned code (package names, module paths, found
    # secrets) leaves the network for this target; see docs/sca-scanning.md.
    no_external_lookups: bool = Field(default=False, description="Scan without external lookups")
    # What the target is (host, kubernetes-node, container, other) and whether the
    # internet reaches it (internet / internal). None = unknown.
    kind: str | None = Field(default=None, description="host, kubernetes-node, container or other")
    exposure: str | None = Field(default=None, description="internet or internal")
    # Set when a target sync (POST /scans/targets/sync) no longer lists the
    # target, or by hand. A retired target keeps its history but leaves every
    # "current" view: its latest scan no longer counts. The target upsert does
    # not keep it, so the next scan or push of the target brings it back.
    retired_at: datetime | None = Field(default=None, description="When the target was retired; None = active")
    retired_by: str | None = Field(default=None, description="The sync prefix or 'manual' that retired it")
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    last_scan_at: datetime | None = None
    scan_count: int = 0
    last_image_digest: str | None = Field(default=None, description="Image digest from most recent scan")
    last_commit_sha: str | None = Field(default=None, description="Commit SHA from most recent scan")
    # Last auto-scan change-detection probe. Captured for every call to
    # ``ScanService.check_target_changed`` so the SCA Scans → Scanner tab can
    # surface a per-target diagnostics table when a target seemingly fails to
    # auto-scan despite the toggle being on.
    last_check_at: datetime | None = Field(
        default=None, description="When the scanner /check probe last ran for this target"
    )
    last_check_verdict: str | None = Field(
        default=None,
        description=(
            "One of: 'changed' | 'unchanged' | 'first_scan' | "
            "'check_failed_skipped' | 'check_failed_scanned'. The first three "
            "use a successful /check response; the last two cover the /check "
            "failure paths in ``check_target_changed`` (skipped when a "
            "previous fingerprint exists, scanned otherwise)."
        ),
    )
    last_check_current_fingerprint: str | None = Field(
        default=None,
        description="Fingerprint returned by the most recent /check (digest or commit SHA)",
    )
    last_check_error: str | None = Field(
        default=None,
        description="Error message from the most recent /check call when it failed (None on success)",
    )
    # Denormalized scan state (updated at scan lifecycle events)
    latest_summary: dict[str, int] | None = Field(default=None)
    latest_scan_id: str | None = Field(default=None)
    has_running_scan: bool = Field(default=False)
    running_scan_id: str | None = Field(default=None)
    running_scan_status: str | None = Field(default=None)


class ScanDocument(BaseModel):
    """An individual scan run linked to a target."""

    target_id: str
    target_name: str | None = None
    # A check: no target, kept out of every list, deleted at expires_at
    # (app/services/scan_checks.py).
    check: bool = False
    # Ran without external lookups (the target asked for it when the scan started).
    no_external_lookups: bool = False
    expires_at: datetime | None = None
    scanners: list[str] = Field(default_factory=list)
    status: str = Field(default="pending", description="pending, running, completed, failed")
    source: str = Field(default="manual", description="ci_cd or manual")
    image_ref: str | None = None
    commit_sha: str | None = None
    branch: str | None = None
    pipeline_url: str | None = None
    started_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    finished_at: datetime | None = None
    duration_seconds: float | None = None
    summary: ScanSummary = Field(default_factory=ScanSummary)
    sbom_component_count: int | None = None
    error: str | None = None
    scanner_version: str | None = None
    compliance_summary: dict[str, int] | None = None
    license_compliance_summary: dict[str, int] | None = None
    layer_analysis_available: bool = False
    ai_analyses: list[dict[str, Any]] = Field(
        default_factory=list, description="Full history of AI analyses for this scan (most recent last)"
    )
    ai_analysis: dict[str, Any] | None = Field(
        default=None, description="Latest AI analysis (mirror of ai_analyses[-1] for convenience)"
    )
    attack_chains: list[dict[str, Any]] = Field(
        default_factory=list,
        description="Full history of Cross-CVE Attack Chain narratives for this scan",
    )
    attack_chain: dict[str, Any] | None = Field(
        default=None,
        description="Latest Cross-CVE Attack Chain narrative (mirror of attack_chains[-1])",
    )
    scanner_breakdown: list[dict[str, Any]] | None = Field(
        default=None,
        description="Per-scanner audit: one entry per requested scanner with findings counts, severity buckets, SBOM rows, and error message",
    )
    supply_chain_summary: dict[str, Any] | None = Field(
        default=None,
        description=(
            "Release-age / publisher lookups after the scan: state (running|done|failed) plus counts "
            "checked, fresh_release, unmaintained, publisher_changed"
        ),
    )


class ScanFindingDocument(BaseModel):
    """An individual vulnerability finding from a scan."""

    scan_id: str
    target_id: str
    vulnerability_id: str | None = Field(default=None, description="CVE ID — links to vulnerabilities collection")
    matched_from: str | None = Field(default=None, description="Set to 'auto' if CVE was auto-matched from local DB")
    scanner: str
    package_name: str
    package_version: str = ""
    package_type: str = ""
    package_path: str | None = None
    severity: str = "unknown"
    title: str | None = None
    description: str | None = None
    fix_version: str | None = None
    fix_state: str = "unknown"
    data_source: str | None = None
    urls: list[str] = Field(default_factory=list)
    cvss_score: float | None = None
    cvss_vector: str | None = None
    vex_status: str | None = Field(
        default=None, description="VEX status: not_affected, affected, fixed, under_investigation"
    )
    vex_justification: str | None = None
    vex_detail: str | None = None
    vex_response: list[str] | None = Field(default=None, description="e.g. will_not_fix, workaround_available")
    vex_updated_at: datetime | None = None
    vex_updated_by: str | None = Field(default=None, description="user or vex-import")
    # Review evidence (CRA / SOC 2): the package version a person assessed the
    # status at, an optional re-review date (ISO ``YYYY-MM-DD``), and a flag
    # carry-forward sets when the version changed since that assessment.
    vex_assessed_version: str | None = None
    vex_review_due: str | None = None
    vex_needs_review: bool = False
    # Dependency scope of the package (runtime | dev | optional, None = unknown),
    # copied from the scan's SBOM after the scan. See dependency_scope.py.
    dependency_scope: str | None = None
    dismissed: bool = Field(default=False, description="Hide finding from default view (personal filter, not VEX)")
    dismissed_reason: str | None = None
    dismissed_at: datetime | None = None
    dismissed_by: str | None = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class ScanLayerDetail(BaseModel):
    """Individual layer in a Dive analysis."""

    index: int
    digest: str = ""
    size_bytes: int = 0
    command: str = ""


class ScanLayerAnalysisDocument(BaseModel):
    """Dive layer analysis results for a container image scan."""

    scan_id: str
    target_id: str
    efficiency: float = 0.0
    wasted_bytes: int = 0
    user_wasted_percent: float = 0.0
    total_image_size: int = 0
    layers: list[ScanLayerDetail] = Field(default_factory=list)
    pass_threshold: bool = True
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class ScanSbomComponentDocument(BaseModel):
    """An SBOM component extracted from a scan."""

    scan_id: str
    target_id: str
    name: str
    version: str = ""
    type: str = ""
    purl: str | None = None
    cpe: str | None = None
    licenses: list[str] = Field(default_factory=list)
    supplier: str | None = None
    file_path: str | None = None
    provenance_verified: bool | None = None
    provenance_source_repo: str | None = None
    provenance_build_system: str | None = None
    provenance_attestation_type: str | None = None
    # runtime | dev | optional, None = unknown. Raw rows keep what their
    # scanner said; after the scan every row of a (name, version) carries the
    # merged value (runtime wins, unknown never overrides).
    scope: str | None = None
    # A native library found inside a prebuilt package: the carrier as
    # "<package>@<version>" (app/services/bundled_libraries.py). None otherwise.
    bundled_in: str | None = None
    # The CycloneDX properties an imported component came with (other tools'
    # namespaces, e.g. aquasecurity:trivy:SrcName), so the export gives them back
    # and a re-import still matches. Only for imports; None for scanned rows.
    properties: list[dict[str, str]] | None = None
    # Supply-chain signals, written after the scan by
    # app/services/supply_chain_service.py (None = not looked up / unknown).
    published_at: datetime | None = None
    latest_version: str | None = None
    latest_published_at: datetime | None = None
    publisher: str | None = None
    previous_publishers: list[str] | None = None
    new_maintainers: list[str] | None = None
    fresh_release: bool | None = None
    unmaintained: bool | None = None
    publisher_changed: bool | None = None
