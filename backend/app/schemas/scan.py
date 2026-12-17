from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

from app.schemas._utc import UtcDatetime

VALID_SCANNERS = frozenset(
    {"trivy", "grype", "syft", "osv-scanner", "hecate", "dockle", "dive", "semgrep", "trufflehog", "devskim",
     "govulncheck"}
)


def normalize_scanners(scanners: list[str]) -> list[str]:
    """Known scanner names, each once, in the order given.

    A scan sends one sidecar call per entry, beside the scan semaphore, so a
    repeated name multiplied the work of one scan.
    """
    unique = list(dict.fromkeys(scanners))
    if not unique:
        raise ValueError("At least one scanner must be selected")
    invalid = set(unique) - VALID_SCANNERS
    if invalid:
        raise ValueError(f"Invalid scanners: {', '.join(sorted(invalid))}")
    return unique


TARGET_NAME_MAX_LENGTH = 200

# What a target is and whether the internet reaches it ("where does the nginx with
# the RCE run, and is it exposed"). Both are optional; unset means unknown.
TargetKind = Literal["host", "kubernetes-node", "container", "other"]
TargetExposure = Literal["internet", "internal"]


def normalize_target_name(value: object) -> str | None:
    """A target name as given by a person: whitespace collapsed, no control
    characters, 1 to TARGET_NAME_MAX_LENGTH characters. None when unusable."""
    if not isinstance(value, str):
        return None
    name = " ".join("".join(ch for ch in value if ch.isprintable() or ch.isspace()).split())
    if not name or len(name) > TARGET_NAME_MAX_LENGTH:
        return None
    return name


class ScanSummarySchema(BaseModel):
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    negligible: int = 0
    unknown: int = 0
    total: int = 0


# --- Request schemas ---


class ScanTargetCreateRequest(BaseModel):
    """Request to register a scan target manually."""

    target: str = Field(description="Image reference or repo URL")
    type: str = Field(description="container_image or source_repo")
    name: str | None = Field(default=None, description="Display name (derived from target if omitted)")
    registry: str | None = None
    repository_url: str | None = Field(
        default=None, alias="repositoryUrl", serialization_alias="repositoryUrl"
    )
    description: str | None = None
    tags: list[str] = Field(default_factory=list)
    group: str | None = Field(default=None, description="Application/group name")

    model_config = {"populate_by_name": True}


class SubmitScanRequest(BaseModel):
    """Request to submit a scan (from CI/CD or manual trigger)."""

    target: str = Field(description="Container image reference or source repo URL")
    type: str = Field(description="container_image or source_repo")
    scanners: list[str] | None = Field(
        default=None, description="Scanner tools to run. Uses defaults if omitted."
    )
    commit_sha: str | None = Field(
        default=None, alias="commitSha", serialization_alias="commitSha"
    )
    branch: str | None = None
    pipeline_url: str | None = Field(
        default=None, alias="pipelineUrl", serialization_alias="pipelineUrl"
    )
    source: str = Field(default="manual", description="ci_cd or manual")
    source_archive_base64: str | None = Field(
        default=None, alias="sourceArchiveBase64", serialization_alias="sourceArchiveBase64"
    )
    # A check: no target, kept out of every list, deleted after
    # SCA_CHECK_RETENTION_DAYS. oneTime is the older name for the same thing.
    check: bool = Field(default=False, description="Run as a check: no target, report only, expires")
    one_time: bool = Field(default=False, alias="oneTime", serialization_alias="oneTime")

    @property
    def is_check(self) -> bool:
        return self.check or self.one_time or bool(self.source_archive_base64)

    model_config = {"populate_by_name": True}

    @field_validator("scanners")
    @classmethod
    def _known_unique_scanners(cls, value: list[str] | None) -> list[str] | None:
        return None if value is None else normalize_scanners(value)


class ImportSbomRequest(BaseModel):
    """Request to import an external SBOM file or scanner report."""

    sbom: dict[str, Any] = Field(
        description="The SBOM (CycloneDX or SPDX JSON) or a scanner's JSON report (Trivy, Grype, OSV-Scanner)",
    )
    format: str | None = Field(
        default=None,
        description=(
            "cyclonedx-json, spdx-json, trivy-json, grype-json or osv-scanner-json (auto-detected if omitted)"
        ),
    )
    target_name: str | None = Field(
        default=None, alias="targetName", serialization_alias="targetName",
        description="Display name for the import target",
    )
    target_id: str | None = Field(
        default=None, alias="targetId", serialization_alias="targetId",
        description="Reuse existing target ID",
    )
    check: bool = Field(default=False, description="Import as a check: no target, report only, expires")
    kind: TargetKind | None = Field(
        default=None, description="What the SBOM describes; set on the target, left as it is when omitted",
    )
    exposure: TargetExposure | None = Field(
        default=None, description="internet when the system is reachable from the internet; left as it is when omitted",
    )
    group: str | None = Field(
        default=None, max_length=200,
        description="Application group of the target (e.g. a cluster and namespace); left as it is when omitted",
    )

    model_config = {"populate_by_name": True}

    @field_validator("target_name", "target_id")
    @classmethod
    def _blank_is_unset(cls, value: str | None) -> str | None:
        # An empty value means "not given", explicitly: the write gate resolves
        # the same target (resolve_sbom_import_target) either way.
        return value if value and value.strip() else None


# --- Response schemas ---


class VexSourceResultSchema(BaseModel):
    """One VEX source of a target as the last fetch found it."""

    url: str
    ok: bool
    format: str | None = Field(default=None, description="cyclonedx or openvex")
    statements: int | None = None
    error_kind: str | None = Field(
        default=None,
        alias="errorKind",
        serialization_alias="errorKind",
        description="not_public, http_status, too_large, network, invalid_json or unknown_format",
    )
    error: str | None = None

    model_config = {"populate_by_name": True}


class VexSourceStatusSchema(BaseModel):
    """Outcome of the last time a target's VEX sources were fetched and applied."""

    checked_at: UtcDatetime = Field(alias="checkedAt", serialization_alias="checkedAt")
    applied: int = Field(default=0, description="Findings whose VEX status was set")
    skipped: int = Field(
        default=0, description="Statements left out: the vulnerability has conflicting statuses and no package"
    )
    cleared: int = Field(default=0, description="Source statuses removed because no source mentions them any more")
    sources: list[VexSourceResultSchema] = Field(default_factory=list)

    model_config = {"populate_by_name": True}


class ScanTargetResponse(BaseModel):
    """Scan target detail."""

    id: str
    type: str
    name: str
    registry: str | None = None
    repository_url: str | None = Field(
        default=None, alias="repositoryUrl", serialization_alias="repositoryUrl"
    )
    description: str | None = None
    tags: list[str] = Field(default_factory=list)
    group: str | None = None
    created_at: UtcDatetime = Field(alias="createdAt", serialization_alias="createdAt")
    updated_at: UtcDatetime = Field(alias="updatedAt", serialization_alias="updatedAt")
    last_scan_at: UtcDatetime | None = Field(
        default=None, alias="lastScanAt", serialization_alias="lastScanAt"
    )
    scan_count: int = Field(default=0, alias="scanCount", serialization_alias="scanCount")
    latest_summary: ScanSummarySchema | None = Field(
        default=None, alias="latestSummary", serialization_alias="latestSummary"
    )
    latest_scan_id: str | None = Field(
        default=None, alias="latestScanId", serialization_alias="latestScanId"
    )
    has_running_scan: bool = Field(
        default=False, alias="hasRunningScan", serialization_alias="hasRunningScan"
    )
    running_scan_id: str | None = Field(
        default=None, alias="runningScanId", serialization_alias="runningScanId"
    )
    running_scan_status: str | None = Field(
        default=None, alias="runningScanStatus", serialization_alias="runningScanStatus"
    )
    auto_scan: bool = Field(
        default=True, alias="autoScan", serialization_alias="autoScan"
    )
    scanners: list[str] = Field(default_factory=list)
    # Last auto-scan /check probe — surfaces in the Scanner tab's
    # diagnostics table so users can debug why a target isn't auto-scanning.
    last_check_at: UtcDatetime | None = Field(
        default=None, alias="lastCheckAt", serialization_alias="lastCheckAt"
    )
    last_check_verdict: str | None = Field(
        default=None, alias="lastCheckVerdict", serialization_alias="lastCheckVerdict"
    )
    last_check_current_fingerprint: str | None = Field(
        default=None,
        alias="lastCheckCurrentFingerprint",
        serialization_alias="lastCheckCurrentFingerprint",
    )
    last_check_error: str | None = Field(
        default=None, alias="lastCheckError", serialization_alias="lastCheckError"
    )
    last_image_digest: str | None = Field(
        default=None, alias="lastImageDigest", serialization_alias="lastImageDigest"
    )
    last_commit_sha: str | None = Field(
        default=None, alias="lastCommitSha", serialization_alias="lastCommitSha"
    )
    write_password_set: bool = Field(
        default=False,
        alias="writePasswordSet",
        serialization_alias="writePasswordSet",
        description="True when a per-target write password is configured (the hash itself is never returned)",
    )
    vex_sources: list[str] = Field(
        default_factory=list,
        alias="vexSources",
        serialization_alias="vexSources",
        description="https URLs of VEX documents applied to this target's findings after every scan",
    )
    vex_source_status: VexSourceStatusSchema | None = Field(
        default=None, alias="vexSourceStatus", serialization_alias="vexSourceStatus"
    )
    trufflehog_verification: bool | None = Field(
        default=None,
        alias="trufflehogVerification",
        serialization_alias="trufflehogVerification",
        description="TruffleHog checks found secrets against their provider; null = the scanner's default",
    )
    no_external_lookups: bool = Field(
        default=False,
        alias="noExternalLookups",
        serialization_alias="noExternalLookups",
        description="Scans of this target send nothing about the scanned code (package names, module paths, secrets) out",
    )
    kind: TargetKind | None = Field(default=None, description="host, kubernetes-node, container or other; null = unknown")
    exposure: TargetExposure | None = Field(
        default=None, description="internet = reachable from the internet, internal = not; null = unknown",
    )
    system_id: str | None = Field(
        default=None, alias="systemId", serialization_alias="systemId",
        description="The inventory system this target reports for (its SBOM or scanner report pushes)",
    )
    retired_at: UtcDatetime | None = Field(
        default=None, alias="retiredAt", serialization_alias="retiredAt",
        description="When the target was retired (gone from its source); null = active. "
        "A retired target's latest scan leaves the consolidated lists and the dashboard; its next scan brings it back",
    )
    retired_by: str | None = Field(
        default=None, alias="retiredBy", serialization_alias="retiredBy",
        description="The target sync prefix that retired it, or 'manual'",
    )

    model_config = {"populate_by_name": True}


class ScanTargetUpdateRequest(BaseModel):
    """PATCH /scans/targets/{id}: only the fields sent change; the rest stay as they are."""

    name: str | None = Field(
        default=None, description=f"Display name, 1 to {TARGET_NAME_MAX_LENGTH} characters; kept on re-scans"
    )
    auto_scan: bool | None = Field(
        default=None, alias="autoScan", serialization_alias="autoScan",
        description="Include the target in scheduled auto-scans",
    )
    scanners: list[str] | None = Field(default=None, description="Scanners for the next scans of this target")
    group: str | None = Field(default=None, description="Application group; empty or null removes it from its group")
    trufflehog_verification: bool | None = Field(
        default=None, alias="trufflehogVerification", serialization_alias="trufflehogVerification",
        description="TruffleHog checks found secrets against their provider; null returns to the scanner's default",
    )
    no_external_lookups: bool | None = Field(
        default=None, alias="noExternalLookups", serialization_alias="noExternalLookups",
        description="Scan without external lookups: no package names, module paths or secrets leave the network",
    )
    kind: TargetKind | None = Field(default=None, description="host, kubernetes-node, container or other; null clears")
    exposure: TargetExposure | None = Field(
        default=None, description="internet or internal; null clears (unknown)",
    )
    retired: bool | None = Field(
        default=None,
        description="true retires the target (its latest scan leaves the current views), false brings it back",
    )

    model_config = {"populate_by_name": True}


class ScanTargetSyncRequest(BaseModel):
    """POST /scans/targets/sync: the SBOM-import targets under ``prefix`` that still exist."""

    prefix: str = Field(
        min_length=1, max_length=500,
        description="Only SBOM-import targets whose id starts with this are retired or brought back",
    )
    target_ids: list[str] = Field(
        default_factory=list, alias="targetIds", serialization_alias="targetIds",
        description="Every target id the source still runs under the prefix; the others are retired",
    )
    dry_run: bool = Field(
        default=False, alias="dryRun", serialization_alias="dryRun", description="Report what would change, change nothing",
    )
    force: bool = Field(
        default=False, description="Apply even when more than half of the prefix's active targets would be retired",
    )

    model_config = {"populate_by_name": True}


class ScanTargetSyncResponse(BaseModel):
    prefix: str
    dry_run: bool = Field(alias="dryRun", serialization_alias="dryRun")
    known: int = Field(description="SBOM-import targets under the prefix (that the caller may write)")
    active: int = Field(description="Of those, not retired before this sync")
    alive: int = Field(description="Listed and known")
    unknown: int = Field(description="Listed ids no SBOM-import target under the prefix has (not created)")
    retired: int = Field(description="Retired by this sync (or that would be, in a dry run)")
    restored: int = Field(description="Retired targets the list named again, brought back")
    too_destructive: bool = Field(
        alias="tooDestructive", serialization_alias="tooDestructive",
        description="More than half of the active targets would be retired: applying needs force",
    )
    retired_ids: list[str] = Field(
        default_factory=list, alias="retiredIds", serialization_alias="retiredIds", description="At most 200",
    )
    restored_ids: list[str] = Field(
        default_factory=list, alias="restoredIds", serialization_alias="restoredIds", description="At most 200",
    )

    model_config = {"populate_by_name": True}


class TargetVexSourcesRequest(BaseModel):
    """The VEX source URLs of a target; an empty list removes them."""

    urls: list[str] = Field(default_factory=list, max_length=20)


class TargetWritePasswordRequest(BaseModel):
    """Admin request to set a per-target write password."""

    password: str = Field(min_length=1, description="Plaintext password; stored hashed")


class ScanTargetListResponse(BaseModel):
    total: int
    items: list[ScanTargetResponse]
    systems_hidden: int = Field(
        default=0, alias="systemsHidden", serialization_alias="systemsHidden",
        description="With systems=false: how many targets were left out because an inventory system holds them",
    )
    retired_hidden: int = Field(
        default=0, alias="retiredHidden", serialization_alias="retiredHidden",
        description="Without retired=true: how many retired targets were left out",
    )

    model_config = {"populate_by_name": True}


class ScanTargetGroupSchema(BaseModel):
    group: str | None = None
    target_count: int = Field(alias="targetCount", serialization_alias="targetCount")
    latest_summary: ScanSummarySchema = Field(
        default_factory=ScanSummarySchema, alias="latestSummary", serialization_alias="latestSummary",
    )

    model_config = {"populate_by_name": True}


class ScanTargetGroupListResponse(BaseModel):
    items: list[ScanTargetGroupSchema]


class ScanReleaseSchema(BaseModel):
    """Release marker on a completed scan (see app/services/scan_release.py)."""

    label: str
    note: str | None = None
    marked_at: UtcDatetime | None = Field(default=None, alias="markedAt", serialization_alias="markedAt")

    model_config = {"populate_by_name": True}


class ScanReleaseRequest(BaseModel):
    label: str = Field(max_length=200)
    note: str | None = Field(default=None, max_length=2000)


class ScanReleaseEntry(BaseModel):
    """One release of a target, for the target page's Releases list."""

    scan_id: str = Field(alias="scanId", serialization_alias="scanId")
    label: str
    note: str | None = None
    marked_at: UtcDatetime | None = Field(default=None, alias="markedAt", serialization_alias="markedAt")
    status: str | None = None
    started_at: UtcDatetime | None = Field(default=None, alias="startedAt", serialization_alias="startedAt")
    finished_at: UtcDatetime | None = Field(default=None, alias="finishedAt", serialization_alias="finishedAt")
    commit_sha: str | None = Field(default=None, alias="commitSha", serialization_alias="commitSha")
    image_ref: str | None = Field(default=None, alias="imageRef", serialization_alias="imageRef")
    branch: str | None = None
    summary: ScanSummarySchema = Field(default_factory=ScanSummarySchema)
    sbom_component_count: int | None = Field(
        default=None, alias="sbomComponentCount", serialization_alias="sbomComponentCount"
    )

    model_config = {"populate_by_name": True}


class ScanReleaseListResponse(BaseModel):
    items: list[ScanReleaseEntry]


class SupplyChainSummarySchema(BaseModel):
    """Outcome of the release-age / publisher lookups that follow a scan."""

    state: str = Field(description="running, done or failed")
    checked: int = 0
    fresh_release: int = Field(default=0, alias="freshRelease", serialization_alias="freshRelease")
    unmaintained: int = 0
    publisher_changed: int = Field(default=0, alias="publisherChanged", serialization_alias="publisherChanged")
    finished_at: UtcDatetime | None = Field(default=None, alias="finishedAt", serialization_alias="finishedAt")

    model_config = {"populate_by_name": True}


class ScanResponse(BaseModel):
    """Scan detail."""

    id: str
    target_id: str = Field(alias="targetId", serialization_alias="targetId")
    target_name: str | None = Field(
        default=None, alias="targetName", serialization_alias="targetName"
    )
    check: bool = False
    expires_at: UtcDatetime | None = Field(default=None, alias="expiresAt", serialization_alias="expiresAt")
    no_external_lookups: bool = Field(
        default=False, alias="noExternalLookups", serialization_alias="noExternalLookups",
        description="The scan ran without external lookups (no provenance, release age or verified secrets)",
    )
    scanners: list[str] = Field(default_factory=list)
    status: str
    source: str
    image_ref: str | None = Field(
        default=None, alias="imageRef", serialization_alias="imageRef"
    )
    commit_sha: str | None = Field(
        default=None, alias="commitSha", serialization_alias="commitSha"
    )
    branch: str | None = None
    repository_url: str | None = Field(
        default=None, alias="repositoryUrl", serialization_alias="repositoryUrl"
    )
    pipeline_url: str | None = Field(
        default=None, alias="pipelineUrl", serialization_alias="pipelineUrl"
    )
    started_at: UtcDatetime = Field(alias="startedAt", serialization_alias="startedAt")
    finished_at: UtcDatetime | None = Field(
        default=None, alias="finishedAt", serialization_alias="finishedAt"
    )
    duration_seconds: float | None = Field(
        default=None, alias="durationSeconds", serialization_alias="durationSeconds"
    )
    summary: ScanSummarySchema = Field(default_factory=ScanSummarySchema)
    sbom_component_count: int | None = Field(
        default=None, alias="sbomComponentCount", serialization_alias="sbomComponentCount"
    )
    error: str | None = None
    compliance_summary: dict[str, int] | None = Field(
        default=None, alias="complianceSummary", serialization_alias="complianceSummary"
    )
    license_compliance_summary: dict[str, int] | None = Field(
        default=None,
        alias="licenseComplianceSummary",
        serialization_alias="licenseComplianceSummary",
    )
    layer_analysis_available: bool = Field(
        default=False, alias="layerAnalysisAvailable", serialization_alias="layerAnalysisAvailable"
    )
    ai_analysis: dict[str, Any] | None = Field(
        default=None, alias="aiAnalysis", serialization_alias="aiAnalysis"
    )
    ai_analyses: list[dict[str, Any]] | None = Field(
        default=None, alias="aiAnalyses", serialization_alias="aiAnalyses"
    )
    scanner_breakdown: list[dict[str, Any]] | None = Field(
        default=None, alias="scannerBreakdown", serialization_alias="scannerBreakdown"
    )
    release: ScanReleaseSchema | None = Field(
        default=None, description="Set when this scan is marked as a release"
    )
    supply_chain_summary: SupplyChainSummarySchema | None = Field(
        default=None, alias="supplyChainSummary", serialization_alias="supplyChainSummary",
        description="Release-age / publisher lookups on the SBOM, filled in after the scan",
    )

    model_config = {"populate_by_name": True}


class ScanListResponse(BaseModel):
    total: int
    items: list[ScanResponse]


class ScanFindingResponse(BaseModel):
    """Individual vulnerability finding."""

    id: str
    scan_id: str = Field(alias="scanId", serialization_alias="scanId")
    target_id: str = Field(alias="targetId", serialization_alias="targetId")
    vulnerability_id: str | None = Field(
        default=None, alias="vulnerabilityId", serialization_alias="vulnerabilityId"
    )
    matched_from: str | None = Field(
        default=None, alias="matchedFrom", serialization_alias="matchedFrom"
    )
    scanner: str
    package_name: str = Field(alias="packageName", serialization_alias="packageName")
    package_version: str = Field(
        default="", alias="packageVersion", serialization_alias="packageVersion"
    )
    package_type: str = Field(
        default="", alias="packageType", serialization_alias="packageType"
    )
    package_path: str | None = Field(
        default=None, alias="packagePath", serialization_alias="packagePath"
    )
    severity: str = "unknown"
    title: str | None = None
    description: str | None = None
    fix_version: str | None = Field(
        default=None, alias="fixVersion", serialization_alias="fixVersion"
    )
    fix_state: str = Field(
        default="unknown", alias="fixState", serialization_alias="fixState"
    )
    advisory_fix_versions: list[str] = Field(
        default_factory=list,
        alias="advisoryFixVersions",
        serialization_alias="advisoryFixVersions",
        description="Unaffected/patched versions from the vulnerability DB advisory (read-time enrichment).",
    )
    data_source: str | None = Field(
        default=None, alias="dataSource", serialization_alias="dataSource"
    )
    urls: list[str] = Field(default_factory=list)
    cvss_score: float | None = Field(
        default=None, alias="cvssScore", serialization_alias="cvssScore"
    )
    cvss_vector: str | None = Field(
        default=None, alias="cvssVector", serialization_alias="cvssVector"
    )
    vex_status: str | None = Field(
        default=None, alias="vexStatus", serialization_alias="vexStatus"
    )
    vex_justification: str | None = Field(
        default=None, alias="vexJustification", serialization_alias="vexJustification"
    )
    vex_detail: str | None = Field(
        default=None, alias="vexDetail", serialization_alias="vexDetail"
    )
    vex_updated_at: UtcDatetime | None = Field(
        default=None, alias="vexUpdatedAt", serialization_alias="vexUpdatedAt"
    )
    vex_updated_by: str | None = Field(
        default=None, alias="vexUpdatedBy", serialization_alias="vexUpdatedBy",
        description="Who set the status: user, '<client> - MCP', vex-import, vex-source, vex-rule:<id>, "
        "reachability:<tool>, carry-forward",
    )
    vex_assessed_version: str | None = Field(
        default=None, alias="vexAssessedVersion", serialization_alias="vexAssessedVersion",
        description="Package version a person assessed the VEX status at",
    )
    vex_review_due: str | None = Field(
        default=None, alias="vexReviewDue", serialization_alias="vexReviewDue",
        description="Re-review date (YYYY-MM-DD)",
    )
    vex_needs_review: bool = Field(
        default=False, alias="vexNeedsReview", serialization_alias="vexNeedsReview",
        description="The version changed since the assessment, or the re-review date has passed",
    )
    vex_review_reason: str | None = Field(
        default=None, alias="vexReviewReason", serialization_alias="vexReviewReason",
        description="version_changed or review_due when vexNeedsReview is set",
    )
    dependency_scope: str | None = Field(
        default=None, alias="dependencyScope", serialization_alias="dependencyScope",
        description="runtime, dev or optional; null when the source does not say",
    )
    dismissed: bool = False
    dismissed_reason: str | None = Field(
        default=None, alias="dismissedReason", serialization_alias="dismissedReason"
    )
    dismissed_at: UtcDatetime | None = Field(
        default=None, alias="dismissedAt", serialization_alias="dismissedAt"
    )
    dismissed_by: str | None = Field(
        default=None, alias="dismissedBy", serialization_alias="dismissedBy"
    )

    model_config = {"populate_by_name": True}


class ScanFindingListResponse(BaseModel):
    total: int
    items: list[ScanFindingResponse]


class SbomComponentResponse(BaseModel):
    """SBOM component."""

    id: str
    scan_id: str = Field(alias="scanId", serialization_alias="scanId")
    target_id: str = Field(alias="targetId", serialization_alias="targetId")
    name: str
    version: str = ""
    type: str = ""
    purl: str | None = None
    cpe: str | None = None
    licenses: list[str] = Field(default_factory=list)
    supplier: str | None = None
    file_path: str | None = Field(
        default=None, alias="filePath", serialization_alias="filePath"
    )
    provenance_verified: bool | None = Field(
        default=None, alias="provenanceVerified", serialization_alias="provenanceVerified"
    )
    provenance_source_repo: str | None = Field(
        default=None, alias="provenanceSourceRepo", serialization_alias="provenanceSourceRepo"
    )
    provenance_build_system: str | None = Field(
        default=None, alias="provenanceBuildSystem", serialization_alias="provenanceBuildSystem"
    )
    provenance_attestation_type: str | None = Field(
        default=None, alias="provenanceAttestationType", serialization_alias="provenanceAttestationType"
    )
    scope: str | None = Field(
        default=None, description="Dependency scope: runtime, dev or optional; null when unknown"
    )
    published_at: UtcDatetime | None = Field(
        default=None, alias="publishedAt", serialization_alias="publishedAt",
        description="When the registry published this version",
    )
    latest_version: str | None = Field(default=None, alias="latestVersion", serialization_alias="latestVersion")
    latest_published_at: UtcDatetime | None = Field(
        default=None, alias="latestPublishedAt", serialization_alias="latestPublishedAt"
    )
    publisher: str | None = Field(default=None, description="npm account that published this version")
    previous_publishers: list[str] | None = Field(
        default=None, alias="previousPublishers", serialization_alias="previousPublishers"
    )
    new_maintainers: list[str] | None = Field(
        default=None, alias="newMaintainers", serialization_alias="newMaintainers"
    )
    fresh_release: bool | None = Field(
        default=None, alias="freshRelease", serialization_alias="freshRelease",
        description="Published less than SCA_FRESH_RELEASE_DAYS ago",
    )
    unmaintained: bool | None = Field(
        default=None, description="Latest release older than SCA_UNMAINTAINED_DAYS"
    )
    publisher_changed: bool | None = Field(
        default=None, alias="publisherChanged", serialization_alias="publisherChanged",
        description="npm: published by an account that published none of the previous versions",
    )
    bundled_in: str | None = Field(
        default=None, alias="bundledIn", serialization_alias="bundledIn",
        description="Native library inside a prebuilt package: that package as name@version",
    )

    model_config = {"populate_by_name": True}


class SbomComponentListResponse(BaseModel):
    total: int
    items: list[SbomComponentResponse]


class SbomDiffEntry(BaseModel):
    """A single SBOM component change between two scans."""

    name: str
    version: str = ""
    previous_version: str | None = Field(
        default=None, alias="previousVersion", serialization_alias="previousVersion"
    )

    model_config = {"populate_by_name": True}


class TargetSbomDiffResponse(BaseModel):
    """SBOM delta between a target's most recent scan and its predecessor.

    ``latest_scan_id``/``latest_scan_at``/``latest_commit_sha`` and
    ``component_total`` always describe the target's true most-recent
    completed scan. ``changed_scan_id``/``changed_scan_at``/``changed_commit_sha``
    describe the most recent scan whose SBOM actually differed from its
    predecessor — the service walks back through scan history to find it, so
    a run of unchanged rescans never hides an earlier real change. In the
    common case (the latest scan already differs from its predecessor) the
    two pairs are identical. ``previous_scan_id``/``previous_scan_at`` is the
    predecessor of the *changed* scan, not necessarily the second-most-recent
    scan overall.
    """

    target_id: str = Field(alias="targetId", serialization_alias="targetId")
    latest_scan_id: str | None = Field(
        default=None, alias="latestScanId", serialization_alias="latestScanId"
    )
    latest_scan_at: UtcDatetime | None = Field(
        default=None, alias="latestScanAt", serialization_alias="latestScanAt"
    )
    latest_commit_sha: str | None = Field(
        default=None, alias="latestCommitSha", serialization_alias="latestCommitSha"
    )
    changed_scan_id: str | None = Field(
        default=None, alias="changedScanId", serialization_alias="changedScanId"
    )
    changed_scan_at: UtcDatetime | None = Field(
        default=None, alias="changedScanAt", serialization_alias="changedScanAt"
    )
    changed_commit_sha: str | None = Field(
        default=None, alias="changedCommitSha", serialization_alias="changedCommitSha"
    )
    previous_scan_id: str | None = Field(
        default=None, alias="previousScanId", serialization_alias="previousScanId"
    )
    previous_scan_at: UtcDatetime | None = Field(
        default=None, alias="previousScanAt", serialization_alias="previousScanAt"
    )
    component_total: int = Field(
        default=0, alias="componentTotal", serialization_alias="componentTotal"
    )
    added_count: int = Field(default=0, alias="addedCount", serialization_alias="addedCount")
    removed_count: int = Field(default=0, alias="removedCount", serialization_alias="removedCount")
    updated_count: int = Field(default=0, alias="updatedCount", serialization_alias="updatedCount")
    added: list[SbomDiffEntry] = Field(default_factory=list)
    removed: list[SbomDiffEntry] = Field(default_factory=list)
    updated: list[SbomDiffEntry] = Field(default_factory=list)

    model_config = {"populate_by_name": True}


class AffectedScanTarget(BaseModel):
    """Compact representation of an SCA scan finding affected by a CVE.

    Shown on the vulnerability detail page, mirroring AffectedInventoryItem.
    """

    scan_id: str = Field(alias="scanId", serialization_alias="scanId")
    target_id: str = Field(alias="targetId", serialization_alias="targetId")
    target_name: str = Field(alias="targetName", serialization_alias="targetName")
    package_name: str = Field(alias="packageName", serialization_alias="packageName")
    package_version: str = Field(
        default="", alias="packageVersion", serialization_alias="packageVersion"
    )
    severity: str = "unknown"
    scanner: str = ""
    fix_version: str | None = Field(
        default=None, alias="fixVersion", serialization_alias="fixVersion"
    )
    cvss_score: float | None = Field(
        default=None, alias="cvssScore", serialization_alias="cvssScore"
    )
    # "finding" = a confirmed scan finding; "sbom" = the package is in the
    # target's latest-scan SBOM at an affected version but no finding exists yet
    # (the scan predates the advisory — rescan to confirm).
    match_type: str = Field(
        default="finding", alias="matchType", serialization_alias="matchType"
    )
    # From the target: what it is and whether the internet reaches it.
    kind: TargetKind | None = None
    exposure: TargetExposure | None = None

    model_config = {"populate_by_name": True}


class ConsolidatedTargetSchema(BaseModel):
    """A target+scan reference inside a consolidated finding/component."""

    target_id: str = Field(alias="targetId", serialization_alias="targetId")
    scan_id: str = Field(alias="scanId", serialization_alias="scanId")

    model_config = {"populate_by_name": True}


class ConsolidatedFindingResponse(BaseModel):
    """Findings grouped by vulnerability + package + version."""

    vulnerability_id: str | None = Field(
        default=None, alias="vulnerabilityId", serialization_alias="vulnerabilityId"
    )
    package_name: str = Field(alias="packageName", serialization_alias="packageName")
    package_version: str = Field(
        alias="packageVersion", serialization_alias="packageVersion"
    )
    severity: str
    fix_version: str | None = Field(
        default=None, alias="fixVersion", serialization_alias="fixVersion"
    )
    fix_state: str = Field(
        default="unknown", alias="fixState", serialization_alias="fixState"
    )
    title: str | None = None
    scanners: list[str] = Field(default_factory=list)
    targets: list[ConsolidatedTargetSchema] = Field(default_factory=list)
    cvss_score: float | None = Field(
        default=None, alias="cvssScore", serialization_alias="cvssScore"
    )
    urls: list[str] = Field(default_factory=list)
    package_type: str | None = Field(
        default=None, alias="packageType", serialization_alias="packageType"
    )
    package_path: str | None = Field(
        default=None, alias="packagePath", serialization_alias="packagePath"
    )
    dependency_scope: str | None = Field(
        default=None, alias="dependencyScope", serialization_alias="dependencyScope"
    )

    model_config = {"populate_by_name": True}


class ConsolidatedFindingListResponse(BaseModel):
    total: int
    items: list[ConsolidatedFindingResponse]


class ConsolidatedAlertResponse(BaseModel):
    """Malicious-indicator findings grouped by rule+package+version, across scans."""

    title: str | None = None
    package_name: str = Field(alias="packageName", serialization_alias="packageName")
    package_version: str = Field(alias="packageVersion", serialization_alias="packageVersion")
    severity: str = "unknown"
    description: str | None = None
    category: str | None = None
    package_path: str | None = Field(
        default=None, alias="packagePath", serialization_alias="packagePath"
    )
    targets: list[ConsolidatedTargetSchema] = Field(default_factory=list)

    model_config = {"populate_by_name": True}


class ConsolidatedAlertListResponse(BaseModel):
    total: int
    items: list[ConsolidatedAlertResponse]


class ConsolidatedSbomResponse(BaseModel):
    """SBOM components grouped by name + version."""

    name: str
    version: str = ""
    type: str = ""
    purl: str | None = None
    licenses: list[str] = Field(default_factory=list)
    provenance_verified: bool | None = Field(
        default=None, alias="provenanceVerified", serialization_alias="provenanceVerified"
    )
    scope: str | None = None
    targets: list[ConsolidatedTargetSchema] = Field(default_factory=list)

    model_config = {"populate_by_name": True}


class ConsolidatedSbomListResponse(BaseModel):
    total: int
    items: list[ConsolidatedSbomResponse]


class SubmitScanResponse(BaseModel):
    """Response after submitting a scan."""

    scan_id: str = Field(alias="scanId", serialization_alias="scanId")
    target_id: str = Field(alias="targetId", serialization_alias="targetId")
    status: str
    findings_count: int = Field(
        default=0, alias="findingsCount", serialization_alias="findingsCount"
    )
    sbom_component_count: int = Field(
        default=0, alias="sbomComponentCount", serialization_alias="sbomComponentCount"
    )
    summary: ScanSummarySchema = Field(default_factory=ScanSummarySchema)
    error: str | None = None
    check: bool = False
    expires_at: UtcDatetime | None = Field(default=None, alias="expiresAt", serialization_alias="expiresAt")

    model_config = {"populate_by_name": True}


# --- History & comparison ---


class ScanHistoryEntrySchema(BaseModel):
    scan_id: str = Field(alias="scanId", serialization_alias="scanId")
    started_at: UtcDatetime = Field(alias="startedAt", serialization_alias="startedAt")
    status: str
    summary: ScanSummarySchema = Field(default_factory=ScanSummarySchema)
    duration_seconds: float | None = Field(
        default=None, alias="durationSeconds", serialization_alias="durationSeconds"
    )
    commit_sha: str | None = Field(
        default=None, alias="commitSha", serialization_alias="commitSha"
    )

    model_config = {"populate_by_name": True}


class ScanHistoryResponse(BaseModel):
    target_id: str = Field(alias="targetId", serialization_alias="targetId")
    total: int = 0
    items: list[ScanHistoryEntrySchema]

    model_config = {"populate_by_name": True}


class ScanComparisonFindingSchema(BaseModel):
    vulnerability_id: str | None = Field(
        default=None, alias="vulnerabilityId", serialization_alias="vulnerabilityId"
    )
    package_name: str = Field(alias="packageName", serialization_alias="packageName")
    package_version: str = Field(
        default="", alias="packageVersion", serialization_alias="packageVersion"
    )
    severity: str = "unknown"
    fix_version: str | None = Field(
        default=None, alias="fixVersion", serialization_alias="fixVersion"
    )

    model_config = {"populate_by_name": True}


class ScanComparisonChangedSchema(BaseModel):
    before: ScanComparisonFindingSchema
    after: ScanComparisonFindingSchema

    model_config = {"populate_by_name": True}


class ScanComparisonResponse(BaseModel):
    scan_id_a: str = Field(alias="scanIdA", serialization_alias="scanIdA")
    scan_id_b: str = Field(alias="scanIdB", serialization_alias="scanIdB")
    summary_a: ScanSummarySchema = Field(alias="summaryA", serialization_alias="summaryA")
    summary_b: ScanSummarySchema = Field(alias="summaryB", serialization_alias="summaryB")
    added: list[ScanComparisonFindingSchema]
    removed: list[ScanComparisonFindingSchema]
    changed: list[ScanComparisonChangedSchema] = []
    unchanged_count: int = Field(
        default=0, alias="unchangedCount", serialization_alias="unchangedCount"
    )

    model_config = {"populate_by_name": True}


# --- Layer analysis (Dive) ---


class ScanLayerDetailSchema(BaseModel):
    index: int
    digest: str = ""
    size_bytes: int = Field(default=0, alias="sizeBytes", serialization_alias="sizeBytes")
    command: str = ""

    model_config = {"populate_by_name": True}


class ScanLayerAnalysisResponse(BaseModel):
    scan_id: str = Field(alias="scanId", serialization_alias="scanId")
    efficiency: float = 0.0
    wasted_bytes: int = Field(default=0, alias="wastedBytes", serialization_alias="wastedBytes")
    user_wasted_percent: float = Field(
        default=0.0, alias="userWastedPercent", serialization_alias="userWastedPercent"
    )
    total_image_size: int = Field(
        default=0, alias="totalImageSize", serialization_alias="totalImageSize"
    )
    layers: list[ScanLayerDetailSchema] = Field(default_factory=list)
    pass_threshold: bool = Field(
        default=True, alias="passThreshold", serialization_alias="passThreshold"
    )

    model_config = {"populate_by_name": True}
