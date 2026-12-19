import type { CsafAdvisoryRef } from "./api/csaf";
export interface LatestBuildInfo {
  tag: string;
  shortSha: string;
  publishedAt: string | null;
  packageUrl: string | null;
}

export interface RunningComponentInfo {
  runningSha: string | null;
  runningVersion: string | null;
  reachable: boolean;
}

export interface GhcrLatestInfo {
  backend: LatestBuildInfo | null;
  frontend: LatestBuildInfo | null;
  scanner: LatestBuildInfo | null;
}

export interface SemverTagInfo {
  tag: string;
  releaseUrl: string;
}

/** How a running build relates to the newest main-<sha> image (GitHub compare). */
export type BuildRelation = "identical" | "ahead" | "behind" | "diverged" | "unknown_commit";

export interface VersionInfo {
  backend: RunningComponentInfo;
  scanner: RunningComponentInfo;
  ghcr: GhcrLatestInfo;
  semverTag: SemverTagInfo | null;
  /** semverTag is newer than the running version (false for a beta ahead of it). */
  releaseAvailable?: boolean | null;
  buildRelations?: { backend?: BuildRelation | null; scanner?: BuildRelation | null };
  repoUrl: string;
  kofiUrl: string;
  checkedAt: string;
}

export interface CvssVectorData {
  version?: string | null;
  vectorString?: string | null;
  baseScore?: number | null;
  baseSeverity?: string | null;
  attackVector?: string | null;
  attackComplexity?: string | null;
  privilegesRequired?: string | null;
  userInteraction?: string | null;
  scope?: string | null;
  confidentialityImpact?: string | null;
  integrityImpact?: string | null;
  availabilityImpact?: string | null;
  [key: string]: unknown;
}

export interface CvssMetric {
  source?: string | null;
  type?: string | null;
  exploitabilityScore?: number | null;
  impactScore?: number | null;
  baseSeverity?: string | null;
  baseScore?: number | null;
  vectorString?: string | null;
  cvssData?: CvssVectorData | null;
  data?: CvssVectorData | null;
  version?: string | null;
  [key: string]: unknown;
}

export type CvssMetrics = Record<string, CvssMetric[]>;

export type AIProviderId = "openai" | "anthropic" | "gemini" | "openai-compatible";

export interface AIProviderInfo {
  id: AIProviderId;
  label: string;
}

export interface AIInvestigationResponse {
  provider: AIProviderId;
  /** The model the provider was configured with when the analysis ran (newer analyses only). */
  model?: string | null;
  language: string;
  summary: string;
  generatedAt: string;
  triggeredBy?: string | null;
}

export interface AIInvestigationSubmitResponse {
  status: string;
  vulnerabilityId: string;
  runId?: string | null;
}

export interface AIBatchInvestigationSubmitResponse {
  status: string;
  vulnerabilityIds: string[];
  runId?: string | null;
}

export interface AttackPathSubmitResponse {
  status: string;
  vulnerabilityId: string;
  runId?: string | null;
}

export interface AIAssessment {
  summary?: string;
  provider?: string;
  /** The model the provider was configured with when the analysis ran (newer analyses only). */
  model?: string | null;
  language?: string;
  generatedAt?: string;
  tokenUsage?: { inputTokens: number; outputTokens: number } | null;
  triggeredBy?: string | null;
  [key: string]: unknown;
}

export interface AIBatchInvestigationRequest {
  vulnerabilityIds: string[];
  provider: AIProviderId;
  language?: string | null;
  additionalContext?: string | null;
}

export interface AIBatchInvestigationResponse {
  provider: AIProviderId;
  /** The model the provider was configured with when the analysis ran (newer analyses only). */
  model?: string | null;
  language: string;
  summary: string;
  individualSummaries: Record<string, string>;
  generatedAt: string;
  vulnerabilityCount: number;
  tokenUsage?: { inputTokens: number; outputTokens: number } | null;
  triggeredBy?: string | null;
}

export interface BatchAnalysisItem {
  batchId: string;
  vulnerabilityIds: string[];
  provider: string;
  /** The model the provider was configured with when the analysis ran (newer analyses only). */
  model?: string | null;
  language: string;
  summary: string;
  individualSummaries: Record<string, string>;
  additionalContext?: string | null;
  vulnerabilityCount: number;
  generatedAt: string;
  tokenUsage?: { inputTokens: number; outputTokens: number } | null;
  triggeredBy?: string | null;
}

export interface BatchAnalysisListResponse {
  items: BatchAnalysisItem[];
  total: number;
  limit: number;
  offset: number;
}

export interface BatchAnalysisReference {
  batchId: string;
  timestamp: string;
  provider: string;
  summaryExcerpt: string;
  summary?: string;
  language?: string;
  triggeredBy?: string | null;
}

export interface KnownExploitation {
  source?: string | null;
  vendorProject?: string | null;
  product?: string | null;
  vulnerabilityName?: string | null;
  dateAdded?: string | null;
  shortDescription?: string | null;
  requiredAction?: string | null;
  dueDate?: string | null;
  knownRansomwareCampaignUse?: string | null;
  notes?: string | null;
  catalogVersion?: string | null;
  dateReleased?: string | null;
}

export interface CpeMatch {
  criteria?: string | null;
  matchCriteriaId?: string | null;
  cpeName?: string | null;
  vulnerable?: boolean;
  part?: string | null;
  vendor?: string | null;
  vendorRaw?: string | null;
  product?: string | null;
  productRaw?: string | null;
  targetSw?: string | null;
  targetHw?: string | null;
  version?: string | null;
  versionStartIncluding?: string | null;
  versionStartExcluding?: string | null;
  versionEndIncluding?: string | null;
  versionEndExcluding?: string | null;
  versionTokens?: string[];
}

export interface CpeNode {
  operator?: string | null;
  negate?: boolean;
  matches?: CpeMatch[];
  nodes?: CpeNode[];
}

export interface CpeConfiguration {
  nodes: CpeNode[];
}

export interface ImpactedEntity {
  name: string;
  slug?: string | null;
}

export interface ImpactedProduct {
  vendor: ImpactedEntity;
  product: ImpactedEntity;
  versions: string[];
  unaffectedVersions?: string[];
  patchedVersions?: string[];
  vulnerable?: boolean | null;
  environments?: string[];
}

export interface VulnerabilityChangeField {
  name: string;
  previous?: unknown | null;
  current?: unknown | null;
}

export interface VulnerabilityChangeEntry {
  changedAt: string;
  jobName: string;
  jobLabel?: string | null;
  changeType: "insert" | "update";
  fields: VulnerabilityChangeField[];
  snapshot?: Record<string, unknown> | null;
  metadata?: Record<string, unknown> | null;
}

export interface VulnerabilityPreview {
  vulnId: string;
  sourceId?: string | null;
  source?: string | null;
  title: string;
  summary: string;
  severity?: string | null;
  cvssScore?: number | null;
  epssScore?: number | null;
  vendors?: string[];
  products?: string[];
  productVersions?: string[];
  rejected?: boolean;
  assigner?: string | null;
  exploited?: boolean | null;
  exploitation?: KnownExploitation | null;
  published?: string | null;
  aliases?: string[];
  cwes?: string[];
  aiAssessment?: AIAssessment | null;
  aiAssessments?: AIAssessment[];
  cvssMetrics?: CvssMetrics | null;
  impactedProducts?: ImpactedProduct[];
  sourceIds?: string[];
  batchAnalyses?: BatchAnalysisReference[];
}

export interface VulnerabilityQuery {
  searchTerm: string | null;
  dqlQuery?: string | null;
  regexQuery?: string | null;
  cpeFilters?: string[];
  vendorFilters?: string[];
  productFilters?: string[];
  vendorSlugs?: string[];
  productSlugs?: string[];
  versionFilters?: string[];
  severity?: string[];
  includeRejected?: boolean;
  includeReserved?: boolean;
  exploitedOnly?: boolean;
  aiAnalysedOnly?: boolean;
  onlyMyStack?: boolean;
  // Advanced filters
  epssScoreMin?: number;
  epssScoreMax?: number;
  assigner?: string[];
  cwes?: string[];
  sources?: string[];
  cvssVersion?: string;
  cvssScoreMin?: number;
  cvssScoreMax?: number;
  attackVector?: string[];
  attackComplexity?: string[];
  attackRequirements?: string[];
  privilegesRequired?: string[];
  userInteraction?: string[];
  scope?: string[];
  confidentialityImpact?: string[];
  integrityImpact?: string[];
  availabilityImpact?: string[];
  publishedFrom?: string;
  publishedTo?: string;
  limit?: number;
}

export interface IngestionLogEntry {
  id: string;
  jobName: string;
  status: string;
  startedAt: string;
  finishedAt?: string | null;
  durationSeconds?: number | null;
  metadata?: Record<string, unknown> | null;
  progress?: Record<string, unknown> | null;
  result?: Record<string, unknown> | null;
  error?: string | null;
  overdue?: boolean;
  overdueReason?: string | null;
}

export interface IngestionLogResponse {
  total: number;
  items: IngestionLogEntry[];
}

export interface SourceEntry {
  source: string;
  url: string;
  ingested_at: string;
  raw?: Record<string, unknown> | null;
}

export interface VulnerabilityDetail extends VulnerabilityPreview {
  references?: string[];
  cwes?: string[];
  cpes?: string[];
  cpeConfigurations?: CpeConfiguration[];
  cpeVersionTokens?: string[];
  impactedProducts?: ImpactedProduct[];
  modified?: string | null;
  ingestedAt?: string | null;
  rawDocument?: Record<string, unknown> | null;
  productVersionIds?: string[];
  changeHistory?: VulnerabilityChangeEntry[];
  sources?: SourceEntry[];
  affectedInventory?: AffectedInventoryItem[];
  affectedScanTargets?: AffectedScanTarget[];
  /** Name-only matches for an advisory that names no affected versions yet. */
  possiblyAffected?: PossiblyAffectedEntry[];
  severityProvenance?: SeverityProvenance | null;
  attackPath?: AttackPathNarrative | null;
  /** Exploit signals from sources outside the record, per CVE id. */
  exploitSignals?: ExploitSignal[];
}

export interface ExploitSignal {
  source: "nuclei" | "vulncheck_kev";
  cveId: string;
  name: string;
  /** nuclei: the template; vulncheck_kev: VulnCheck's KEV page. */
  url: string;
  severity?: string | null;
  protocol?: string | null;
  dateAdded?: string | null;
  cisaDateAdded?: string | null;
  ransomware?: string | null;
  canaries?: boolean;
  reportCount?: number;
  reportUrls?: string[];
  exploitCount?: number;
  exploitUrls?: string[];
  attribution?: string;
}

export type SeveritySourceKind = "nvd" | "cna" | "euvd" | "ghsa" | "osv";

export interface SeveritySource {
  source: string;
  kind: SeveritySourceKind | string;
  type?: string | null;
  version?: string | null;
  baseScore?: number | null;
  severity?: string | null;
  vector?: string | null;
  isPrimary: boolean;
}

export interface SeverityProvenance {
  sources: SeveritySource[];
  primary: {
    version?: string | null;
    baseScore?: number | null;
    severity?: string | null;
    vector?: string | null;
    source?: string | null;
    kind?: string | null;
  };
  priorityDb: string;
  disagreement: boolean;
  disagreementDetail?: {
    cvssMajor: string;
    spread: number;
    bands: string[];
    sources: string[];
  } | null;
}

export type PossiblyAffectedEntry =
  | {
      kind: "inventory";
      itemId: string;
      name: string;
      vendorSlug?: string | null;
      productSlug?: string | null;
      version?: string | null;
      environment?: string | null;
      deployment?: string | null;
    }
  | {
      kind: "sbom";
      scanId: string;
      targetId: string;
      targetName: string;
      packageName: string;
      packageVersion: string;
      purl?: string | null;
    };

export type AttackPathNodeType =
  | "entry"
  | "asset"
  | "package"
  | "cve"
  | "cwe"
  | "capec"
  | "exploit"
  | "impact"
  | "fix";

export type AttackPathLikelihood =
  | "very_low"
  | "low"
  | "medium"
  | "high"
  | "very_high"
  | "unknown";

export type AttackPathExploitMaturity =
  | "theoretical"
  | "poc"
  | "functional"
  | "high"
  | "unknown";

export type AttackPathReachability = "confirmed" | "likely" | "unknown" | "not_reachable";

export interface AttackPathNode {
  id: string;
  type: AttackPathNodeType;
  label: string;
  description?: string | null;
  severity?: string | null;
  metadata?: Record<string, unknown> | null;
}

export interface AttackPathEdge {
  source: string;
  target: string;
  label?: string | null;
}

export interface AttackPathLabels {
  likelihood: AttackPathLikelihood;
  exploitMaturity: AttackPathExploitMaturity;
  reachability: AttackPathReachability;
  privilegesRequired?: string | null;
  userInteraction?: string | null;
  businessImpact?: string | null;
}

export interface AttackPathGraph {
  nodes: AttackPathNode[];
  edges: AttackPathEdge[];
  labels: AttackPathLabels;
  disclaimer: string;
  generatedAt: string;
}

export interface AttackPathNarrative {
  provider: string;
  /** The model the provider was configured with when the analysis ran (newer analyses only). */
  model?: string | null;
  language: string;
  summary: string;
  generatedAt: string;
  tokenUsage?: Record<string, number> | null;
  triggeredBy?: string | null;
}

export interface AttackPathResponse {
  vulnerabilityId: string;
  graph: AttackPathGraph;
  narrative?: AttackPathNarrative | null;
}

export type AttackStage =
  | "foothold"
  | "credential_access"
  | "priv_escalation"
  | "lateral_movement"
  | "impact";

export interface ChainFindingRef {
  vulnerabilityId: string;
  packageName: string;
  packageVersion?: string | null;
  severity?: string | null;
  cvssScore?: number | null;
  primaryCwe?: string | null;
  title?: string | null;
}

export interface ScanAttackChainStage {
  stage: AttackStage;
  label: string;
  findings: ChainFindingRef[];
  capecTechniques: string[];
}

export interface ScanAttackChainNarrative {
  provider: string;
  /** The model the provider was configured with when the analysis ran (newer analyses only). */
  model?: string | null;
  language: string;
  summary: string;
  generatedAt: string;
  tokenUsage?: Record<string, number> | null;
  triggeredBy?: string | null;
}

export interface ScanAttackChainResponse {
  scanId: string;
  graph: AttackPathGraph;
  stages: ScanAttackChainStage[];
  narrative?: ScanAttackChainNarrative | null;
}

export type InventoryDeployment = "onprem" | "cloud" | "hybrid";
/** Free-form environment label. Common values: prod, staging, dev, test, dr. */
export type InventoryEnvironment = string;

export interface InventoryHistoryChange {
  field: string;
  old?: string | number | null;
  new?: string | number | null;
}

export interface InventoryHistoryEntry {
  id: string;
  itemId: string;
  itemName: string;
  /** "noted": a note on its own, without a change to the item. */
  action: "created" | "updated" | "deleted" | "noted";
  source: "web" | "report" | "mcp" | "restore";
  actor?: string | null;
  changes: InventoryHistoryChange[];
  note?: string | null;
  createdAt: string;
  /** Set once the note was corrected afterwards. */
  editedAt?: string | null;
  editedBy?: string | null;
}

export interface InventoryHistoryResponse {
  total: number;
  items: InventoryHistoryEntry[];
}

export interface InventoryItem {
  id: string;
  name: string;
  vendorSlug: string;
  productSlug: string;
  vendorName?: string | null;
  productName?: string | null;
  version: string;
  deployment: InventoryDeployment;
  environment: InventoryEnvironment;
  instanceCount: number;
  owner?: string | null;
  notes?: string | null;
  eolProduct?: string | null;
  /** Inventory systems this product runs on. */
  systemIds?: string[];
  createdAt: string;
  updatedAt: string;
  affectedVulnCount?: number | null;
}

export interface InventoryItemListResponse {
  items: InventoryItem[];
  total: number;
}

/** reporting: an SBOM or report arrived recently; stale: the last one is old; never: none yet. */
export type InventorySystemReportStatus = "reporting" | "stale" | "never";

/** A server, VM, node or other system you run (docs/guide/inventory.md#systems). */
export interface InventorySystem {
  id: string;
  name: string;
  kind?: "host" | "kubernetes-node" | "container" | "other" | null;
  exposure?: "internet" | "internal" | null;
  environment?: string | null;
  owner?: string | null;
  notes?: string | null;
  groups: string[];
  /** A page about it elsewhere, such as its NetBox device (http/https, checked by the backend). */
  link?: string | null;
  source: "manual" | "sbom-import" | "list";
  /** System lists (import source names) that name it. */
  listSources?: string[];
  /** Set when the last list naming it dropped it; cleared when a list or a push names it again. */
  retiredAt?: string | null;
  /** The SBOM-import target holding its package list, findings and history. */
  targetId?: string | null;
  lastReportAt?: string | null;
  reportStatus: InventorySystemReportStatus;
  latestScanId?: string | null;
  latestSummary?: ScanSummary | null;
  products: { id: string; name: string; version: string }[];
  createdAt: string;
  updatedAt: string;
}

export type InventorySystemListFormat = "csv" | "text" | "ansible-ini" | "ansible-yaml" | "ansible-json" | "netbox" | "json";

export interface InventorySystemImportResult {
  format: InventorySystemListFormat;
  source: string;
  mode: "merge" | "replace";
  dryRun: boolean;
  listed: number;
  created: string[];
  updated: string[];
  retired: string[];
  restored: string[];
  createdCount: number;
  updatedCount: number;
  unchangedCount: number;
  retiredCount: number;
  restoredCount: number;
  skipped: { where: string; reason: string }[];
}

/** A system list Hecate fetches itself (System → Data; docs/guide/inventory.md#fetched-lists). */
export interface InventoryListSource {
  id: string;
  source: string;
  /** Query values named like a key or token come back masked. */
  url: string;
  format: InventorySystemListFormat | null;
  mode: "merge" | "replace";
  intervalMinutes: number;
  enabled: boolean;
  authHeaderName: string | null;
  authSet: boolean;
  lastRunAt: string | null;
  lastStatus: "ok" | "error" | null;
  lastErrorKind: string | null;
  lastError: string | null;
  lastResult: {
    format: InventorySystemListFormat;
    listed: number;
    createdCount: number;
    updatedCount: number;
    unchangedCount: number;
    retiredCount: number;
    restoredCount: number;
    skippedCount: number;
  } | null;
  nextRunAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface InventoryListSourceInput {
  source?: string;
  url?: string;
  format?: InventorySystemListFormat | null;
  mode?: "merge" | "replace";
  intervalMinutes?: number;
  enabled?: boolean;
  authHeaderName?: string | null;
  /** Write-only; "" removes the stored credential. */
  authHeaderValue?: string;
}

export interface InventoryListSourcePullResult {
  ok: boolean;
  errorKind: string | null;
  error: string | null;
  result: InventorySystemImportResult | null;
  source: InventoryListSource;
}

export interface InventorySystemListResponse {
  total: number;
  staleAfterDays: number;
  items: InventorySystem[];
}

export type EolStatusKind = "active" | "security" | "eol" | "unknown";

export interface EolStatus {
  linked: boolean;
  product?: string | null;
  productLabel?: string | null;
  productLink?: string | null;
  matchedCycle?: string | null;
  status: EolStatusKind;
  statusLabel: string;
  releaseDate?: string | null;
  eoasDate?: string | null;
  eolDate?: string | null;
  isLts?: boolean;
  ltsFrom?: string | null;
  latestVersion?: string | null;
  latestReleaseDate?: string | null;
  latestLink?: string | null;
  isOutdated?: boolean;
  latestCycle?: string | null;
  nextCycle?: string | null;
  isLatestCycle?: boolean;
}

export interface EolProductOption {
  name: string;
  label: string;
  category?: string | null;
  aliases?: string[];
}

export interface EolProductListResponse {
  products: EolProductOption[];
  total: number;
}

export interface AffectedInventoryItem {
  id: string;
  name: string;
  vendorName?: string | null;
  productName?: string | null;
  version: string;
  deployment: InventoryDeployment;
  environment: InventoryEnvironment;
  instanceCount: number;
  owner?: string | null;
  /** "csaf" when only a vendor's CSAF advisory names this version. */
  matchedBy?: "versions" | "csaf";
}

export interface AffectedVulnerabilityItem {
  vulnId: string;
  title?: string | null;
  severity?: string | null;
  cvssScore?: number | null;
  epssScore?: number | null;
  exploited?: boolean | null;
  published?: string | null;
  /** When Hecate last saw the record change. */
  lastChangeAt?: string | null;
  /** Vendor CSAF advisories that name this item's version as affected. */
  csaf?: CsafAdvisoryRef[];
}

export interface AffectedVulnerabilitiesResponse {
  itemId: string;
  total: number;
  vulnerabilities: AffectedVulnerabilityItem[];
}

export type RefreshSourceType = "NVD" | "EUVD" | "CIRCL" | "GHSA" | "OSV";

export interface VulnerabilityRefreshRequest {
  vulnIds?: string[];
  sourceIds?: string[];
  source?: RefreshSourceType;
}

export type VulnerabilityRefreshStatus = {
  identifier: string;
  provider?: string | null;
  status: "inserted" | "updated" | "skipped" | "error" | "accepted";
  message?: string | null;
  changedFields?: number | null;
  resolvedId?: string | null;
};

export interface VulnerabilityRefreshResponse {
  requested: string[];
  results: VulnerabilityRefreshStatus[];
  // Backend dispatches refresh asynchronously (HTTP 202) to stay under the
  // Cloudflare 100s edge timeout. Clients subscribe to SSE `job_completed` /
  // `job_failed` events with `jobName === "vulnerability_refresh_" + jobId`
  // to pick up the final per-ID results.
  jobId?: string | null;
}

export interface PagedVulnerabilityResponse {
  total: number;
  items: VulnerabilityPreview[];
  maxOffset?: number;
}

export interface CatalogVendor {
  slug: string;
  name: string;
  aliases: string[];
  vulnerabilityCount?: number | null;
}

export interface CatalogVendorListResponse {
  total: number;
  items: CatalogVendor[];
}

export interface CatalogProduct {
  slug: string;
  name: string;
  vendorSlugs: string[];
  aliases: string[];
  vulnerabilityCount?: number | null;
}

export interface CatalogProductListResponse {
  total: number;
  items: CatalogProduct[];
}

export interface CatalogVersion {
  id: string;
  value: string;
  productSlug: string;
}

export interface CatalogVersionListResponse {
  total: number;
  items: CatalogVersion[];
}

export type SavedSearchQueryMode = "keyword" | "dql" | "regex";

export interface SavedSearch {
  id: string;
  name: string;
  queryParams: string;
  dqlQuery?: string | null;
  regexQuery?: string | null;
  queryMode?: SavedSearchQueryMode | null;
  createdAt: string;
  updatedAt: string;
}

export interface BackupRestoreSummary {
  dataset: "vulnerabilities" | "saved_searches" | "inventory";
  source?: string | null;
  inserted: number;
  updated: number;
  skipped: number;
  total: number;
}

export interface DQLFieldValueBucket {
  value: string;
  count: number;
}

export interface DQLFieldAggregation {
  field: string;
  totalDocs: number;
  buckets: DQLFieldValueBucket[];
}

export interface SyncState {
  jobName: string;
  label: string;
  status: string; // running, completed, failed, cancelled, idle
  startedAt?: string | null;
  finishedAt?: string | null;
  durationSeconds?: number | null;
  nextRun?: string | null;
  lastResult?: Record<string, unknown> | null;
  error?: string | null;
  /** While running: the pipeline's last progress report ({processed, ingested, remote_total, …}). */
  progress?: Record<string, unknown> | null;
}

export interface SyncStatesResponse {
  syncs: SyncState[];
}

export interface TriggerSyncRequest {
  initial?: boolean;
}

export interface TriggerSyncResponse {
  success: boolean;
  message: string;
  jobName: string;
}

export interface ResyncResponse {
  deleted: number;
  refreshed: number;
  resolvedIds: string[];
  errors: string[];
  message: string;
}

// --- SCA Scanning ---

export interface ScanSummary {
  critical: number;
  high: number;
  medium: number;
  low: number;
  negligible: number;
  unknown: number;
  total: number;
}

export interface ScanTarget {
  id: string;
  type: "container_image" | "source_repo" | "sbom-import";
  name: string;
  registry?: string | null;
  repositoryUrl?: string | null;
  description?: string | null;
  tags?: string[];
  group?: string | null;
  createdAt: string;
  updatedAt: string;
  lastScanAt?: string | null;
  scanCount: number;
  latestSummary?: ScanSummary | null;
  latestScanId?: string | null;
  hasRunningScan?: boolean;
  runningScanId?: string | null;
  runningScanStatus?: string | null;
  autoScan?: boolean;
  scanners?: string[];
  // Last auto-scan /check probe (powers the Scanner-tab diagnostics table).
  lastCheckAt?: string | null;
  lastCheckVerdict?:
    | "changed"
    | "unchanged"
    | "first_scan"
    | "check_failed_skipped"
    | "check_failed_scanned"
    | null;
  lastCheckCurrentFingerprint?: string | null;
  lastCheckError?: string | null;
  lastImageDigest?: string | null;
  lastCommitSha?: string | null;
  // True when a per-target write password is configured (hash never exposed).
  writePasswordSet?: boolean;
  /** https URLs of VEX documents applied to this target's findings after every scan. */
  vexSources?: string[];
  vexSourceStatus?: VexSourceStatus | null;
  /** TruffleHog checks found secrets against their provider; null = the scanner's default. */
  trufflehogVerification?: boolean | null;
  /** Scans of this target send no package names, module paths or secrets out. */
  noExternalLookups?: boolean;
  /** host | kubernetes-node | container | other; null = unknown. */
  kind?: string | null;
  /** internet | internal; null = unknown. */
  exposure?: string | null;
  /** The inventory system this target reports for. */
  systemId?: string | null;
  /** Set when a target sync no longer listed the target (or by hand); null = active. */
  retiredAt?: string | null;
  /** The sync prefix that retired it, or "manual". */
  retiredBy?: string | null;
}

export interface VexSourceResult {
  url: string;
  ok: boolean;
  format?: "cyclonedx" | "openvex" | null;
  statements?: number | null;
  errorKind?: "not_public" | "http_status" | "too_large" | "network" | "invalid_json" | "unknown_format" | null;
  error?: string | null;
}

export interface VexSourceStatus {
  checkedAt: string;
  /** Findings whose VEX status was set. */
  applied: number;
  /** Statements left out: conflicting statuses for one vulnerability and no package named. */
  skipped: number;
  /** Source statuses removed because no source mentions the vulnerability any more. */
  cleared: number;
  sources: VexSourceResult[];
}

export interface ScanTargetListResponse {
  total: number;
  items: ScanTarget[];
  /** With systems=false: targets left out because an inventory system holds them. */
  systemsHidden?: number;
  /** Without retired=true: retired targets left out. */
  retiredHidden?: number;
}

export interface ScanTargetGroup {
  group: string | null;
  targetCount: number;
  latestSummary: ScanSummary;
}

export interface ScanTargetGroupListResponse {
  items: ScanTargetGroup[];
}

export interface ScanAiAnalysis {
  scanId?: string;
  provider?: string;
  /** The model the provider was configured with when the analysis ran (newer analyses only). */
  model?: string | null;
  language?: string;
  summary: string;
  generatedAt: string;
  tokenUsage?: Record<string, number> | null;
  triggeredBy?: string | null;
}

export interface Scan {
  id: string;
  targetId: string;
  targetName?: string | null;
  /** A check: no target, in no list, deleted at expiresAt. */
  check?: boolean;
  expiresAt?: string | null;
  /** Ran without external lookups: no provenance, release age or verified secrets. */
  noExternalLookups?: boolean;
  scanners: string[];
  status: "pending" | "running" | "completed" | "failed" | "cancelled";
  source: "ci_cd" | "manual" | "scheduled" | "sbom-import";
  imageRef?: string | null;
  commitSha?: string | null;
  branch?: string | null;
  repositoryUrl?: string | null;
  pipelineUrl?: string | null;
  startedAt: string;
  finishedAt?: string | null;
  durationSeconds?: number | null;
  summary: ScanSummary;
  sbomComponentCount?: number | null;
  error?: string | null;
  complianceSummary?: Record<string, number> | null;
  licenseComplianceSummary?: Record<string, number> | null;
  layerAnalysisAvailable?: boolean;
  aiAnalysis?: ScanAiAnalysis | null;
  aiAnalyses?: ScanAiAnalysis[] | null;
  attackChain?: ScanAttackChainNarrative | null;
  attackChains?: ScanAttackChainNarrative[] | null;
  scannerBreakdown?: ScannerBreakdownEntry[] | null;
  /** Set when the scan is marked as a release. */
  release?: ScanRelease | null;
  /** Release-age / publisher lookups on the SBOM, filled in after the scan. */
  supplyChainSummary?: SupplyChainSummary | null;
}

export interface SupplyChainSummary {
  state: "running" | "done" | "failed" | string;
  checked: number;
  freshRelease: number;
  unmaintained: number;
  publisherChanged: number;
  finishedAt?: string | null;
}

export interface ScanRelease {
  label: string;
  note?: string | null;
  markedAt?: string | null;
}

export interface ScanReleaseEntry {
  scanId: string;
  label: string;
  note?: string | null;
  markedAt?: string | null;
  status?: string | null;
  startedAt?: string | null;
  finishedAt?: string | null;
  commitSha?: string | null;
  imageRef?: string | null;
  branch?: string | null;
  summary: ScanSummary;
  sbomComponentCount?: number | null;
}

export type VexExportFormat = "cyclonedx" | "openvex" | "csaf";

export type ScannerBreakdownStatus = "ok" | "empty" | "error";

export interface ScannerBreakdownEntry {
  scanner: string;
  status: ScannerBreakdownStatus;
  findings_total: number;
  by_severity: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    negligible: number;
    unknown: number;
  };
  sbom_components: number;
  error_message?: string | null;
}

export interface ScanListResponse {
  total: number;
  items: Scan[];
}

export interface ScannerStats {
  memoryUsedBytes: number;
  memoryLimitBytes: number;
  tmpDiskTotalBytes: number;
  tmpDiskUsedBytes: number;
  tmpDiskFreeBytes: number;
  activeScans: number;
  error?: string;
  /** Backend served the last-good response because the live /stats call timed out. */
  stale?: boolean;
  /** Age of the cached value in seconds (only set when stale=true). */
  staleSeconds?: number;
}

export interface ScanFinding {
  id: string;
  scanId: string;
  targetId: string;
  vulnerabilityId?: string | null;
  matchedFrom?: string | null;
  scanner: string;
  packageName: string;
  packageVersion: string;
  packageType: string;
  packagePath?: string | null;
  severity: string;
  title?: string | null;
  description?: string | null;
  fixVersion?: string | null;
  fixState: string;
  advisoryFixVersions?: string[] | null;
  dataSource?: string | null;
  urls?: string[];
  cvssScore?: number | null;
  cvssVector?: string | null;
  vexStatus?: "not_affected" | "affected" | "fixed" | "under_investigation" | null;
  vexJustification?: string | null;
  vexDetail?: string | null;
  vexUpdatedAt?: string | null;
  /** user, "<client> - MCP", vex-import, vex-source, vex-rule:<id>, reachability:<tool>, carry-forward */
  vexUpdatedBy?: string | null;
  /** Package version a person assessed the VEX status at. */
  vexAssessedVersion?: string | null;
  /** Re-review date, YYYY-MM-DD. */
  vexReviewDue?: string | null;
  vexNeedsReview?: boolean;
  vexReviewReason?: "version_changed" | "review_due" | null;
  dependencyScope?: DependencyScope | null;
  dismissed?: boolean;
  dismissedReason?: string | null;
  dismissedAt?: string | null;
  dismissedBy?: string | null;
}

/** Dependency scope from the lockfile / manifest; null = the source does not say. */
export type DependencyScope = "runtime" | "dev" | "optional";

export interface ScanFindingListResponse {
  total: number;
  items: ScanFinding[];
}

export interface SbomComponent {
  id: string;
  scanId: string;
  targetId: string;
  name: string;
  version: string;
  type: string;
  purl?: string | null;
  cpe?: string | null;
  licenses: string[];
  supplier?: string | null;
  filePath?: string | null;
  provenanceVerified?: boolean | null;
  provenanceSourceRepo?: string | null;
  provenanceBuildSystem?: string | null;
  provenanceAttestationType?: string | null;
  scope?: DependencyScope | null;
  /** Supply-chain signals (registry lookups after the scan); null = unknown. */
  publishedAt?: string | null;
  latestVersion?: string | null;
  latestPublishedAt?: string | null;
  publisher?: string | null;
  previousPublishers?: string[] | null;
  newMaintainers?: string[] | null;
  freshRelease?: boolean | null;
  unmaintained?: boolean | null;
  publisherChanged?: boolean | null;
  /** Native library compiled into a prebuilt package: that package as name@version. */
  bundledIn?: string | null;
}

export interface SbomComponentListResponse {
  total: number;
  items: SbomComponent[];
}

export interface ConsolidatedTarget {
  targetId: string;
  scanId: string;
}

export interface ConsolidatedFinding {
  vulnerabilityId?: string | null;
  packageName: string;
  packageVersion: string;
  severity: string;
  fixVersion?: string | null;
  fixState: string;
  title?: string | null;
  scanners: string[];
  targets: ConsolidatedTarget[];
  cvssScore?: number | null;
  urls?: string[];
  packageType?: string | null;
  packagePath?: string | null;
  dependencyScope?: DependencyScope | null;
}

export interface ConsolidatedFindingListResponse {
  total: number;
  items: ConsolidatedFinding[];
}

export interface ConsolidatedSbom {
  name: string;
  version: string;
  type: string;
  purl?: string | null;
  licenses: string[];
  provenanceVerified?: boolean | null;
  targets: ConsolidatedTarget[];
}

export interface ConsolidatedSbomListResponse {
  total: number;
  items: ConsolidatedSbom[];
}

export interface ConsolidatedAlert {
  title?: string | null;
  packageName: string;
  packageVersion: string;
  severity: string;
  description?: string | null;
  category?: string | null;
  packagePath?: string | null;
  targets: ConsolidatedTarget[];
}

export interface ConsolidatedAlertListResponse {
  total: number;
  items: ConsolidatedAlert[];
}

export interface ScanLayerDetail {
  index: number;
  digest: string;
  sizeBytes: number;
  command: string;
}

export interface ScanLayerAnalysis {
  scanId: string;
  efficiency: number;
  wastedBytes: number;
  userWastedPercent: number;
  totalImageSize: number;
  layers: ScanLayerDetail[];
  passThreshold: boolean;
}

export interface ScanHistoryEntry {
  scanId: string;
  startedAt: string;
  status: string;
  summary: ScanSummary;
  durationSeconds?: number | null;
  commitSha?: string | null;
}

export interface ScanHistoryResponse {
  targetId: string;
  total: number;
  items: ScanHistoryEntry[];
}

export interface SbomDiffEntry {
  name: string;
  version: string;
  previousVersion?: string | null;
}

export interface TargetSbomDiff {
  targetId: string;
  latestScanId?: string | null;
  latestScanAt?: string | null;
  latestCommitSha?: string | null;
  changedScanId?: string | null;
  changedScanAt?: string | null;
  changedCommitSha?: string | null;
  previousScanId?: string | null;
  previousScanAt?: string | null;
  componentTotal: number;
  addedCount: number;
  removedCount: number;
  updatedCount: number;
  added: SbomDiffEntry[];
  removed: SbomDiffEntry[];
  updated: SbomDiffEntry[];
}

export interface AffectedScanTarget {
  scanId: string;
  targetId: string;
  targetName: string;
  packageName: string;
  packageVersion: string;
  severity: string;
  scanner: string;
  fixVersion?: string | null;
  cvssScore?: number | null;
  /** "finding" = confirmed scan finding; "sbom" = in the SBOM at an affected version, no finding yet. */
  matchType?: "finding" | "sbom" | string;
  /** From the target: host | kubernetes-node | container | other. */
  kind?: string | null;
  /** From the target: internet | internal. Internet-facing rows come first. */
  exposure?: string | null;
}

export interface ScanComparisonFinding {
  vulnerabilityId?: string | null;
  packageName: string;
  packageVersion: string;
  severity: string;
  fixVersion?: string | null;
}

export interface ScanComparisonChanged {
  before: ScanComparisonFinding;
  after: ScanComparisonFinding;
}

export interface ScanComparisonResponse {
  scanIdA: string;
  scanIdB: string;
  summaryA: ScanSummary;
  summaryB: ScanSummary;
  added: ScanComparisonFinding[];
  removed: ScanComparisonFinding[];
  changed?: ScanComparisonChanged[];
  unchangedCount: number;
}

export interface SubmitScanRequest {
  target: string;
  type: "container_image" | "source_repo";
  scanners?: string[];
  commitSha?: string;
  branch?: string;
  pipelineUrl?: string;
  source?: string;
  sourceArchiveBase64?: string;
  /** Run as a check: no target, report only, deleted after a few days. */
  check?: boolean;
  oneTime?: boolean;
}

// --- Notifications ---

export interface NotificationStatusResponse {
  enabled: boolean;
  reachable: boolean;
  url: string;
  tags?: string | null;
}

export interface NotificationTestResponse {
  success: boolean;
  message: string;
}

export type NotificationRuleType = "event" | "saved_search" | "vendor" | "product" | "dql" | "scan" | "inventory" | "sca_malware_alert" | "system" | "service" | "digest";

/** What a `service` rule watches on the followed services (Services page). */
export type ServiceRuleEvent = "service_incident" | "service_maintenance" | "service_security" | "service_mention";

/** What a `system` rule watches: a system that stopped reporting, new findings in a report, systems a system list retired. */
export type SystemRuleEvent = "system_stale" | "system_findings" | "system_retired";

export interface NotificationRule {
  id: string;
  name: string;
  enabled: boolean;
  ruleType: NotificationRuleType;
  appriseTag: string;
  eventTypes: string[];
  savedSearchId?: string | null;
  vendorSlug?: string | null;
  productSlug?: string | null;
  dqlQuery?: string | null;
  scanSeverityThreshold?: string | null;
  scanTargetFilter?: string | null;
  inventoryItemIds?: string[] | null;
  systemIds?: string[] | null;
  systemGroups?: string[] | null;
  systemExposure?: "internet" | "internal" | null;
  serviceIds?: string[] | null;
  serviceCriticalOnly?: boolean | null;
  serviceMinImpact?: "minor" | "major" | "critical" | null;
  serviceNotifyOn?: "start_end" | "every" | "start" | null;
  /** Weekly digest: 0 = Monday, hour in the server's time zone. */
  digestWeekday?: number | null;
  digestHour?: number | null;
  createdAt: string;
  updatedAt: string;
  lastEvaluatedAt?: string | null;
  lastTriggeredAt?: string | null;
}

export interface NotificationRuleListResponse {
  total: number;
  items: NotificationRule[];
}

export interface NotificationRuleCreate {
  name: string;
  enabled: boolean;
  ruleType: NotificationRuleType;
  appriseTag: string;
  eventTypes?: string[];
  savedSearchId?: string | null;
  vendorSlug?: string | null;
  productSlug?: string | null;
  dqlQuery?: string | null;
  scanSeverityThreshold?: string | null;
  scanTargetFilter?: string | null;
  inventoryItemIds?: string[] | null;
  systemIds?: string[] | null;
  systemGroups?: string[] | null;
  systemExposure?: "internet" | "internal" | null;
  serviceIds?: string[] | null;
  serviceCriticalOnly?: boolean | null;
  serviceMinImpact?: "minor" | "major" | "critical" | null;
  serviceNotifyOn?: "start_end" | "every" | "start" | null;
  digestWeekday?: number | null;
  digestHour?: number | null;
}

export interface NotificationChannel {
  id: string;
  url: string;
  tag: string;
  createdAt: string;
}

export interface NotificationChannelListResponse {
  items: NotificationChannel[];
}

export type NotificationEventKey = "new_vulnerabilities" | "scan_completed" | "scan_failed" | "sync_failed" | "watch_rule_match" | "inventory_match" | "sca_malware_alert" | SystemRuleEvent | "service_event" | "weekly_digest";

export interface NotificationTemplate {
  id: string;
  eventKey: NotificationEventKey;
  tag: string;
  titleTemplate: string;
  bodyTemplate: string;
  createdAt: string;
  updatedAt: string;
}

export interface NotificationTemplateCreate {
  eventKey: NotificationEventKey;
  tag: string;
  titleTemplate: string;
  bodyTemplate: string;
}

export interface NotificationTemplateListResponse {
  items: NotificationTemplate[];
}

export interface SubmitScanResponse {
  scanId: string;
  targetId: string;
  status: string;
  findingsCount: number;
  sbomComponentCount: number;
  summary: ScanSummary;
  error?: string | null;
  check?: boolean;
  expiresAt?: string | null;
}

// --- License Compliance ---

export interface LicensePolicy {
  id: string;
  name: string;
  description?: string | null;
  allowed: string[];
  denied: string[];
  reviewed: string[];
  defaultAction: "allow" | "warn" | "deny";
  isDefault: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface LicensePolicyListResponse {
  items: LicensePolicy[];
  total: number;
}

export interface LicenseGroups {
  permissive: string[];
  weakCopyleft: string[];
  copyleft: string[];
}

export interface EvaluatedLicense {
  licenseId: string;
  status: "allowed" | "denied" | "warned" | "unknown";
}

export interface LicenseViolation {
  name: string;
  version: string;
  type: string;
  purl?: string | null;
  licenses: string[];
  status: "denied" | "warned" | "unknown";
  evaluatedLicenses: EvaluatedLicense[];
}

export interface LicenseComplianceSummary {
  allowed: number;
  denied: number;
  warned: number;
  unknown: number;
}

export interface LicenseComplianceResult {
  policyId: string | null;
  policyName: string | null;
  summary: LicenseComplianceSummary;
  violations: LicenseViolation[];
}

export interface LicenseOverviewComponent {
  name: string;
  version: string;
}

export interface LicenseOverviewItem {
  licenseId: string;
  componentCount: number;
  components: LicenseOverviewComponent[];
}

export interface LicenseOverviewResponse {
  items: LicenseOverviewItem[];
  total: number;
}

export interface MalwareFeedEntry {
  source: "dynamic";
  ecosystem: string;
  name: string;
  versions: string[];
  allVersions: boolean;
  description: string;
  origin?: string | null;
  staticIndex?: number | null;
  updatedAt?: string | null;
  ingestedAt?: string | null;
  severity?: string | null;
  references?: string[];
  alsoSeenIn?: string[];
  relatedOrigins?: string[];
}

export interface MalwareFeedResponse {
  generatedAt: string;
  total: number;
  malTotal: number;
  offset: number;
  limit: number;
  entries: MalwareFeedEntry[];
}

export type ApiTokenScope = "scan:submit" | "inventory:report" | "sbom:import" | "inventory:sync";

export interface ApiToken {
  id: string;
  name: string;
  tokenPrefix: string;
  scopes: ApiTokenScope[];
  createdAt: string;
  expiresAt: string | null;
  lastUsedAt: string | null;
  expired: boolean;
  /** Target id patterns the token may write with scan:submit / sbom:import; null = any target. */
  targets: string[] | null;
}

export interface ApiTokenCreated extends ApiToken {
  token: string;
}

// --- Automatic VEX rules ---

export interface VexRuleConditions {
  targetPattern?: string | null;
  targetGroup?: string | null;
  targetTypes: ("container_image" | "source_repo" | "sbom-import")[];
  dependencyScopes: (DependencyScope | "unknown")[];
  cweIds: string[];
  packagePattern?: string | null;
  ecosystems: string[];
  maxSeverity?: "critical" | "high" | "medium" | "low" | "negligible" | null;
  platformMismatch: boolean;
  vulnerabilityRejected?: boolean;
  fixStates?: ("wont_fix" | "fix_deferred" | "end_of_life")[];
}

export interface VexRuleAction {
  vexStatus: "not_affected" | "affected" | "fixed" | "under_investigation";
  vexJustification?: string | null;
  vexDetail?: string | null;
  dismiss: boolean;
}

export interface VexRule {
  id: string;
  name: string;
  description?: string | null;
  enabled: boolean;
  priority: number;
  conditions: VexRuleConditions;
  action: VexRuleAction;
  preset?: string | null;
  findingCount: number;
  createdAt?: string | null;
  updatedAt?: string | null;
}

export interface VexRuleInput {
  name: string;
  description?: string | null;
  enabled: boolean;
  priority: number;
  conditions: VexRuleConditions;
  action: VexRuleAction;
  preset?: string | null;
}

export interface VexRulePreset {
  key: string;
  name: string;
  description: string;
  priority: number;
  conditions: VexRuleConditions;
  action: VexRuleAction;
}

export interface VexRulePresetList {
  items: VexRulePreset[];
  justifications: string[];
}

export interface VexRuleApplyResult {
  targets: number;
  scans: number;
  applied: number;
  cleared: number;
}

// ---------------------------------------------------------------------------
// Followed services (Services page)
// ---------------------------------------------------------------------------

export type ServiceStatusAdapter = "statuspage" | "feed" | "microsoft";
export type ServiceState = "operational" | "maintenance" | "minor" | "major" | "critical" | "unknown";
export type ServiceEventKind = "incident" | "maintenance" | "security" | "mention";

export interface ServiceSecurityFeed {
  url: string;
  /** Only items carrying this RSS/Atom category (a blog's "Security" posts). */
  category?: string | null;
}

/** A CSAF source (System → Data) a service reads as security notices. */
export interface ServiceCsafLink {
  sourceId: string;
  /** Product names looked for in the documents, whole words; empty = the service's terms, else its name. */
  products: string[];
}

export interface ServiceCsafState extends ServiceCsafLink {
  /** Null when the CSAF source was removed. */
  sourceName?: string | null;
  checkedAt?: string | null;
  errorKind?: string | null;
  items?: number | null;
}

export interface ServiceCsafSourceOption {
  id: string;
  name: string;
  publisher?: string | null;
  presetId?: string | null;
  documents: number;
}

export interface ServiceCsafCheckResult {
  ok: boolean;
  error?: string | null;
  documents: number;
  matching: number;
  products: string[];
  latestTitle?: string | null;
}

export interface ServiceFeedState {
  url: string;
  category?: string | null;
  checkedAt?: string | null;
  errorKind?: string | null;
  error?: string | null;
  items?: number | null;
}

export interface ServiceComponentState {
  name: string;
  status: string;
}

export interface ServiceEvent {
  id: string;
  serviceId: string;
  serviceName?: string | null;
  kind: ServiceEventKind;
  title: string;
  url?: string | null;
  status?: string | null;
  impact?: string | null;
  severity?: string | null;
  components: string[];
  cveIds: string[];
  origin?: string | null;
  startedAt?: string | null;
  updatedAt?: string | null;
  resolvedAt?: string | null;
  latestUpdate: string;
  resolved: boolean;
  open: boolean;
  upcoming: boolean;
  affectsFollowed: boolean;
  firstSeenAt?: string | null;
}

export interface FollowedService {
  id: string;
  name: string;
  catalogId?: string | null;
  vendor?: string | null;
  statusUrl?: string | null;
  statusAdapter?: ServiceStatusAdapter | null;
  components: string[];
  securityFeeds: ServiceSecurityFeed[];
  csafSources: ServiceCsafState[];
  terms: string[];
  owner?: string | null;
  notes?: string | null;
  critical: boolean;
  state: ServiceState;
  pageName?: string | null;
  statusCheckedAt?: string | null;
  statusErrorKind?: string | null;
  statusError?: string | null;
  feeds: ServiceFeedState[];
  openEvents: ServiceEvent[];
  upcomingEvents: ServiceEvent[];
  lastSecurity?: ServiceEvent | null;
  security30d: number;
  mentions30d: number;
  /** The page's components as last read; only from GET /inventory/services/{id}. */
  pageComponents?: ServiceComponentState[] | null;
  createdAt?: string | null;
  updatedAt?: string | null;
}

export interface FollowedServiceListResponse {
  items: FollowedService[];
  watchEnabled: boolean;
}

export interface ServiceCatalogEntry {
  id: string;
  name: string;
  vendor?: string | null;
  status?: { url: string; adapter: ServiceStatusAdapter } | null;
  securityFeeds: ServiceSecurityFeed[];
  terms: string[];
  /** CSAF products to read when the named provider preset is configured as a source. */
  csaf?: { preset: string; products: string[] } | null;
  note?: string | null;
}

export interface ServiceDetectResult {
  ok: boolean;
  kind: "status" | "security";
  errorKind?: string | null;
  error?: string | null;
  adapter?: ServiceStatusAdapter | null;
  url?: string | null;
  provider?: string | null;
  pageName?: string | null;
  components: ServiceComponentState[];
  openIncidents: number;
  items: number;
  matchingItems: number;
  categories: string[];
  latestTitle?: string | null;
}

export interface ServiceEventListResponse {
  items: ServiceEvent[];
  total: number;
}
