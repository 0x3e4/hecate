import { api } from "./client";
import type {
  ScanTargetGroupListResponse,
  ScanTargetListResponse,
  ScanTarget,
  ScanListResponse,
  Scan,
  ScanFindingListResponse,
  SbomComponentListResponse,
  ConsolidatedAlertListResponse,
  ConsolidatedFindingListResponse,
  ConsolidatedSbomListResponse,
  ScanLayerAnalysis,
  ScanHistoryResponse,
  TargetSbomDiff,
  ScanComparisonResponse,
  ScannerStats,
  SubmitScanRequest,
  SubmitScanResponse,
  ScanReleaseEntry,
  VexExportFormat,
} from "../types";

export const fetchScanTargets = async (params?: {
  type?: string;
  group?: string;
  limit?: number;
  offset?: number;
  /** false leaves out the targets inventory systems hold (hosts and nodes pushing SBOMs). */
  systems?: boolean;
  /** true lists retired targets too. */
  retired?: boolean;
}): Promise<ScanTargetListResponse> => {
  const response = await api.get<ScanTargetListResponse>("/v1/scans/targets", { params });
  return response.data;
};

/** Largest page the targets endpoint serves. */
export const SCAN_TARGETS_PAGE_SIZE = 200;
/** Safety stop: never more than this many pages for one list. */
const SCAN_TARGETS_MAX_PAGES = 100;

/**
 * Every target, page by page. The Targets tab groups and searches on the client,
 * so one page is not enough: with hundreds of SBOM imports most targets were
 * missing from the tab.
 */
export const fetchAllScanTargets = async (
  params?: Omit<NonNullable<Parameters<typeof fetchScanTargets>[0]>, "limit" | "offset">,
): Promise<ScanTargetListResponse> => {
  const first = await fetchScanTargets({ ...params, limit: SCAN_TARGETS_PAGE_SIZE, offset: 0 });
  const items = [...first.items];
  for (let page = 1; page < SCAN_TARGETS_MAX_PAGES && items.length < first.total; page++) {
    const next = await fetchScanTargets({ ...params, limit: SCAN_TARGETS_PAGE_SIZE, offset: page * SCAN_TARGETS_PAGE_SIZE });
    if (next.items.length === 0) break;
    items.push(...next.items);
  }
  return { ...first, items };
};

export const fetchScanTargetGroups = async (): Promise<ScanTargetGroupListResponse> => {
  const response = await api.get<ScanTargetGroupListResponse>("/v1/scans/targets/groups");
  return response.data;
};

export const fetchScanTarget = async (targetId: string): Promise<ScanTarget> => {
  const response = await api.get<ScanTarget>(`/v1/scans/targets/${encodeURIComponent(targetId)}`);
  return response.data;
};

// Force an out-of-band scanner /check probe and return the refreshed target.
// Used by the Scanner-tab diagnostics table to let users re-run the probe on
// demand without waiting for the next 30-min auto-scan cron. Does NOT submit
// a scan even when the verdict is "changed".
export const triggerTargetCheck = async (targetId: string): Promise<ScanTarget> => {
  const response = await api.post<ScanTarget>(
    `/v1/scans/targets/${encodeURIComponent(targetId)}/check`,
  );
  return response.data;
};

export const setTargetVexSources = async (targetId: string, urls: string[]): Promise<ScanTarget> => {
  const response = await api.put<ScanTarget>(
    `/v1/scans/targets/${encodeURIComponent(targetId)}/vex-sources`,
    { urls },
  );
  return response.data;
};

export const applyTargetVexSources = async (targetId: string): Promise<ScanTarget> => {
  const response = await api.post<ScanTarget>(
    `/v1/scans/targets/${encodeURIComponent(targetId)}/vex-sources/apply`,
  );
  return response.data;
};

export const fetchScans = async (params?: {
  targetId?: string;
  status?: string;
  limit?: number;
  offset?: number;
}): Promise<ScanListResponse> => {
  const response = await api.get<ScanListResponse>("/v1/scans", { params });
  return response.data;
};

export const fetchScan = async (scanId: string): Promise<Scan> => {
  const response = await api.get<Scan>(`/v1/scans/${scanId}`);
  return response.data;
};

export const fetchScanFindings = async (
  scanId: string,
  params?: { severity?: string; limit?: number; offset?: number; includeDismissed?: boolean }
): Promise<ScanFindingListResponse> => {
  const response = await api.get<ScanFindingListResponse>(`/v1/scans/${scanId}/findings`, { params });
  return response.data;
};

export const fetchScanSbom = async (
  scanId: string,
  params?: { search?: string; limit?: number; offset?: number }
): Promise<SbomComponentListResponse> => {
  const response = await api.get<SbomComponentListResponse>(`/v1/scans/${scanId}/sbom`, { params });
  return response.data;
};

export const fetchGlobalFindings = async (params?: {
  search?: string;
  severity?: string;
  targetId?: string;
  sortBy?: string;
  sortOrder?: string;
  limit?: number;
  offset?: number;
}): Promise<ConsolidatedFindingListResponse> => {
  const response = await api.get<ConsolidatedFindingListResponse>("/v1/scans/findings", { params });
  return response.data;
};

export const fetchGlobalSbom = async (params?: {
  search?: string;
  type?: string;
  targetId?: string;
  limit?: number;
  offset?: number;
}): Promise<ConsolidatedSbomListResponse> => {
  const response = await api.get<ConsolidatedSbomListResponse>("/v1/scans/sbom", { params });
  return response.data;
};

export const fetchGlobalAlerts = async (params?: {
  search?: string;
  severity?: string;
  category?: string;
  targetId?: string;
  sortBy?: string;
  sortOrder?: string;
  limit?: number;
  offset?: number;
}): Promise<ConsolidatedAlertListResponse> => {
  const response = await api.get<ConsolidatedAlertListResponse>("/v1/scans/alerts", { params });
  return response.data;
};

export const fetchBadgeCounts = async (): Promise<{ findings: number; sbom: number; licenses: number; alerts: number }> => {
  const response = await api.get<{ findings: number; sbom: number; licenses: number; alerts: number }>("/v1/scans/badge-counts");
  return response.data;
};

export type SbomFacet = { name: string; count: number };
export type SbomFacets = { ecosystems: SbomFacet[]; licenses: SbomFacet[]; types: SbomFacet[] };

export const fetchSbomFacets = async (targetId?: string): Promise<SbomFacets> => {
  const response = await api.get<SbomFacets>("/v1/scans/sbom/facets", {
    params: targetId ? { targetId } : undefined,
  });
  return response.data;
};

export const submitManualScan = async (
  request: SubmitScanRequest,
  targetId?: string
): Promise<SubmitScanResponse> => {
  // targetId lets the write gate attach this existing target's password on a
  // rescan; omit for brand-new targets (admin-gated creation).
  const response = await api.post<SubmitScanResponse>("/v1/scans/manual", request, {
    meta: { targetId },
  });
  return response.data;
};

export const submitManualSourceArchiveScan = async (params: {
  archive: File;
  scanners?: string[];
  targetName?: string;
}): Promise<SubmitScanResponse> => {
  // Multipart, not base64 in JSON: base64 makes the request a third larger,
  // and a proxy in front (Cloudflare: 100 MB) limits the request, not the file.
  const formData = new FormData();
  formData.append("file", params.archive);
  const query = new URLSearchParams();
  const targetName = params.targetName?.trim();
  if (targetName) query.set("targetName", targetName);
  if (params.scanners?.length) query.set("scanners", params.scanners.join(","));
  const response = await api.post<SubmitScanResponse>("/v1/scans/upload", formData, {
    params: query,
    headers: { "Content-Type": "multipart/form-data" },
    timeout: 300000,
  });
  return response.data;
};

export const fetchFindingsByCve = async (
  cveId: string,
  params?: { limit?: number; offset?: number }
): Promise<ScanFindingListResponse> => {
  const response = await api.get<ScanFindingListResponse>(`/v1/scans/findings/by-cve/${encodeURIComponent(cveId)}`, { params });
  return response.data;
};

export const deleteScanTarget = async (targetId: string): Promise<void> => {
  await api.delete(`/v1/scans/targets/${encodeURIComponent(targetId)}`);
};

export const deleteScan = async (scanId: string, targetId?: string): Promise<void> => {
  await api.delete(`/v1/scans/${encodeURIComponent(scanId)}`, { meta: { targetId } });
};

// Set (or replace) a per-target write password. Admin action.
export const setTargetWritePassword = async (
  targetId: string,
  password: string
): Promise<ScanTarget> => {
  const response = await api.put<ScanTarget>(
    `/v1/scans/targets/${encodeURIComponent(targetId)}/write-password`,
    { password }
  );
  return response.data;
};

// Clear a per-target write password. Admin action.
export const clearTargetWritePassword = async (targetId: string): Promise<ScanTarget> => {
  const response = await api.delete<ScanTarget>(
    `/v1/scans/targets/${encodeURIComponent(targetId)}/write-password`
  );
  return response.data;
};

export const updateScanTarget = async (
  targetId: string,
  data: {
    name?: string;
    autoScan?: boolean;
    scanners?: string[];
    group?: string | null;
    trufflehogVerification?: boolean | null;
    noExternalLookups?: boolean;
    kind?: string | null;
    exposure?: string | null;
    /** true retires the target, false brings it back. */
    retired?: boolean;
  }
): Promise<ScanTarget> => {
  const response = await api.patch<ScanTarget>(
    `/v1/scans/targets/${encodeURIComponent(targetId)}`,
    data
  );
  return response.data;
};

const extractFilename = (disposition?: string): string | undefined => {
  if (!disposition) return undefined;
  const match = /filename\*=UTF-8''([^;]+)|filename="?([^";]+)"?/i.exec(disposition);
  return match ? (decodeURIComponent(match[1] ?? match[2] ?? "").trim() || undefined) : undefined;
};

/**
 * SBOM download. `vulnerabilities` (CycloneDX only) adds the scan's findings
 * with severity, CVSS, CWEs, fix and VEX analysis: the file vulnerability
 * platforms such as DefectDojo import as a scan report.
 */
export const exportScanSbom = async (
  scanId: string,
  format: "cyclonedx-json" | "spdx-json",
  options: { vulnerabilities?: boolean } = {}
): Promise<{ data: Blob; filename?: string }> => {
  const response = await api.get<Blob>(`/v1/scans/${scanId}/sbom/export`, {
    params: options.vulnerabilities ? { format, vulnerabilities: true } : { format },
    responseType: "blob",
  });
  return {
    data: response.data,
    filename: extractFilename(response.headers["content-disposition"]),
  };
};

export const fetchScanLayers = async (scanId: string): Promise<ScanLayerAnalysis> => {
  const response = await api.get<ScanLayerAnalysis>(`/v1/scans/${scanId}/layers`);
  return response.data;
};

export const fetchTargetHistory = async (
  targetId: string,
  params?: { since?: string; limit?: number; offset?: number },
): Promise<ScanHistoryResponse> => {
  const response = await api.get<ScanHistoryResponse>(
    `/v1/scans/targets/${encodeURIComponent(targetId)}/history`,
    { params },
  );
  return response.data;
};

export const fetchTargetSbomDiff = async (targetId: string): Promise<TargetSbomDiff> => {
  const response = await api.get<TargetSbomDiff>(
    `/v1/scans/targets/${encodeURIComponent(targetId)}/sbom-diff`,
  );
  return response.data;
};

export const cancelScan = async (scanId: string, targetId?: string): Promise<void> => {
  await api.post(`/v1/scans/${encodeURIComponent(scanId)}/cancel`, undefined, {
    meta: { targetId },
  });
};

export const fetchScannerStats = async (): Promise<ScannerStats> => {
  const response = await api.get<ScannerStats>("/v1/scans/scanner/stats");
  return response.data;
};

export const compareScans = async (
  scanIdA: string,
  scanIdB: string
): Promise<ScanComparisonResponse> => {
  const response = await api.get<ScanComparisonResponse>("/v1/scans/compare", {
    params: { scanA: scanIdA, scanB: scanIdB },
  });
  return response.data;
};

export const updateFindingVex = async (
  findingId: string,
  payload: {
    vexStatus: string | null;
    vexJustification?: string;
    vexDetail?: string;
    vexResponse?: string[];
    /** Re-review date, YYYY-MM-DD. */
    vexReviewDue?: string;
  },
  targetId?: string
): Promise<{ success: boolean; findingId: string }> => {
  const response = await api.put(`/v1/scans/vex/findings/${findingId}`, payload, {
    meta: { targetId },
  });
  return response.data;
};

export const bulkUpdateVex = async (payload: {
  targetId: string;
  vulnerabilityId: string;
  vexStatus: string;
  vexJustification?: string;
}): Promise<{ updated: number }> => {
  const response = await api.post("/v1/scans/vex/bulk-update", payload, {
    meta: { targetId: payload.targetId },
  });
  return response.data;
};

export const bulkUpdateVexByIds = async (
  payload: {
    findingIds: string[];
    vexStatus: string;
    vexJustification?: string;
    vexDetail?: string;
    /** Re-review date, YYYY-MM-DD. */
    vexReviewDue?: string;
  },
  targetId?: string
): Promise<{ updated: number }> => {
  const response = await api.post("/v1/scans/vex/bulk-update-by-ids", payload, {
    meta: { targetId },
  });
  return response.data;
};

export const dismissFindings = async (
  payload: {
    findingIds: string[];
    dismissed: boolean;
    reason?: string;
  },
  targetId?: string
): Promise<{ updated: number }> => {
  const response = await api.post("/v1/scans/findings/dismiss", payload, {
    meta: { targetId },
  });
  return response.data;
};

export const exportVex = async (
  scanId: string,
  format: VexExportFormat = "cyclonedx",
): Promise<{ data: Blob; filename?: string }> => {
  const response = await api.get<Blob>(`/v1/scans/${scanId}/vex/export`, {
    params: { format },
    responseType: "blob",
  });
  return {
    data: response.data,
    filename: extractFilename(response.headers["content-disposition"]),
  };
};

/** ZIP with SBOM (CycloneDX + SPDX), VEX in three formats, findings summary and manifest. */
export const downloadEvidenceBundle = async (
  scanId: string,
): Promise<{ data: Blob; filename?: string }> => {
  const response = await api.get<Blob>(`/v1/scans/${encodeURIComponent(scanId)}/evidence-bundle`, {
    responseType: "blob",
  });
  return {
    data: response.data,
    filename: extractFilename(response.headers["content-disposition"]),
  };
};

export const markScanRelease = async (
  scanId: string,
  payload: { label: string; note?: string | null },
  targetId?: string,
): Promise<Scan> => {
  const response = await api.put<Scan>(`/v1/scans/${encodeURIComponent(scanId)}/release`, payload, {
    meta: { targetId },
  });
  return response.data;
};

export const clearScanRelease = async (scanId: string, targetId?: string): Promise<Scan> => {
  const response = await api.delete<Scan>(`/v1/scans/${encodeURIComponent(scanId)}/release`, {
    meta: { targetId },
  });
  return response.data;
};

export const fetchTargetReleases = async (targetId: string): Promise<ScanReleaseEntry[]> => {
  const response = await api.get<{ items: ScanReleaseEntry[] }>(
    `/v1/scans/targets/${encodeURIComponent(targetId)}/releases`,
  );
  return response.data.items;
};

export const importVex = async (payload: {
  vexDocument: Record<string, unknown>;
  targetId: string;
  format?: string;
}): Promise<{ applied: number; skipped: number; notFound: number; format?: "cyclonedx" | "openvex" | null }> => {
  const response = await api.post("/v1/scans/vex/import", payload);
  return response.data;
};

export const importSbom = async (payload: {
  sbom: Record<string, unknown>;
  format?: string;
  targetName?: string;
  targetId?: string;
  check?: boolean;
}): Promise<SubmitScanResponse> => {
  const response = await api.post<SubmitScanResponse>("/v1/scans/import-sbom", payload);
  return response.data;
};

export const triggerScanAiAnalysis = async (
  scanId: string,
  payload: { provider: string; language?: string; additionalContext?: string },
  password?: string,
): Promise<{ status: string; scanId: string; runId?: string | null }> => {
  // runId: every SSE event of this run (ai_scan_analysis_{scanId}) carries it in metadata
  const response = await api.post<{ status: string; scanId: string; runId?: string | null }>(
    `/v1/scans/${encodeURIComponent(scanId)}/ai-analysis`,
    payload,
    password ? { headers: { "X-AI-Analysis-Password": password } } : undefined,
  );
  return response.data;
};

export const fetchScanAttackChain = async (
  scanId: string,
  options?: { language?: string },
): Promise<import("../types").ScanAttackChainResponse> => {
  const params = new URLSearchParams();
  if (options?.language) params.set("language", options.language);
  const response = await api.get<import("../types").ScanAttackChainResponse>(
    `/v1/scans/${encodeURIComponent(scanId)}/attack-chain`,
    { params: params.toString() ? params : undefined },
  );
  return response.data;
};

export const triggerScanAttackChainNarrative = async (
  scanId: string,
  payload: { provider: string; language?: string; additionalContext?: string; triggeredBy?: string },
  password?: string,
): Promise<{ status: string; scanId: string; runId?: string | null }> => {
  // runId: every SSE event of this run (scan_attack_chain_{scanId}) carries it in metadata
  const response = await api.post<{ status: string; scanId: string; runId?: string | null }>(
    `/v1/scans/${encodeURIComponent(scanId)}/attack-chain`,
    payload,
    password ? { headers: { "X-AI-Analysis-Password": password } } : undefined,
  );
  return response.data;
};

export interface ScanAiAnalysisHistoryItem {
  type: "scan";
  scan_id: string;
  target_id?: string | null;
  target_name?: string | null;
  commit_sha?: string | null;
  image_ref?: string | null;
  provider?: string;
  /** The model the provider was configured with (newer analyses only). */
  model?: string | null;
  language?: string;
  summary: string;
  timestamp?: string;
  triggeredBy?: string | null;
  tokenUsage?: { inputTokens: number; outputTokens: number } | null;
  analysisCount?: number;
}

export const listScanAiAnalyses = async (params: { limit?: number; offset?: number } = {}): Promise<{
  items: ScanAiAnalysisHistoryItem[];
  total: number;
  limit: number;
  offset: number;
}> => {
  const response = await api.get<{
    items: ScanAiAnalysisHistoryItem[];
    total: number;
    limit: number;
    offset: number;
  }>("/v1/scans/ai-analyses", { params });
  return response.data;
};

export const importSbomFile = async (
  file: File,
  targetName?: string,
  format?: string,
  check = false,
): Promise<SubmitScanResponse> => {
  const formData = new FormData();
  formData.append("file", file);
  const params: Record<string, string> = {};
  if (targetName) params.targetName = targetName;
  if (format) params.format = format;
  if (check) params.check = "true";
  const response = await api.post<SubmitScanResponse>(
    "/v1/scans/import-sbom/upload",
    formData,
    { params, headers: { "Content-Type": "multipart/form-data" } },
  );
  return response.data;
};

export interface ScanCoverage {
  /** CVE/GHSA id → most-recent scanId that found it (from scan findings). */
  cveScan: Record<string, string>;
  /** scanId → its target's display name (for the chip label + link). */
  scanTargets: Record<string, string>;
}

/** Compact maps for the dashboard / advisories SCA cross-reference. SBOM hits are not
 *  in here: they are version-checked per CVE and arrive as `sbomScanId` on the CVE rows. */
export const fetchScanCoverage = async (): Promise<ScanCoverage> => {
  const response = await api.get<ScanCoverage>("/v1/scans/coverage");
  return response.data;
};
