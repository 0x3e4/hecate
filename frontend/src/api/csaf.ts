import { api } from "./client";

export interface CsafRunResult {
  listed: number;
  new: number;
  updated: number;
  unchanged: number;
  skipped: number;
  failed: number;
  pending: number;
}

export interface CsafSource {
  id: string;
  name: string;
  /** Credentials never appear here: a source URL may not carry any. */
  url: string;
  enabled: boolean;
  allowGreen: boolean;
  publisher: string | null;
  documents: number;
  lastRunAt: string | null;
  lastStatus: "ok" | "error" | null;
  lastErrorKind: string | null;
  lastError: string | null;
  lastResult: CsafRunResult | null;
  createdAt: string | null;
}

export interface CsafSourceList {
  items: CsafSource[];
  enabled: boolean;
  initialDays: number;
}

export type CsafPresetGroup = "coordinator" | "software" | "industrial";

export interface CsafPreset {
  id: string;
  name: string;
  url: string;
  group: CsafPresetGroup;
  note: string | null;
}

export interface CsafPullResponse {
  ok: boolean;
  errorKind: string | null;
  error: string | null;
  result: CsafRunResult | null;
  source: CsafSource | null;
}

export interface CsafSourceInput {
  name?: string;
  url?: string;
  enabled?: boolean;
  allowGreen?: boolean;
}

export interface CsafInventoryMatch {
  itemId: string;
  name: string;
  version: string;
}

export interface CsafStatement {
  status: "affected" | "fixed" | "not_affected" | "under_investigation" | string;
  vendor: string;
  product: string;
  version: string;
  range: string;
  fix: string;
  severity: string | null;
  score: number | null;
  inventory: CsafInventoryMatch[];
}

export interface CsafDocumentStatements {
  docId: string;
  trackingId: string;
  title: string;
  publisher: string;
  source: string;
  url: string | null;
  currentRelease: string | null;
  statements: CsafStatement[];
  more: number;
}

export interface CsafVulnerability {
  vulnId: string;
  documents: CsafDocumentStatements[];
}

export interface CsafAdvisoryRef {
  publisher: string;
  title: string;
  trackingId: string;
  url: string | null;
  product: string;
  fix: string;
}

const base = "/v1/csaf/sources";

export const fetchCsafSources = async (): Promise<CsafSourceList> => (await api.get<CsafSourceList>(base)).data;

export const fetchCsafPresets = async (): Promise<CsafPreset[]> => (await api.get<CsafPreset[]>(`${base}/presets`)).data;

export const createCsafSource = async (payload: Required<Pick<CsafSourceInput, "name" | "url">> & CsafSourceInput): Promise<CsafSource> =>
  (await api.post<CsafSource>(base, payload)).data;

export const updateCsafSource = async (id: string, payload: CsafSourceInput): Promise<CsafSource> =>
  (await api.put<CsafSource>(`${base}/${encodeURIComponent(id)}`, payload)).data;

export const deleteCsafSource = async (id: string): Promise<void> => {
  await api.delete(`${base}/${encodeURIComponent(id)}`);
};

export const pullCsafSource = async (id: string): Promise<CsafPullResponse> =>
  (await api.post<CsafPullResponse>(`${base}/${encodeURIComponent(id)}/pull`, undefined, { timeout: 600_000 })).data;

export const fetchCsafStatements = async (vulnId: string): Promise<CsafVulnerability> =>
  (await api.get<CsafVulnerability>(`/v1/csaf/vulnerabilities/${encodeURIComponent(vulnId)}`)).data;
