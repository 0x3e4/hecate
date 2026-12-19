import { api } from "./client";

export type RemediationTier = "kev" | "critical" | "high" | "medium" | "low";
export type RemediationState = "overdue" | "due_soon" | "open" | "resolved";
export type RemediationFilterState = "open" | "overdue" | "due_soon" | "resolved";

export interface RemediationItem {
  id: string;
  source: "scan" | "inventory";
  whereId: string;
  whereName: string;
  group: string | null;
  vulnId: string;
  package: string;
  version: string;
  severity: string | null;
  cvss: number | null;
  epss: number | null;
  kev: boolean;
  kevDate: string | null;
  internet: boolean;
  title: string | null;
  fixVersion: string | null;
  detail: string | null;
  tier: RemediationTier;
  state: RemediationState;
  firstSeenAt: string;
  dueAt: string;
  resolvedAt: string | null;
}

export interface RemediationStats {
  open: number;
  overdue: number;
  dueSoon: number;
  resolved30d: number;
}

export interface RemediationList {
  total: number;
  items: RemediationItem[];
  stats: RemediationStats;
  lastSyncAt: string | null;
}

export type RemediationPolicy = Record<RemediationTier, number>;

export interface RemediationQuery {
  state?: RemediationFilterState;
  source?: "scan" | "inventory";
  tier?: RemediationTier;
  search?: string;
  limit?: number;
  offset?: number;
}

export const fetchRemediation = async (query: RemediationQuery, signal?: AbortSignal): Promise<RemediationList> => {
  const params = Object.fromEntries(Object.entries(query).filter(([, v]) => v !== undefined && v !== ""));
  return (await api.get<RemediationList>("/v1/remediation", { params, signal })).data;
};

export const fetchRemediationPolicy = async (): Promise<RemediationPolicy> =>
  (await api.get<RemediationPolicy>("/v1/remediation/policy")).data;

export const updateRemediationPolicy = async (policy: RemediationPolicy): Promise<RemediationPolicy> =>
  (await api.put<RemediationPolicy>("/v1/remediation/policy", policy)).data;

export const refreshRemediation = async (): Promise<{ open: number; written: number; resolved: number; seconds: number }> =>
  (await api.post("/v1/remediation/refresh", undefined, { timeout: 300_000 })).data;
