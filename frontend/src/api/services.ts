import { api } from "./client";
import type {
  FollowedService,
  FollowedServiceListResponse,
  ServiceCatalogEntry,
  ServiceDetectResult,
  ServiceEventKind,
  ServiceEventListResponse,
  ServiceSecurityFeed,
  ServiceStatusAdapter,
} from "../types";

/** What the follow / edit dialog sends; on update, fields left out stay. */
export interface FollowedServiceInput {
  name?: string;
  catalogId?: string | null;
  vendor?: string | null;
  statusUrl?: string | null;
  statusAdapter?: ServiceStatusAdapter | null;
  components?: string[];
  securityFeeds?: ServiceSecurityFeed[];
  terms?: string[];
  owner?: string | null;
  notes?: string | null;
  critical?: boolean;
}

const BASE = "/v1/inventory/services";

export const fetchFollowedServices = async (): Promise<FollowedServiceListResponse> =>
  (await api.get<FollowedServiceListResponse>(BASE)).data;

export const fetchFollowedService = async (id: string): Promise<FollowedService> =>
  (await api.get<FollowedService>(`${BASE}/${encodeURIComponent(id)}`)).data;

export const fetchServiceCatalog = async (): Promise<ServiceCatalogEntry[]> =>
  (await api.get<{ items: ServiceCatalogEntry[] }>(`${BASE}/catalog`)).data.items;

export const detectServiceSource = async (
  url: string,
  kind: "status" | "security",
  category?: string | null,
): Promise<ServiceDetectResult> =>
  (await api.post<ServiceDetectResult>(`${BASE}/detect`, { url, kind, category: category || null }, { timeout: 60_000 }))
    .data;

export const followService = async (input: FollowedServiceInput & { name: string }): Promise<FollowedService> =>
  (await api.post<FollowedService>(BASE, input, { timeout: 60_000 })).data;

export const updateFollowedService = async (id: string, input: FollowedServiceInput): Promise<FollowedService> =>
  (await api.put<FollowedService>(`${BASE}/${encodeURIComponent(id)}`, input, { timeout: 60_000 })).data;

export const unfollowService = async (id: string): Promise<void> => {
  await api.delete(`${BASE}/${encodeURIComponent(id)}`);
};

export const checkFollowedService = async (id: string): Promise<FollowedService> =>
  (await api.post<FollowedService>(`${BASE}/${encodeURIComponent(id)}/check`, undefined, { timeout: 60_000 })).data;

export const fetchServiceEvents = async (
  options: { days?: number; serviceId?: string; kinds?: ServiceEventKind[]; limit?: number } = {},
): Promise<ServiceEventListResponse> => {
  const params = new URLSearchParams();
  if (options.days) params.set("days", String(options.days));
  if (options.serviceId) params.set("serviceId", options.serviceId);
  for (const kind of options.kinds ?? []) params.append("kinds", kind);
  if (options.limit) params.set("limit", String(options.limit));
  return (await api.get<ServiceEventListResponse>(`${BASE}/events`, { params })).data;
};

export const fetchServiceHistory = async (id: string, days = 180): Promise<ServiceEventListResponse> =>
  (await api.get<ServiceEventListResponse>(`${BASE}/${encodeURIComponent(id)}/events`, { params: { days } })).data;
