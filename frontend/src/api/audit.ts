import { api } from "./client";
import { IngestionLogResponse } from "../types";

export interface FetchAuditParams {
  job?: string;
  status?: string;
  limit?: number;
  offset?: number;
  /** started: newest first (default); actor / -actor: by who did it, A to Z / Z to A. */
  sort?: AuditSort;
}

export type AuditSort = "started" | "actor" | "-actor";

export const fetchIngestionLogs = async (params: FetchAuditParams = {}): Promise<IngestionLogResponse> => {
  const response = await api.get<IngestionLogResponse>("/v1/audit/ingestion", { params });
  return response.data;
};
