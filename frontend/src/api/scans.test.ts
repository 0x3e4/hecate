import { afterEach, describe, expect, it, vi } from "vitest";

import { api } from "./client";
import { fetchAllScanTargets, SCAN_TARGETS_PAGE_SIZE } from "./scans";

const targets = (from: number, count: number) =>
  Array.from({ length: count }, (_, i) => ({ id: `t${from + i}` }));

const serve = (total: number) =>
  vi.spyOn(api, "get").mockImplementation(async (_url, config) => {
    const { limit, offset } = (config?.params ?? {}) as { limit: number; offset: number };
    return { data: { total, items: targets(offset, Math.max(0, Math.min(limit, total - offset))) } };
  });

afterEach(() => vi.restoreAllMocks());

describe("fetchAllScanTargets", () => {
  it("reads every page", async () => {
    const get = serve(2 * SCAN_TARGETS_PAGE_SIZE + 51);
    const result = await fetchAllScanTargets();
    expect(result.items).toHaveLength(2 * SCAN_TARGETS_PAGE_SIZE + 51);
    expect(result.total).toBe(2 * SCAN_TARGETS_PAGE_SIZE + 51);
    expect(new Set(result.items.map(t => t.id)).size).toBe(result.items.length);
    expect(get).toHaveBeenCalledTimes(3);
  });

  it("asks once when one page holds everything", async () => {
    const get = serve(12);
    expect((await fetchAllScanTargets()).items).toHaveLength(12);
    expect(get).toHaveBeenCalledTimes(1);
  });

  it("stops at an empty page even if the total says more", async () => {
    vi.spyOn(api, "get").mockImplementation(async (_url, config) => {
      const { offset } = (config?.params ?? {}) as { offset: number };
      return { data: { total: 1000, items: offset === 0 ? targets(0, SCAN_TARGETS_PAGE_SIZE) : [] } };
    });
    expect((await fetchAllScanTargets()).items).toHaveLength(SCAN_TARGETS_PAGE_SIZE);
  });

  it("passes the filters on every page", async () => {
    const get = serve(SCAN_TARGETS_PAGE_SIZE + 1);
    await fetchAllScanTargets({ type: "sbom-import" });
    for (const call of get.mock.calls) expect(call[1]?.params).toMatchObject({ type: "sbom-import" });
  });
});
