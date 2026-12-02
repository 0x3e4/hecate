import { describe, expect, it } from "vitest";

import type { InventorySystem } from "../types";
import {
  matchesSystemFilters,
  parseGroups,
  reportAgeDays,
  reportAgeLabel,
  sortSystems,
  systemGroupRollup,
  systemStats,
  worstSystemSeverity,
} from "./inventorySystems";

const t = (en: string) => en;

const system = (overrides: Partial<InventorySystem>): InventorySystem => ({
  id: overrides.name ?? "x",
  name: "x",
  groups: [],
  source: "manual",
  reportStatus: "reporting",
  products: [],
  createdAt: "2026-11-01T00:00:00Z",
  updatedAt: "2026-11-01T00:00:00Z",
  ...overrides,
});

describe("report age", () => {
  const now = new Date(2026, 10, 26, 9, 0);
  it("counts calendar days", () => {
    expect(reportAgeDays(null, now)).toBeNull();
    expect(reportAgeDays(new Date(2026, 10, 26, 1, 0).toISOString(), now)).toBe(0);
    expect(reportAgeDays(new Date(2026, 10, 25, 23, 0).toISOString(), now)).toBe(1);
    expect(reportAgeDays(new Date(2026, 10, 20, 12, 0).toISOString(), now)).toBe(6);
    expect(reportAgeDays("junk", now)).toBeNull();
  });
  it("reads as words", () => {
    expect(reportAgeLabel(null, t, now)).toBe("never");
    expect(reportAgeLabel(new Date(2026, 10, 26, 8, 0).toISOString(), t, now)).toBe("today");
    expect(reportAgeLabel(new Date(2026, 10, 25, 8, 0).toISOString(), t, now)).toBe("yesterday");
    expect(reportAgeLabel(new Date(2026, 10, 21, 8, 0).toISOString(), t, now)).toBe("5 days ago");
  });
});

describe("systems list", () => {
  const systems = [
    system({ name: "web-10", exposure: "internet", latestSummary: { critical: 0, high: 2, medium: 0, low: 0, negligible: 0, unknown: 0, total: 2 } }),
    system({ name: "web-9", exposure: "internet", latestSummary: { critical: 1, high: 0, medium: 0, low: 0, negligible: 0, unknown: 0, total: 1 } }),
    system({ name: "db-01", reportStatus: "never", kind: "host", groups: ["DMZ"] }),
    system({ name: "node-1", reportStatus: "stale", kind: "kubernetes-node", products: [{ id: "p", name: "nginx", version: "1.24" }] }),
    system({ name: "app-2" }),
  ];

  it("counts", () => {
    expect(systemStats(systems)).toEqual({ total: 5, reporting: 3, stale: 1, never: 1, internet: 2, retired: 0 });
  });

  it("keeps retired systems out of the counts and the list unless asked", () => {
    const gone = system({ name: "old-1", reportStatus: "stale", retiredAt: "2026-11-20T00:00:00Z", listSources: [] });
    const all = [...systems, gone];
    expect(systemStats(all)).toEqual({ total: 5, reporting: 3, stale: 1, never: 1, internet: 2, retired: 1 });
    const base = { query: "", status: "" as const, kind: "" };
    expect(all.filter((s) => matchesSystemFilters(s, base)).map((s) => s.name)).not.toContain("old-1");
    const shown = sortSystems(all.filter((s) => matchesSystemFilters(s, { ...base, showRetired: true })));
    expect(shown[shown.length - 1].name).toBe("old-1");
  });

  it("finds a system by the list that names it", () => {
    const listed = system({ name: "web-7", listSources: ["ansible-prod"] });
    expect(matchesSystemFilters(listed, { query: "ansible", status: "", kind: "" })).toBe(true);
  });

  it("puts gaps, then exposure, then findings first", () => {
    expect(sortSystems(systems).map((s) => s.name)).toEqual(["node-1", "db-01", "web-9", "web-10", "app-2"]);
  });

  it("filters by status, kind and text over groups and products", () => {
    const base = { query: "", status: "" as const, kind: "" };
    expect(systems.filter((s) => matchesSystemFilters(s, { ...base, status: "never" })).map((s) => s.name)).toEqual(["db-01"]);
    expect(systems.filter((s) => matchesSystemFilters(s, { ...base, kind: "kubernetes-node" })).map((s) => s.name)).toEqual(["node-1"]);
    expect(systems.filter((s) => matchesSystemFilters(s, { ...base, query: "dmz" })).map((s) => s.name)).toEqual(["db-01"]);
    expect(systems.filter((s) => matchesSystemFilters(s, { ...base, query: "NGINX" })).map((s) => s.name)).toEqual(["node-1"]);
  });

  it("parses groups", () => {
    expect(parseGroups("dmz, web,  ,DMZ")).toEqual(["dmz", "web"]);
    expect(parseGroups("")).toEqual([]);
  });
});

describe("group roll-up", () => {
  const summary = (critical: number, high: number, medium: number, low: number) => ({
    critical, high, medium, low, negligible: 0, unknown: 0, total: critical + high + medium + low,
  });

  it("takes the worst severity, sums the findings and counts systems that stopped reporting", () => {
    const systems = [
      system({ name: "a", latestSummary: summary(0, 2, 3, 0) }),
      system({ name: "b", latestSummary: summary(1, 0, 0, 4), reportStatus: "stale" }),
      system({ name: "c", reportStatus: "never" }),
      system({ name: "d", reportStatus: "never", retiredAt: "2026-11-20T00:00:00Z" }),
    ];
    expect(systemGroupRollup(systems)).toEqual({ count: 4, notReporting: 2, worst: "critical", findings: 10 });
  });

  it("has no worst severity when nothing was found", () => {
    expect(worstSystemSeverity(system({}))).toBeNull();
    expect(worstSystemSeverity(system({ latestSummary: summary(0, 0, 0, 0) }))).toBeNull();
    expect(systemGroupRollup([system({})])).toEqual({ count: 1, notReporting: 0, worst: null, findings: 0 });
  });
});

