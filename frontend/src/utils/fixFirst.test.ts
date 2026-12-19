import { describe, expect, it } from "vitest";

import type { RemediationItem } from "../api/remediation";
import { daysLeft, dueLabel, fixFirstCsv, whereHref, whereLabel } from "./fixFirst";

const en = (english: string) => english;
const NOW = Date.parse("2026-12-19T12:00:00Z");

const item = (over: Partial<RemediationItem> = {}): RemediationItem => ({
  id: "a", source: "scan", whereId: "https://github.com/acme/api", whereName: "api", group: null,
  vulnId: "CVE-2026-1", package: "lodash", version: "4.17.20", severity: "high", cvss: 7.5, epss: null,
  kev: false, kevDate: null, internet: false, title: "=cmd", fixVersion: "4.17.21", detail: null, ruleName: null,
  tier: "high", state: "open", firstSeenAt: "2026-12-01T00:00:00Z", dueAt: "2026-12-31T00:00:00Z", resolvedAt: null,
  ...over,
});

describe("fix first", () => {
  it("counts days to the deadline", () => {
    expect(daysLeft("2026-12-21T13:00:00Z", NOW)).toBe(2);
    expect(daysLeft("2026-12-19T13:00:00Z", NOW)).toBe(0);
    expect(daysLeft("2026-12-18T11:00:00Z", NOW)).toBe(-2);
    expect(dueLabel(item({ dueAt: "2026-12-16T12:00:00Z", state: "overdue" }), en, NOW)).toBe("3 d overdue");
    expect(dueLabel(item({ dueAt: "2026-12-19T20:00:00Z" }), en, NOW)).toBe("Due today");
    expect(dueLabel(item({ state: "resolved" }), en, NOW)).toBe("Fixed");
  });

  it("links scan targets and inventory items", () => {
    expect(whereHref(item())).toBe("/scans/targets/https%3A%2F%2Fgithub.com%2Facme%2Fapi");
    expect(whereHref(item({ source: "inventory" }))).toBe("/inventory");
    expect(whereLabel(item({ source: "inventory", whereName: "nginx" }), en)).toBe("Inventory: nginx");
  });

  it("exports CSV with a BOM and defused formulas", () => {
    const csv = fixFirstCsv([item()]);
    expect(csv.startsWith("\uFEFFvulnerability,tier,state")).toBe(true);
    expect(csv).toContain("'=cmd");
    expect(csv.split("\r\n")).toHaveLength(3);
  });
});
