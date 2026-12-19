import type { RemediationItem, RemediationTier } from "../api/remediation";
import type { TranslateFn } from "../i18n/context";
import { csvCell } from "./findingsExport";

const DAY = 86_400_000;

export const TIERS: RemediationTier[] = ["kev", "critical", "high", "medium", "low"];

export const tierLabel = (tier: RemediationTier, t: TranslateFn): string =>
  tier === "kev"
    ? t("Exploited", "Ausgenutzt")
    : tier === "critical"
      ? t("Critical", "Kritisch")
      : tier === "high"
        ? t("High", "Hoch")
        : tier === "medium"
          ? t("Medium", "Mittel")
          : t("Low", "Niedrig");

/** Whole days between now and the deadline; negative = overdue. */
export const daysLeft = (dueAt: string, now: number = Date.now()): number => {
  const diff = new Date(dueAt).getTime() - now;
  return diff >= 0 ? Math.floor(diff / DAY) : -Math.ceil(-diff / DAY);
};

export const dueLabel = (item: Pick<RemediationItem, "dueAt" | "state">, t: TranslateFn, now: number = Date.now()): string => {
  if (item.state === "resolved") return t("Fixed", "Behoben");
  const days = daysLeft(item.dueAt, now);
  if (days < 0) return t(`${-days} d overdue`, `${-days} T überfällig`);
  if (days === 0) return t("Due today", "Heute fällig");
  return t(`${days} d left`, `noch ${days} T`);
};

/** Where the item sits, for the row and the export. */
export const whereLabel = (item: Pick<RemediationItem, "source" | "whereName">, t: TranslateFn): string =>
  item.source === "inventory" ? t(`Inventory: ${item.whereName}`, `Inventar: ${item.whereName}`) : item.whereName;

export const whereHref = (item: Pick<RemediationItem, "source" | "whereId">): string =>
  item.source === "inventory" ? "/inventory" : `/scans/targets/${encodeURIComponent(item.whereId)}`;

const COLUMNS: [string, (item: RemediationItem) => string | number | boolean | null][] = [
  ["vulnerability", (i) => i.vulnId],
  ["tier", (i) => i.tier],
  ["state", (i) => i.state],
  ["due_at", (i) => i.dueAt],
  ["first_seen_at", (i) => i.firstSeenAt],
  ["resolved_at", (i) => i.resolvedAt],
  ["severity", (i) => i.severity],
  ["cvss", (i) => i.cvss],
  ["epss", (i) => i.epss],
  ["kev", (i) => i.kev],
  ["internet_facing", (i) => i.internet],
  ["source", (i) => i.source],
  ["where", (i) => i.whereName],
  ["group", (i) => i.group],
  ["package", (i) => i.package],
  ["version", (i) => i.version],
  ["fix_version", (i) => i.fixVersion],
  ["detail", (i) => i.detail],
  ["rule", (i) => i.ruleName],
  ["title", (i) => i.title],
];

export const fixFirstCsv = (items: RemediationItem[]): string => {
  const lines = [COLUMNS.map(([h]) => h).join(",")];
  for (const item of items) lines.push(COLUMNS.map(([, value]) => csvCell(value(item))).join(","));
  return `\uFEFF${lines.join("\r\n")}\r\n`;
};
