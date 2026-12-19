import type { CsafStatement } from "../api/csaf";
import type { TranslateFn } from "../i18n/context";

const ORDER: Record<string, number> = { affected: 0, under_investigation: 1, fixed: 2, not_affected: 3 };

export const csafStatusLabel = (status: string, t: TranslateFn): string =>
  status === "affected"
    ? t("Affected", "Betroffen")
    : status === "fixed"
      ? t("Fixed", "Behoben")
      : status === "not_affected"
        ? t("Not affected", "Nicht betroffen")
        : status === "under_investigation"
          ? t("Under investigation", "Wird untersucht")
          : status;

/** What versions a statement covers, in the vendor's words. */
export const csafVersions = (statement: Pick<CsafStatement, "version" | "range">): string => {
  const range = statement.range.replace(/^vers:[a-z0-9.+-]+\//i, "").replace(/\|/g, ", ");
  if (range === "*") return "";
  return range || statement.version;
};

/** Your inventory first, then affected before fixed before not affected. */
export const sortStatements = (statements: CsafStatement[]): CsafStatement[] =>
  [...statements].sort(
    (a, b) =>
      Number(b.inventory.length > 0) - Number(a.inventory.length > 0) ||
      (ORDER[a.status] ?? 9) - (ORDER[b.status] ?? 9) ||
      a.product.localeCompare(b.product),
  );

/** The fix text when every statement that names one names the same; shown once for the document. */
export const commonFix = (statements: Pick<CsafStatement, "fix">[]): string => {
  const fixes = new Set(statements.map((s) => s.fix).filter(Boolean));
  return fixes.size === 1 && statements.filter((s) => s.fix).length > 1 ? [...fixes][0] : "";
};
