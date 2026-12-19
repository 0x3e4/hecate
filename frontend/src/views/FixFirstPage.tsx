import { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { LuDownload, LuRefreshCw } from "react-icons/lu";

import "../screens/fix-first.css";

import {
  fetchRemediation,
  refreshRemediation,
  type RemediationFilterState,
  type RemediationItem,
  type RemediationList,
  type RemediationTier,
} from "../api/remediation";
import { DocsLink } from "../components/DocsLink";
import { LoadingRegion, SkeletonRows } from "../components/Skeleton";
import { useToastContext } from "../components/ToastProvider";
import { usePersistentState } from "../hooks/usePersistentState";
import { useI18n } from "../i18n/context";
import { BusyLabel, EmptyState, ErrorState, PageHeader, SeverityTag } from "../ui/primitives";
import { formatDateOnly, formatDateTime } from "../utils/dateFormat";
import { severityLabel } from "../utils/cveGroups";
import { downloadText } from "../utils/download";
import { TIERS, dueLabel, fixFirstCsv, tierLabel, whereHref, whereLabel } from "../utils/fixFirst";

const PAGE = 100;
const EXPORT_LIMIT = 5000;

interface Filters {
  state: RemediationFilterState;
  tier: RemediationTier | "";
  source: "" | "scan" | "inventory";
}

const DEFAULT_FILTERS: Filters = { state: "open", tier: "", source: "" };

/**
 * Fix first: every open vulnerability in your scans and inventory with a
 * deadline from its tier (docs/guide/fix-first.md). The list is built by the
 * backend's remediation_sync job; this page only reads it.
 */
export const FixFirstPage = () => {
  const { t } = useI18n();
  const { showToast } = useToastContext();
  const [stored, setFilters] = usePersistentState<Filters>("hecate.fixFirst.filters", DEFAULT_FILTERS);
  const filters = { ...DEFAULT_FILTERS, ...stored };
  const [search, setSearch] = useState("");
  const [query, setQuery] = useState("");
  const [data, setData] = useState<RemediationList | null>(null);
  const [items, setItems] = useState<RemediationItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<unknown>(null);
  const [retryKey, setRetryKey] = useState(0);
  const [loadingMore, setLoadingMore] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [exporting, setExporting] = useState(false);
  const controller = useRef<AbortController | null>(null);

  useEffect(() => {
    const handle = window.setTimeout(() => setQuery(search.trim()), 250);
    return () => window.clearTimeout(handle);
  }, [search]);

  const request = { state: filters.state, tier: filters.tier || undefined, source: filters.source || undefined, search: query || undefined };
  const requestKey = JSON.stringify(request);

  useEffect(() => {
    controller.current?.abort();
    const abort = new AbortController();
    controller.current = abort;
    setLoading(true);
    fetchRemediation({ ...JSON.parse(requestKey), limit: PAGE, offset: 0 }, abort.signal)
      .then((answer) => {
        setData(answer);
        setItems(answer.items);
        setError(null);
      })
      .catch((caught) => {
        if (!abort.signal.aborted) setError(caught);
      })
      .finally(() => {
        if (!abort.signal.aborted) setLoading(false);
      });
    return () => abort.abort();
  }, [requestKey, retryKey]);

  const loadMore = async () => {
    setLoadingMore(true);
    try {
      const answer = await fetchRemediation({ ...request, limit: PAGE, offset: items.length });
      setItems((current) => [...current, ...answer.items]);
    } catch {
      showToast(t("More items could not be loaded.", "Weitere Einträge konnten nicht geladen werden."), "error");
    } finally {
      setLoadingMore(false);
    }
  };

  const handleRefresh = async () => {
    setRefreshing(true);
    try {
      const result = await refreshRemediation();
      showToast(
        t(`Rebuilt: ${result.open} open, ${result.resolved} fixed since the last run.`, `Neu aufgebaut: ${result.open} offen, ${result.resolved} seit dem letzten Lauf behoben.`),
        "success",
      );
      setRetryKey((k) => k + 1);
    } catch {
      showToast(t("The list could not be rebuilt.", "Die Liste konnte nicht neu aufgebaut werden."), "error");
    } finally {
      setRefreshing(false);
    }
  };

  const handleExport = async () => {
    setExporting(true);
    try {
      const answer = await fetchRemediation({ ...request, limit: EXPORT_LIMIT, offset: 0 });
      downloadText(fixFirstCsv(answer.items), `hecate-fix-first-${filters.state}-${new Date().toISOString().slice(0, 10)}.csv`, "text/csv");
    } catch {
      showToast(t("The export failed.", "Der Export ist fehlgeschlagen."), "error");
    } finally {
      setExporting(false);
    }
  };

  const stats = data?.stats;
  const stateButton = (state: RemediationFilterState, label: string, value: number | undefined) => (
    <button
      type="button"
      className="fix-first-stat"
      aria-pressed={filters.state === state}
      onClick={() => setFilters({ ...filters, state })}
    >
      <span className="fix-first-stat-value">{value ?? "–"}</span>
      <span className="fix-first-stat-label">{label}</span>
    </button>
  );

  return (
    <div className="page fix-first-page">
      <PageHeader
        title={t("Fix first", "Zuerst beheben")}
        description={
          <>
            {t(
              "Every vulnerability in your scans and inventory, with a deadline from how urgent it is. Exploited and internet-facing ones come first.",
              "Jede Schwachstelle in Ihren Scans und Ihrem Inventar, mit einer Frist nach Dringlichkeit. Ausgenutzte und aus dem Internet erreichbare kommen zuerst.",
            )}{" "}
            <DocsLink path="guide/fix-first/">{t("How deadlines work", "Wie Fristen entstehen")}</DocsLink>
          </>
        }
      />

      <div className="fix-first-stats" role="group" aria-label={t("Show", "Anzeigen")}>
        {stateButton("overdue", t("Overdue", "Überfällig"), stats?.overdue)}
        {stateButton("due_soon", t("Due in 7 days", "In 7 Tagen fällig"), stats?.dueSoon)}
        {stateButton("open", t("Open", "Offen"), stats?.open)}
        {stateButton("resolved", t("Fixed in 30 days", "In 30 Tagen behoben"), stats?.resolved30d)}
      </div>

      <div className="fix-first-filters">
        <input
          type="search"
          className="fix-first-search"
          value={search}
          onChange={(event) => setSearch(event.target.value)}
          placeholder={t("CVE, package or target", "CVE, Paket oder Ziel")}
          aria-label={t("Search", "Suchen")}
          maxLength={100}
        />
        <select
          className="fix-first-select"
          value={filters.tier}
          onChange={(event) => setFilters({ ...filters, tier: event.target.value as Filters["tier"] })}
          aria-label={t("Urgency", "Dringlichkeit")}
        >
          <option value="">{t("All urgencies", "Alle Dringlichkeiten")}</option>
          {TIERS.map((tier) => (
            <option key={tier} value={tier}>{tierLabel(tier, t)}</option>
          ))}
        </select>
        <select
          className="fix-first-select"
          value={filters.source}
          onChange={(event) => setFilters({ ...filters, source: event.target.value as Filters["source"] })}
          aria-label={t("Found in", "Gefunden in")}
        >
          <option value="">{t("Scans and inventory", "Scans und Inventar")}</option>
          <option value="scan">{t("Scans", "Scans")}</option>
          <option value="inventory">{t("Inventory", "Inventar")}</option>
        </select>
        <span className="fix-first-actions">
          <button type="button" className="btn btn-secondary" onClick={() => void handleExport()} disabled={exporting || !data?.total} aria-busy={exporting || undefined}>
            <BusyLabel busy={exporting}>
              {!exporting && <LuDownload aria-hidden="true" />}
              {t("Export CSV", "CSV exportieren")}
            </BusyLabel>
          </button>
          <button type="button" className="btn btn-secondary" onClick={() => void handleRefresh()} disabled={refreshing} aria-busy={refreshing || undefined}>
            <BusyLabel busy={refreshing}>
              {!refreshing && <LuRefreshCw aria-hidden="true" />}
              {t("Rebuild", "Neu aufbauen")}
            </BusyLabel>
          </button>
        </span>
      </div>
      {data?.lastSyncAt && (
        <p className="fix-first-note">{t(`Built ${formatDateTime(data.lastSyncAt)}.`, `Aufgebaut ${formatDateTime(data.lastSyncAt)}.`)}</p>
      )}

      {loading && !data ? (
        <LoadingRegion label={t("Loading the fix-first list", "Liste wird geladen")}>
          <SkeletonRows rows={8} height={44} />
        </LoadingRegion>
      ) : error && !data ? (
        <ErrorState title={t("The list could not be loaded.", "Die Liste konnte nicht geladen werden.")} error={error} onRetry={() => setRetryKey((k) => k + 1)} />
      ) : items.length === 0 ? (
        <EmptyState title={filters.state === "resolved" ? t("Nothing fixed yet.", "Noch nichts behoben.") : t("Nothing to fix here.", "Hier ist nichts zu beheben.")}>
          {filters.state !== "resolved" &&
            t(
              "Items appear once a scan or an inventory product has a vulnerability. The list is rebuilt every half hour.",
              "Einträge erscheinen, sobald ein Scan oder ein Inventarprodukt eine Schwachstelle hat. Die Liste wird jede halbe Stunde neu aufgebaut.",
            )}
        </EmptyState>
      ) : (
        <div className={`fix-first-list${loading ? " is-refreshing" : ""}`} aria-busy={loading || undefined}>
          <table className="fix-first-table">
            <thead>
              <tr>
                <th scope="col">{filters.state === "resolved" ? t("Fixed", "Behoben") : t("Deadline", "Frist")}</th>
                <th scope="col">{t("Vulnerability", "Schwachstelle")}</th>
                <th scope="col">{t("Where", "Wo")}</th>
                <th scope="col">{t("Urgency", "Dringlichkeit")}</th>
                <th scope="col">{t("Fix", "Behebung")}</th>
              </tr>
            </thead>
            <tbody>
              {items.map((item) => (
                <tr key={item.id} className={`fix-first-row is-${item.state}`}>
                  <td className="fix-first-due">
                    <strong>{item.state === "resolved" && item.resolvedAt ? formatDateOnly(item.resolvedAt) : dueLabel(item, t)}</strong>
                    <span className="fix-first-sub">
                      {item.state === "resolved"
                        ? t(`seen ${formatDateOnly(item.firstSeenAt)}`, `gesehen ${formatDateOnly(item.firstSeenAt)}`)
                        : formatDateOnly(item.dueAt)}
                    </span>
                    {item.ruleName && item.state !== "resolved" && (
                      <span className="fix-first-sub fix-first-rule">{t(`Rule: ${item.ruleName}`, `Regel: ${item.ruleName}`)}</span>
                    )}
                  </td>
                  <td className="fix-first-vuln">
                    <Link to={`/vulnerability/${encodeURIComponent(item.vulnId)}`} className="mono">{item.vulnId}</Link>
                    {item.title && <span className="fix-first-title">{item.title}</span>}
                  </td>
                  <td className="fix-first-where">
                    <Link to={whereHref(item)}>{whereLabel(item, t)}</Link>
                    <span className="fix-first-sub mono">{[item.package, item.version].filter(Boolean).join(" ")}</span>
                    {item.detail && <span className="fix-first-sub">{item.detail}</span>}
                  </td>
                  <td className="fix-first-tier">
                    <span className="fix-first-tier-line">
                      {item.kev && <span className="chip fix-first-kev">{t("Exploited", "Ausgenutzt")}</span>}
                      <SeverityTag severity={item.severity}>{severityLabel(item.severity ?? "unknown", t)}</SeverityTag>
                      {item.internet && <span className="chip">{t("Internet-facing", "Aus dem Internet")}</span>}
                    </span>
                    {item.cvss !== null && <span className="fix-first-sub fix-first-cvss">CVSS {item.cvss.toFixed(1)}</span>}
                  </td>
                  <td className="fix-first-fix">
                    {item.fixVersion ? <span className={/\s/.test(item.fixVersion) ? "fix-first-fix-text" : "mono"} title={item.fixVersion}>{item.fixVersion}</span> : <span className="fix-first-sub">{t("no fix named", "keine Behebung genannt")}</span>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {data && items.length < data.total && (
            <button type="button" className="btn btn-secondary fix-first-more" onClick={() => void loadMore()} disabled={loadingMore} aria-busy={loadingMore || undefined}>
              <BusyLabel busy={loadingMore}>{t(`Load more (${items.length} / ${data.total})`, `Mehr laden (${items.length} / ${data.total})`)}</BusyLabel>
            </button>
          )}
        </div>
      )}
    </div>
  );
};
