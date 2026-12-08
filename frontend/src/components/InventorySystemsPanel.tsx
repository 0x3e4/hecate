import { useMemo, useState, type CSSProperties } from "react";
import { Link } from "react-router-dom";
import {
  LuChevronDown, LuChevronsDownUp, LuChevronsUpDown, LuExternalLink, LuPencil, LuPlus, LuTrash2, LuUpload, LuX,
} from "react-icons/lu";

import {
  createInventorySystem,
  deleteInventorySystem,
  updateInventorySystem,
  type InventorySystemInput,
} from "../api/inventory";
import { usePersistentState } from "../hooks/usePersistentState";
import { useI18n } from "../i18n/context";
import type { InventorySystem, InventorySystemReportStatus } from "../types";
import { BusyLabel, EmptyState, IconButton, Section, SeverityTag, Stat } from "../ui/primitives";
import { describeError } from "../utils/apiError";
import { severityLabel } from "../utils/cveGroups";
import { formatDateOnly, formatDateTime } from "../utils/dateFormat";
import { sharedValue, type ChecklistOption } from "../utils/checklist";
import { buildGroupTree, flattenGroupTree, groupPaths, type GroupNode } from "../utils/groupTree";
import {
  isRetired,
  matchesSystemFilters,
  parseGroups,
  reportAgeLabel,
  reportStatusLabel,
  sortSystems,
  systemGroupRollup,
  systemStats,
  worstSystemSeverity,
  type SystemFilters,
} from "../utils/inventorySystems";
import { TARGET_KINDS, exposureLabel, kindLabel } from "../utils/targetClass";
import { ChecklistPicker, TakeOverHint } from "./ChecklistPicker";
import { ConfirmDialog } from "./ConfirmDialog";
import { InventorySystemListImport } from "./InventorySystemListImport";
import { DocsLink } from "./DocsLink";
import { TargetClassChips } from "./TargetClassChips";
import { useToastContext } from "./ToastProvider";

const STATUSES: InventorySystemReportStatus[] = ["stale", "never", "reporting"];

/** An inventory product in the "Products on it" picker, with what the system can take over from it. */
export interface ProductOption extends ChecklistOption {
  environment?: string | null;
  owner?: string | null;
}

/** An outside page about a system, only as an http(s) address (the backend checks it too). */
const safeLink = (link?: string | null): string | null => (link && /^https?:\/\//i.test(link) ? link : null);

const linkHost = (link: string): string => {
  try {
    return new URL(link).host;
  } catch {
    return link;
  }
};

interface FormState {
  name: string;
  kind: string;
  exposure: string;
  environment: string;
  owner: string;
  groups: string;
  notes: string;
  link: string;
  productIds: string[];
}

const EMPTY_FORM: FormState = {
  name: "", kind: "host", exposure: "", environment: "", owner: "", groups: "", notes: "", link: "", productIds: [],
};

const formFor = (system: InventorySystem): FormState => ({
  name: system.name,
  kind: system.kind ?? "",
  exposure: system.exposure ?? "",
  environment: system.environment ?? "",
  owner: system.owner ?? "",
  groups: system.groups.join(", "),
  notes: system.notes ?? "",
  link: system.link ?? "",
  productIds: system.products.map((p) => p.id),
});

/** Collapsed-state key of the level that holds systems without a group (never a real path). */
const UNGROUPED = "\u0000ungrouped";

/**
 * Inventory → Systems: the servers, nodes and other systems you run, whether
 * each one still sends its SBOM, and what its last one found
 * (docs/guide/inventory.md#systems).
 */
export const InventorySystemsPanel = ({
  systems,
  staleAfterDays,
  loaded,
  environmentSuggestions,
  productOptions,
  onChanged,
}: {
  systems: InventorySystem[];
  staleAfterDays: number;
  loaded: boolean;
  environmentSuggestions: string[];
  /** Inventory products to link; empty while they load, and then the links are left alone. */
  productOptions: ProductOption[];
  onChanged: () => Promise<void> | void;
}) => {
  const { t } = useI18n();
  const { showToast } = useToastContext();
  const [filters, setFilters] = useState<SystemFilters>({ query: "", status: "", kind: "" });
  const [editing, setEditing] = useState<InventorySystem | "new" | null>(null);
  const [form, setForm] = useState<FormState>(EMPTY_FORM);
  const [saving, setSaving] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [deleteCandidate, setDeleteCandidate] = useState<InventorySystem | null>(null);
  const [importing, setImporting] = useState(false);

  const stats = useMemo(() => systemStats(systems), [systems]);
  const visible = useMemo(
    () => sortSystems(systems.filter((s) => matchesSystemFilters(s, filters))),
    [systems, filters],
  );
  // Groups as a tree, like SCA → Targets: a "/" nests, a system with several groups sits
  // under each of them, and every level counts it once. Flat without any group, or by choice.
  const hasGroups = useMemo(() => systems.some((s) => s.groups.length > 0), [systems]);
  const [byGroup, setByGroup] = usePersistentState("hecate.inventory.systemsByGroup", true);
  const [collapsed, setCollapsed] = usePersistentState<Record<string, boolean>>("hecate.inventory.systemGroupCollapsed", {});
  const tree = useMemo(
    () => (hasGroups && byGroup ? buildGroupTree(visible, (s) => s.groups) : null),
    [hasGroups, byGroup, visible],
  );
  const toggleGroup = (path: string) => setCollapsed({ ...collapsed, [path]: !collapsed[path] });
  // Every level of the tree, the "no group" one included: Collapse all folds them all,
  // Expand all opens them; the button offers Expand all once everything is folded.
  const allPaths = useMemo(
    () => (tree ? [...groupPaths(tree.roots), ...(tree.ungrouped.length ? [UNGROUPED] : [])] : []),
    [tree],
  );
  const allCollapsed = allPaths.length > 0 && allPaths.every((path) => collapsed[path]);
  const setAllCollapsed = (fold: boolean) =>
    setCollapsed(fold ? Object.fromEntries(allPaths.map((path) => [path, true])) : {});

  const open = (system: InventorySystem | "new") => {
    setEditing(system);
    setForm(system === "new" ? EMPTY_FORM : formFor(system));
    setFormError(null);
  };
  const close = () => {
    if (!saving) setEditing(null);
  };

  // Environment and owner of the products on the system: an empty field takes the value
  // they agree on when the products change; a filled one is only offered it (TakeOverHint).
  const linkedShared = (ids: string[]) => {
    const linked = productOptions.filter((o) => ids.includes(o.value));
    return { environment: sharedValue(linked.map((o) => o.environment)), owner: sharedValue(linked.map((o) => o.owner)) };
  };
  const fromProducts = linkedShared(form.productIds);
  const setProducts = (ids: string[]) => {
    const shared = linkedShared(ids);
    setForm((f) => ({
      ...f,
      productIds: ids,
      environment: f.environment.trim() ? f.environment : shared.environment ?? f.environment,
      owner: f.owner.trim() ? f.owner : shared.owner ?? f.owner,
    }));
  };
  const productsSource = t("the products on it", "den Produkten darauf");

  const save = async () => {
    if (!form.name.trim()) {
      setFormError(t("A name is needed.", "Ein Name ist nötig."));
      return;
    }
    const payload: InventorySystemInput = {
      name: form.name.trim(),
      kind: (form.kind || null) as InventorySystem["kind"],
      exposure: (form.exposure || null) as InventorySystem["exposure"],
      environment: form.environment.trim() || null,
      owner: form.owner.trim() || null,
      notes: form.notes.trim() || null,
      link: form.link.trim() || null,
      groups: parseGroups(form.groups),
      // The other side of "Runs on" in the product dialog; only sent once the products are known.
      ...(productOptions.length > 0 ? { productIds: form.productIds } : {}),
    };
    setSaving(true);
    setFormError(null);
    try {
      if (editing === "new") {
        await createInventorySystem(payload);
        showToast(t(`${payload.name} added.`, `${payload.name} hinzugefügt.`), "success");
      } else if (editing) {
        await updateInventorySystem(editing.id, payload);
        showToast(t(`${payload.name} saved.`, `${payload.name} gespeichert.`), "success");
      }
      setEditing(null);
      await onChanged();
    } catch (err) {
      const described = describeError(err);
      setFormError(
        described.status === 409
          ? t("A system with this name already exists.", "Ein System mit diesem Namen gibt es bereits.")
          : described.status === 422 && form.link.trim()
          ? t("The link must be an http or https address.", "Der Link muss eine http- oder https-Adresse sein.")
          : described.detail || t("Saving failed.", "Speichern fehlgeschlagen."),
      );
    } finally {
      setSaving(false);
    }
  };

  const remove = async (system: InventorySystem) => {
    try {
      await deleteInventorySystem(system.id);
      showToast(t(`${system.name} removed.`, `${system.name} entfernt.`), "success");
      setDeleteCandidate(null);
      await onChanged();
    } catch {
      showToast(t("Removing failed.", "Entfernen fehlgeschlagen."), "error");
    }
  };

  const renderRow = (system: InventorySystem, depth: number, key: string) => {
    const worst = worstSystemSeverity(system);
    const retired = isRetired(system);
    return (
      <tr
        key={key}
        className={retired ? "inventory-systems-retired" : undefined}
        style={depth ? ({ "--tree-depth": depth } as CSSProperties) : undefined}
      >
        <td className="inventory-cell-name">
          <div className="inventory-systems-name">
            {system.targetId ? (
              <Link to={`/scans/targets/${encodeURIComponent(system.targetId)}`}>{system.name}</Link>
            ) : (
              <span>{system.name}</span>
            )}
            {safeLink(system.link) && (
              <a
                className="inventory-systems-link"
                href={safeLink(system.link) ?? undefined}
                target="_blank"
                rel="noopener noreferrer"
                title={linkHost(system.link ?? "")}
              >
                <LuExternalLink aria-hidden="true" />
                <span className="visually-hidden">
                  {t(`${system.name} on ${linkHost(system.link ?? "")}`, `${system.name} auf ${linkHost(system.link ?? "")}`)}
                </span>
              </a>
            )}
            <TargetClassChips kind={system.kind} exposure={system.exposure} />
          </div>
          {(system.groups.length > 0 || system.owner || (system.listSources ?? []).length > 0) && (
            <div className="inventory-systems-sub">
              {system.groups.length > 0 && <span>{system.groups.join(", ")}</span>}
              {system.owner && <span>{system.owner}</span>}
              {(system.listSources ?? []).length > 0 && (
                <span>{t("list", "Liste")} {(system.listSources ?? []).join(", ")}</span>
              )}
            </div>
          )}
          {system.notes && <div className="inventory-systems-notes">{system.notes}</div>}
        </td>
        <td className="inventory-systems-report" title={system.lastReportAt ? formatDateTime(system.lastReportAt) : undefined}>
          <span className={`inventory-systems-status is-${retired ? "retired" : system.reportStatus}`}>
            {retired
              ? t("Retired", "Stillgelegt")
              : system.reportStatus === "reporting"
                ? reportAgeLabel(system.lastReportAt, t)
                : reportStatusLabel(system.reportStatus, t)}
          </span>
          {retired && system.retiredAt && (
            <span className="inventory-systems-age">
              {t("on no list since", "auf keiner Liste seit")} {formatDateOnly(system.retiredAt)}
            </span>
          )}
          {!retired && system.reportStatus === "stale" && (
            <span className="inventory-systems-age">{reportAgeLabel(system.lastReportAt, t)}</span>
          )}
        </td>
        <td className="inventory-cell-severity">
          {worst && <SeverityTag severity={worst}>{severityLabel(worst, t)}</SeverityTag>}
        </td>
        <td className="inventory-systems-findings">
          {system.latestScanId ? (
            <Link to={`/scans/${encodeURIComponent(system.latestScanId)}`}>
              {system.latestSummary?.total ?? 0}
              <span className="inventory-unit"> {t("findings", "Funde")}</span>
            </Link>
          ) : (
            <span className="inventory-systems-none">–</span>
          )}
        </td>
        <td className="inventory-systems-products">
          {system.products.length > 0
            ? system.products.map((p) => `${p.name} ${p.version}`).join(", ")
            : <span className="inventory-systems-none">–</span>}
        </td>
        <td className="inventory-cell-meta">{system.environment || <span className="inventory-systems-none">–</span>}</td>
        <td className="inventory-cell-actions">
          <div className="inventory-actions">
            <IconButton label={t(`Edit ${system.name}`, `${system.name} bearbeiten`)} onClick={() => open(system)}>
              <LuPencil aria-hidden="true" />
            </IconButton>
            <IconButton
              label={t(`Remove ${system.name}`, `${system.name} entfernen`)}
              className="inventory-delete"
              onClick={() => setDeleteCandidate(system)}
            >
              <LuTrash2 aria-hidden="true" />
            </IconButton>
          </div>
        </td>
      </tr>
    );
  };

  const renderGroupRow = (node: GroupNode<InventorySystem> | null, isCollapsed: boolean, below: InventorySystem[]) => {
    const path = node?.path ?? UNGROUPED;
    const depth = node?.depth ?? 0;
    const rollup = systemGroupRollup(below);
    return (
      <tr
        key={`group:${path}`}
        className="inventory-group"
        data-depth={depth}
        style={{ "--tree-depth": depth } as CSSProperties}
        onClick={() => toggleGroup(path)}
      >
        <th scope="rowgroup" className="inventory-group-name" title={node?.path}>
          <button
            type="button"
            className={`inventory-group-toggle${node ? "" : " is-ungrouped"}`}
            aria-expanded={!isCollapsed}
            onClick={(event) => {
              event.stopPropagation();
              toggleGroup(path);
            }}
          >
            <LuChevronDown className={`inventory-group-chevron${isCollapsed ? " is-collapsed" : ""}`} aria-hidden="true" />
            <span className="inventory-group-label">{node ? node.label : t("Ungrouped", "Ohne Gruppe")}</span>
            <span className="inventory-group-count">{rollup.count}</span>
          </button>
        </th>
        <td className="inventory-group-report">
          {rollup.notReporting > 0 && t(`${rollup.notReporting} not reporting`, `${rollup.notReporting} ohne Meldung`)}
        </td>
        <td className="inventory-cell-severity">
          {rollup.worst && <SeverityTag severity={rollup.worst}>{severityLabel(rollup.worst, t)}</SeverityTag>}
        </td>
        <td className="inventory-systems-findings">
          {rollup.findings > 0 && (
            <>
              {rollup.findings}
              <span className="inventory-unit"> {t("findings", "Funde")}</span>
            </>
          )}
        </td>
        <td className="inventory-group-rest" colSpan={3} />
      </tr>
    );
  };

  return (
    <>
      {systems.length > 0 && (
        <dl className="stat-row inventory-stats">
          <Stat label={t(stats.total === 1 ? "System" : "Systems", stats.total === 1 ? "System" : "Systeme")} value={stats.total} />
          <Stat label={t("Reporting", "Melden")} value={stats.reporting} />
          <Stat
            label={t(`No report for ${staleAfterDays}+ days`, `Seit ${staleAfterDays}+ Tagen keine Meldung`)}
            value={stats.stale}
          />
          <Stat label={t("Never reported", "Nie gemeldet")} value={stats.never} />
          <Stat label={t("Internet-facing", "Aus dem Internet erreichbar")} value={stats.internet} />
        </dl>
      )}

      <Section
        title={t("Systems", "Systeme")}
        className="inventory-systems"
        actions={
          <>
            <button type="button" className="btn" onClick={() => setImporting(true)}>
              <LuUpload aria-hidden="true" />
              {t("Import list", "Liste importieren")}
            </button>
            <button type="button" className="btn btn-primary" onClick={() => open("new")}>
              <LuPlus aria-hidden="true" />
              {t("Add system", "System hinzufügen")}
            </button>
          </>
        }
      >
        <p className="inventory-note">
          {t(
            "Servers, VMs and nodes you run. Each one sends its SBOM or scanner report; the list shows which ones stopped. ",
            "Server, VMs und Nodes, die Sie betreiben. Jedes sendet sein SBOM oder seinen Scanner-Bericht; die Liste zeigt, welche damit aufgehört haben. ",
          )}
          <DocsLink path="sca/hosts/">{t("Sending SBOMs", "SBOMs senden")}</DocsLink>
        </p>

        {systems.length > 0 && (
          <div className="filter-row">
            <input
              type="search"
              className="inventory-search"
              aria-label={t("Search systems", "Systeme durchsuchen")}
              placeholder={t("Name, group, owner, product…", "Name, Gruppe, Verantwortlich, Produkt…")}
              value={filters.query}
              onChange={(e) => setFilters({ ...filters, query: e.target.value })}
            />
            <label className="inventory-control">
              <span>{t("Report", "Meldung")}</span>
              <select
                value={filters.status}
                onChange={(e) => setFilters({ ...filters, status: e.target.value as SystemFilters["status"] })}
              >
                <option value="">{t("All", "Alle")}</option>
                {STATUSES.map((status) => (
                  <option key={status} value={status}>{reportStatusLabel(status, t)}</option>
                ))}
              </select>
            </label>
            <label className="inventory-control">
              <span>{t("Kind", "Art")}</span>
              <select value={filters.kind} onChange={(e) => setFilters({ ...filters, kind: e.target.value })}>
                <option value="">{t("All", "Alle")}</option>
                {TARGET_KINDS.map((kind) => (
                  <option key={kind} value={kind}>{kindLabel(kind, t)}</option>
                ))}
              </select>
            </label>
            {hasGroups && (
              <label className="inventory-control">
                <input type="checkbox" checked={byGroup} onChange={(e) => setByGroup(e.target.checked)} />
                <span>{t("By group", "Nach Gruppe")}</span>
              </label>
            )}
            {tree && (
              <button type="button" className="btn" onClick={() => setAllCollapsed(!allCollapsed)}>
                {allCollapsed ? <LuChevronsUpDown aria-hidden="true" /> : <LuChevronsDownUp aria-hidden="true" />}
                {allCollapsed ? t("Expand all", "Alle aufklappen") : t("Collapse all", "Alle zuklappen")}
              </button>
            )}
            {stats.retired > 0 && (
              <label className="inventory-control">
                <input
                  type="checkbox"
                  checked={Boolean(filters.showRetired)}
                  onChange={(e) => setFilters({ ...filters, showRetired: e.target.checked })}
                />
                <span>{t(`Show retired (${stats.retired})`, `Stillgelegte zeigen (${stats.retired})`)}</span>
              </label>
            )}
          </div>
        )}

        {!loaded ? null : systems.length === 0 ? (
          <EmptyState title={t("No systems yet.", "Noch keine Systeme.")}>
            {t(
              "Add one by hand, or let a host push its SBOM with a kind (host, Kubernetes node): it appears here on its own.",
              "Legen Sie eines von Hand an, oder lassen Sie einen Host sein SBOM mit einer Art (Host, Kubernetes-Node) senden: Es erscheint dann von selbst hier.",
            )}
          </EmptyState>
        ) : visible.length === 0 ? (
          <EmptyState title={t("No systems match your search or filters.", "Keine Systeme passen zu Suche oder Filtern.")} />
        ) : (
          <div className="table-scroll">
            <table className="inventory-table inventory-systems-table">
              <thead>
                <tr>
                  <th scope="col">{t("System", "System")}</th>
                  <th scope="col">{t("Last report", "Letzte Meldung")}</th>
                  <th scope="col">{t("Worst severity", "Höchster Schweregrad")}</th>
                  <th scope="col">{t("Findings", "Funde")}</th>
                  <th scope="col">{t("Products", "Produkte")}</th>
                  <th scope="col">{t("Environment", "Umgebung")}</th>
                  <th scope="col"><span className="visually-hidden">{t("Actions", "Aktionen")}</span></th>
                </tr>
              </thead>
              {tree ? (
                <>
                  {tree.roots.map((root) => (
                    <tbody key={root.path}>
                      {flattenGroupTree([root], collapsed).map((row) =>
                        row.kind === "group"
                          ? renderGroupRow(row.node, row.collapsed, row.node.all)
                          : renderRow(row.target, row.depth, `${row.parent}|${row.target.id}`),
                      )}
                    </tbody>
                  ))}
                  {tree.ungrouped.length > 0 && (
                    <tbody>
                      {renderGroupRow(null, Boolean(collapsed[UNGROUPED]), tree.ungrouped)}
                      {!collapsed[UNGROUPED] && tree.ungrouped.map((system) => renderRow(system, 1, `${UNGROUPED}|${system.id}`))}
                    </tbody>
                  )}
                </>
              ) : (
                <tbody>{visible.map((system) => renderRow(system, 0, system.id))}</tbody>
              )}
            </table>
          </div>
        )}
      </Section>

      {importing && (
        <InventorySystemListImport onClose={() => setImporting(false)} onApplied={onChanged} />
      )}

      {deleteCandidate && (
        <ConfirmDialog
          title={t(`Remove ${deleteCandidate.name}?`, `${deleteCandidate.name} entfernen?`)}
          message={t(
            "The system leaves the inventory. Its findings and scan history stay, as an SCA target.",
            "Das System verschwindet aus dem Inventar. Seine Funde und der Scan-Verlauf bleiben, als SCA-Ziel.",
          )}
          confirmLabel={t("Remove", "Entfernen")}
          onConfirm={() => remove(deleteCandidate)}
          onCancel={() => setDeleteCandidate(null)}
        />
      )}

      {editing && (
        <div className="dialog-overlay" role="presentation" onClick={close}>
          <div
            className="dialog dialog--wide inventory-dialog"
            role="dialog"
            aria-modal="true"
            aria-labelledby="inventory-system-dialog-title"
            onClick={(e) => e.stopPropagation()}
            onKeyDown={(e) => {
              if (e.key === "Escape") close();
            }}
          >
            <div className="dialog-head">
              <h3 id="inventory-system-dialog-title">
                {editing === "new" ? t("Add system", "System hinzufügen") : t("Edit system", "System bearbeiten")}
              </h3>
              <button type="button" className="dialog-close" onClick={close} aria-label={t("Close", "Schließen")}>
                <LuX aria-hidden="true" />
              </button>
            </div>
            <form
              className="inventory-form"
              onSubmit={(e) => {
                e.preventDefault();
                void save();
              }}
            >
              <div className="inventory-field inventory-field--full">
                <label className="inventory-label" htmlFor="system-name">{t("Name", "Name")}</label>
                <input
                  id="system-name"
                  type="text"
                  className="inventory-input"
                  autoFocus
                  value={form.name}
                  onChange={(e) => setForm({ ...form, name: e.target.value })}
                  placeholder="web-01.example.com"
                  aria-describedby="system-name-hint"
                />
                <p id="system-name-hint" className="inventory-systems-hint">
                  {t(
                    "Use the name the host sends as targetName: its SBOM then lands here.",
                    "Den Namen, den der Host als targetName sendet: Sein SBOM landet dann hier.",
                  )}
                </p>
              </div>
              <div className="inventory-field">
                <label className="inventory-label" htmlFor="system-kind">{t("Kind", "Art")}</label>
                <select id="system-kind" value={form.kind} onChange={(e) => setForm({ ...form, kind: e.target.value })}>
                  <option value="">{t("Unknown", "Unbekannt")}</option>
                  {TARGET_KINDS.map((kind) => (
                    <option key={kind} value={kind}>{kindLabel(kind, t)}</option>
                  ))}
                </select>
              </div>
              <div className="inventory-field">
                <label className="inventory-label" htmlFor="system-exposure">{t("Reachable from", "Erreichbar von")}</label>
                <select id="system-exposure" value={form.exposure} onChange={(e) => setForm({ ...form, exposure: e.target.value })}>
                  <option value="">{t("Unknown", "Unbekannt")}</option>
                  <option value="internet">{exposureLabel("internet", t)}</option>
                  <option value="internal">{exposureLabel("internal", t)}</option>
                </select>
              </div>
              <div className="inventory-field">
                <label className="inventory-label" htmlFor="system-environment">{t("Environment", "Umgebung")}</label>
                <input
                  id="system-environment"
                  type="text"
                  className="inventory-input"
                  list="system-environment-suggestions"
                  value={form.environment}
                  onChange={(e) => setForm({ ...form, environment: e.target.value })}
                  placeholder="prod"
                />
                <datalist id="system-environment-suggestions">
                  {environmentSuggestions.map((env) => <option key={env} value={env} />)}
                </datalist>
                <TakeOverHint
                  value={fromProducts.environment}
                  current={form.environment}
                  source={productsSource}
                  onUse={(environment) => setForm({ ...form, environment })}
                />
              </div>
              <div className="inventory-field">
                <label className="inventory-label" htmlFor="system-owner">{t("Owner", "Verantwortlich")}</label>
                <input
                  id="system-owner"
                  type="text"
                  className="inventory-input"
                  value={form.owner}
                  onChange={(e) => setForm({ ...form, owner: e.target.value })}
                />
                <TakeOverHint
                  value={fromProducts.owner}
                  current={form.owner}
                  source={productsSource}
                  onUse={(owner) => setForm({ ...form, owner })}
                />
              </div>
              <div className="inventory-field inventory-field--full">
                <label className="inventory-label" htmlFor="system-groups">{t("Groups", "Gruppen")}</label>
                <input
                  id="system-groups"
                  type="text"
                  className="inventory-input"
                  value={form.groups}
                  onChange={(e) => setForm({ ...form, groups: e.target.value })}
                  placeholder={t("dmz, cluster-a, payments", "dmz, cluster-a, zahlungen")}
                />
              </div>
              <div className="inventory-field inventory-field--full">
                <label className="inventory-label" htmlFor="system-link">{t("Link (optional)", "Link (optional)")}</label>
                <input
                  id="system-link"
                  type="url"
                  className="inventory-input"
                  value={form.link}
                  onChange={(e) => setForm({ ...form, link: e.target.value })}
                  placeholder="https://netbox.example.com/dcim/devices/4/"
                  aria-describedby="system-link-hint"
                />
                <p id="system-link-hint" className="inventory-systems-hint">
                  {t(
                    "Its page elsewhere, such as the NetBox device. Lists from NetBox fill it in.",
                    "Seine Seite anderswo, etwa das NetBox-Gerät. Listen aus NetBox tragen ihn ein.",
                  )}
                </p>
              </div>
              {productOptions.length > 0 && (
                <div className="inventory-field inventory-field--full">
                  <ChecklistPicker
                    id="system-products"
                    legend={t("Products on it (optional)", "Produkte darauf (optional)")}
                    options={productOptions}
                    selected={form.productIds}
                    onChange={setProducts}
                    filterPlaceholder={t("Filter products…", "Produkte filtern…")}
                    emptyText={t("No product matches.", "Kein Produkt passt.")}
                  />
                </div>
              )}
              <div className="inventory-field inventory-field--full">
                <label className="inventory-label" htmlFor="system-notes">{t("Notes", "Notizen")}</label>
                <textarea
                  id="system-notes"
                  className="inventory-input"
                  rows={2}
                  value={form.notes}
                  onChange={(e) => setForm({ ...form, notes: e.target.value })}
                />
              </div>
              {formError && <p className="inventory-systems-error inventory-field--full" role="alert">{formError}</p>}
              <div className="dialog-actions inventory-dialog-actions inventory-field--full">
                <button type="button" className="btn" onClick={close} disabled={saving}>
                  {t("Cancel", "Abbrechen")}
                </button>
                <button type="submit" className="btn btn-primary" disabled={saving} aria-busy={saving || undefined}>
                  <BusyLabel busy={saving}>{t("Save", "Speichern")}</BusyLabel>
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </>
  );
};
