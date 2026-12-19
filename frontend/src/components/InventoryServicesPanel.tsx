import { useEffect, useMemo, useState } from "react";
import { LuChevronRight, LuExternalLink, LuPencil, LuPlus, LuRefreshCw, LuTrash2, LuX } from "react-icons/lu";

import {
  checkFollowedService,
  detectServiceSource,
  fetchFollowedService,
  fetchServiceCatalog,
  fetchServiceHistory,
  followService,
  unfollowService,
  updateFollowedService,
} from "../api/services";
import { useI18n } from "../i18n/context";
import type {
  FollowedService,
  ServiceCatalogEntry,
  ServiceComponentState,
  ServiceDetectResult,
  ServiceEvent,
  ServiceState,
} from "../types";
import { BusyLabel, EmptyState, IconButton, LoadingState, Section, SeverityTag, Stat } from "../ui/primitives";
import { describeError } from "../utils/apiError";
import { severityLabel } from "../utils/cveGroups";
import { formatDateOnly, formatDateTime } from "../utils/dateFormat";
import {
  EMPTY_SERVICE_FORM,
  eventKindLabel,
  eventState,
  eventStatusLabel,
  formFromCatalog,
  formFromService,
  hostOf,
  inputFromForm,
  matchesServiceFilters,
  safeHref,
  serviceStats,
  sortServices,
  sourceLabels,
  stateLabel,
  type ServiceFilters,
  type ServiceForm,
} from "../utils/services";
import { ChecklistPicker } from "./ChecklistPicker";
import { ConfirmDialog } from "./ConfirmDialog";
import { DocsLink } from "./DocsLink";
import { useToastContext } from "./ToastProvider";
import "../screens/services.css";

type Translate = (en: string, de: string) => string;

/** A state as a word with its colour (outage colours, never the severity ones). */
export const ServiceStateTag = ({ state, label, over = false }: { state: ServiceState; label?: string; over?: boolean }) => {
  const { t } = useI18n();
  // An event that is over keeps its word but loses the colour: the colour says "now".
  return <span className={`service-state is-${over ? "over" : state}`}>{label ?? stateLabel(state, t)}</span>;
};

const HISTORY_SHOWN = 15;
const SEVERITIES = new Set(["critical", "high", "medium", "low"]);

const sourceError = (kind: string | null | undefined, fallback: string | null | undefined, t: Translate): string => {
  if (kind === "http_status" && fallback?.includes("sign-in")) {
    return t("needs a sign-in, not a public page", "verlangt eine Anmeldung, keine öffentliche Seite");
  }
  switch (kind) {
    case "private_host": return t("points to a private address", "zeigt auf eine private Adresse");
    case "timeout": return t("did not answer in time", "hat nicht rechtzeitig geantwortet");
    case "unreachable": return t("could not be reached", "nicht erreichbar");
    case "too_large": return t("answer larger than 4 MB", "Antwort größer als 4 MB");
    default: return fallback || t("could not be read", "konnte nicht gelesen werden");
  }
};

/** One line of a service's history; with `showService`, led by the service's name (Advisories page). */
export const EventLine = ({ event, showService = false }: { event: ServiceEvent; showService?: boolean }) => {
  const { t } = useI18n();
  const href = safeHref(event.url);
  const meta: string[] = [];
  const resolvedAt = event.resolvedAt && event.kind === "incident" ? event.resolvedAt : null;
  if (event.status && !resolvedAt) meta.push(eventStatusLabel(event.status, t));
  if (event.components.length) meta.push(event.components.join(", "));
  if (event.kind === "incident" && !event.affectsFollowed) meta.push(t("not a component you follow", "keine gefolgte Komponente"));
  if (event.cveIds.length) meta.push(event.cveIds.slice(0, 4).join(", ") + (event.cveIds.length > 4 ? " …" : ""));
  if (event.kind === "mention" && event.origin) meta.push(event.origin);
  if (resolvedAt) meta.push(t(`resolved ${formatDateTime(resolvedAt)}`, `behoben ${formatDateTime(resolvedAt)}`));
  const when = event.startedAt ?? event.firstSeenAt;
  return (
    <li className="services-event">
      <span className="services-event-when">{when ? formatDateTime(when) : "–"}</span>
      <span className="services-event-kind">
        {event.kind === "incident" || event.kind === "maintenance" ? (
          <ServiceStateTag state={eventState(event)} label={eventKindLabel(event.kind, t)} over={event.resolved} />
        ) : event.severity && SEVERITIES.has(event.severity) ? (
          <SeverityTag severity={event.severity as "critical" | "high" | "medium" | "low"}>
            {severityLabel(event.severity as "critical" | "high" | "medium" | "low", t)}
          </SeverityTag>
        ) : (
          <span className="services-event-label">{eventKindLabel(event.kind, t)}</span>
        )}
      </span>
      <div className="services-event-body">
        {showService && event.serviceName && <span className="services-event-service">{event.serviceName}</span>}
        {href ? (
          <a href={href} target="_blank" rel="noopener noreferrer" className="services-event-title">
            {event.title}
            <LuExternalLink aria-hidden="true" />
          </a>
        ) : (
          <span className="services-event-title">{event.title}</span>
        )}
        {meta.length > 0 && <span className="services-event-meta">{meta.join(" · ")}</span>}
        {event.latestUpdate && event.open && <p className="services-event-update">{event.latestUpdate}</p>}
      </div>
    </li>
  );
};

/** The row's expansion: what happened, and where Hecate reads it. */
const ServiceDetail = ({ service }: { service: FollowedService }) => {
  const { t } = useI18n();
  const [events, setEvents] = useState<ServiceEvent[] | null>(null);
  const [failed, setFailed] = useState(false);
  const [all, setAll] = useState(false);
  useEffect(() => {
    let cancelled = false;
    fetchServiceHistory(service.id)
      .then((response) => !cancelled && setEvents(response.items))
      .catch(() => !cancelled && setFailed(true));
    return () => {
      cancelled = true;
    };
  }, [service.id, service.updatedAt, service.statusCheckedAt]);

  const statusHref = safeHref(service.statusUrl);
  return (
    <div className="inventory-expansion services-detail">
      <div className="services-detail-history">
        <h3>{t("History", "Verlauf")}</h3>
        {failed ? (
          <p className="inventory-note">{t("The history could not be loaded.", "Der Verlauf konnte nicht geladen werden.")}</p>
        ) : events === null ? (
          <LoadingState label={t("Loading history…", "Verlauf wird geladen…")} />
        ) : events.length === 0 ? (
          <p className="inventory-note">
            {t(
              "Nothing yet. Hecate keeps what it reads from now on; what was there when you followed the service is not reported.",
              "Noch nichts. Hecate behält, was es ab jetzt liest; was beim Folgen schon da war, wird nicht gemeldet.",
            )}
          </p>
        ) : (
          <>
            <ul className="services-events">
              {(all ? events : events.slice(0, HISTORY_SHOWN)).map((event) => <EventLine key={event.id} event={event} />)}
            </ul>
            {events.length > HISTORY_SHOWN && (
              <button type="button" className="btn services-more" onClick={() => setAll(!all)}>
                {all ? t("Show fewer", "Weniger zeigen") : t(`Show all ${events.length}`, `Alle ${events.length} zeigen`)}
              </button>
            )}
          </>
        )}
      </div>
      <div className="services-detail-sources">
        <h3>{t("Sources", "Quellen")}</h3>
        <dl className="services-kv">
          <dt>{t("Status page", "Statusseite")}</dt>
          <dd>
            {statusHref ? (
              <>
                <a href={statusHref} target="_blank" rel="noopener noreferrer">{hostOf(service.statusUrl)}</a>
                {" · "}
                {service.statusAdapter === "feed" ? t("feed", "Feed") : service.statusAdapter === "microsoft" ? t("Microsoft status API", "Microsoft-Status-API") : "Statuspage API"}
                {service.statusCheckedAt && <> · {t("read", "gelesen")} {formatDateTime(service.statusCheckedAt)}</>}
                {service.statusErrorKind && (
                  <span className="services-error"> · {sourceError(service.statusErrorKind, service.statusError, t)}</span>
                )}
              </>
            ) : (
              t("none", "keine")
            )}
          </dd>
          {service.statusUrl && (
            <>
              <dt>{t("Components", "Komponenten")}</dt>
              <dd>{service.components.length ? service.components.join(", ") : t("all", "alle")}</dd>
            </>
          )}
          {service.feeds.map((feed) => (
            <div key={feed.url} className="services-kv-row">
              <dt>{t("Security feed", "Sicherheitsfeed")}</dt>
              <dd>
                {safeHref(feed.url) ? (
                  <a href={safeHref(feed.url)} target="_blank" rel="noopener noreferrer">{hostOf(feed.url)}</a>
                ) : (
                  hostOf(feed.url)
                )}
                {feed.category && <> · {t(`only “${feed.category}”`, `nur „${feed.category}“`)}</>}
                {feed.checkedAt && <> · {t("read", "gelesen")} {formatDateTime(feed.checkedAt)}</>}
                {feed.errorKind && <span className="services-error"> · {sourceError(feed.errorKind, feed.error, t)}</span>}
              </dd>
            </div>
          ))}
          <dt>{t("Mentions", "Erwähnungen")}</dt>
          <dd>{(service.terms.length ? service.terms : [service.name]).join(", ")}</dd>
        </dl>
      </div>
    </div>
  );
};

/** What "Status now" says under the state word. */
const stateSub = (service: FollowedService, t: Translate): string => {
  const open = service.openEvents.filter((e) => e.kind === "incident" && e.affectsFollowed);
  if (open.length) {
    const first = open[0];
    const parts = [first.startedAt ? t(`since ${formatDateTime(first.startedAt)}`, `seit ${formatDateTime(first.startedAt)}`) : ""];
    if (first.components.length) parts.push(first.components.slice(0, 3).join(", "));
    return parts.filter(Boolean).join(" · ");
  }
  const maintenance = service.openEvents.find((e) => e.kind === "maintenance") ?? service.upcomingEvents[0];
  if (maintenance?.startedAt) {
    return maintenance.upcoming
      ? t(`planned ${formatDateTime(maintenance.startedAt)}`, `geplant ${formatDateTime(maintenance.startedAt)}`)
      : t(`since ${formatDateTime(maintenance.startedAt)}`, `seit ${formatDateTime(maintenance.startedAt)}`);
  }
  if (!service.statusUrl) return t("no status page", "keine Statusseite");
  if (service.statusErrorKind) return sourceError(service.statusErrorKind, service.statusError, t);
  return "";
};

/**
 * Services page: the SaaS and cloud services you rely on, what their
 * status page says now, their security notices and the CERT advisories that
 * name them (docs/guide/services.md).
 */
export const InventoryServicesPanel = ({
  services,
  loaded,
  watchEnabled,
  onChanged,
}: {
  services: FollowedService[];
  loaded: boolean;
  watchEnabled: boolean;
  onChanged: () => Promise<void> | void;
}) => {
  const { t } = useI18n();
  const { showToast } = useToastContext();
  const [filters, setFilters] = useState<ServiceFilters>({ query: "", state: "" });
  const [expanded, setExpanded] = useState<string | null>(null);
  const [checking, setChecking] = useState<string | null>(null);
  const [editing, setEditing] = useState<FollowedService | "new" | null>(null);
  const [deleteCandidate, setDeleteCandidate] = useState<FollowedService | null>(null);

  const stats = useMemo(() => serviceStats(services), [services]);
  const visible = useMemo(
    () => sortServices(services.filter((s) => matchesServiceFilters(s, filters))),
    [services, filters],
  );

  const checkNow = async (service: FollowedService) => {
    setChecking(service.id);
    try {
      await checkFollowedService(service.id);
      await onChanged();
    } catch {
      showToast(t(`${service.name} could not be read.`, `${service.name} konnte nicht gelesen werden.`), "error");
    } finally {
      setChecking(null);
    }
  };

  const remove = async (service: FollowedService) => {
    try {
      await unfollowService(service.id);
      showToast(t(`No longer following ${service.name}.`, `${service.name} wird nicht mehr gefolgt.`), "success");
      setDeleteCandidate(null);
      await onChanged();
    } catch {
      showToast(t("Removing failed.", "Entfernen fehlgeschlagen."), "error");
    }
  };

  return (
    <>
      {services.length > 0 && (
        <dl className="stat-row inventory-stats services-stats">
          <Stat label={t(stats.total === 1 ? "Service" : "Services", "Dienste")} value={stats.total} />
          <Stat label={t("Disrupted now", "Gestört")} value={stats.disrupted} />
          <Stat label={t("Maintenance", "Wartung")} value={stats.maintenance} />
          <Stat label={t("Security notices, 30 days", "Sicherheitsmeldungen, 30 Tage")} value={stats.security30d} />
          <Stat label={t("CERT mentions, 30 days", "CERT-Erwähnungen, 30 Tage")} value={stats.mentions30d} />
        </dl>
      )}

      <Section
        title={t("Followed services", "Gefolgte Dienste")}
        className="inventory-services"
        actions={
          <button type="button" className="btn btn-primary" onClick={() => setEditing("new")}>
            <LuPlus aria-hidden="true" />
            {t("Follow service", "Dienst folgen")}
          </button>
        }
      >
        <p className="inventory-note">
          {t(
            "Hecate reads each service's public status page and security notices and looks for its name in CERT advisories. ",
            "Hecate liest die öffentliche Statusseite und die Sicherheitsmeldungen jedes Dienstes und sucht seinen Namen in den CERT-Meldungen. ",
          )}
          <DocsLink path="guide/services/">{t("Following services", "Diensten folgen")}</DocsLink>
        </p>
        {!watchEnabled && (
          <p className="inventory-note services-error" role="status">
            {t("Reading is switched off on this instance; nothing is checked.", "Das Lesen ist auf dieser Instanz abgeschaltet; nichts wird geprüft.")}
          </p>
        )}

        {services.length > 0 && (
          <div className="filter-row">
            <input
              type="search"
              className="inventory-search"
              aria-label={t("Search services", "Dienste durchsuchen")}
              placeholder={t("Service, vendor, owner…", "Dienst, Hersteller, Verantwortlich…")}
              value={filters.query}
              onChange={(e) => setFilters({ ...filters, query: e.target.value })}
            />
            <label className="inventory-control">
              <span>{t("State", "Zustand")}</span>
              <select
                value={filters.state}
                onChange={(e) => setFilters({ ...filters, state: e.target.value as ServiceFilters["state"] })}
              >
                <option value="">{t("All", "Alle")}</option>
                <option value="disrupted">{t("Disrupted", "Gestört")}</option>
                <option value="maintenance">{t("Maintenance", "Wartung")}</option>
                <option value="operational">{t("Operational", "Betriebsbereit")}</option>
                <option value="unknown">{t("Unknown", "Unbekannt")}</option>
              </select>
            </label>
            <label className="inventory-control">
              <input
                type="checkbox"
                checked={Boolean(filters.withNews)}
                onChange={(e) => setFilters({ ...filters, withNews: e.target.checked })}
              />
              <span>{t("Only with notices", "Nur mit Meldungen")}</span>
            </label>
          </div>
        )}

        {!loaded ? null : services.length === 0 ? (
          <EmptyState title={t("You follow no services yet.", "Sie folgen noch keinem Dienst.")}>
            {t(
              "Follow GitHub, Slack, your identity provider: Hecate tells you when they are down or publish a security notice.",
              "Folgen Sie GitHub, Slack, Ihrem Identity Provider: Hecate meldet, wenn sie gestört sind oder eine Sicherheitsmeldung veröffentlichen.",
            )}
          </EmptyState>
        ) : visible.length === 0 ? (
          <EmptyState title={t("No services match your search or filters.", "Keine Dienste passen zu Suche oder Filtern.")} />
        ) : (
          <div className="table-scroll">
            <table className="inventory-table services-table">
              <thead>
                <tr>
                  <th scope="col">{t("Service", "Dienst")}</th>
                  <th scope="col">{t("Status now", "Status jetzt")}</th>
                  <th scope="col">{t("Latest security notice", "Letzte Sicherheitsmeldung")}</th>
                  <th scope="col">{t("Sources", "Quellen")}</th>
                  <th scope="col">{t("Owner", "Verantwortlich")}</th>
                  <th scope="col"><span className="visually-hidden">{t("Actions", "Aktionen")}</span></th>
                </tr>
              </thead>
              {visible.map((service) => {
                const open = expanded === service.id;
                const notice = service.lastSecurity;
                const noticeHref = safeHref(notice?.url);
                const sub = stateSub(service, t);
                return (
                  <tbody key={service.id} className="inventory-item">
                    <tr className="inventory-item-row" onClick={() => setExpanded(open ? null : service.id)}>
                      <td className="inventory-cell-name">
                        <button type="button" className="inventory-toggle" aria-expanded={open}>
                          <LuChevronRight aria-hidden="true" className={`inventory-chevron${open ? " is-open" : ""}`} />
                          <span>{service.name}</span>
                        </button>
                        {service.critical && <span className="chip services-critical">{t("Business critical", "Geschäftskritisch")}</span>}
                        {(service.vendor || service.pageName) && (
                          <div className="inventory-sub">
                            {service.vendor && <span>{service.vendor}</span>}
                            {service.pageName && service.pageName !== service.name && <span>{service.pageName}</span>}
                          </div>
                        )}
                        {service.notes && <div className="inventory-notes">{service.notes}</div>}
                      </td>
                      <td className="services-state-cell">
                        <ServiceStateTag state={service.state} />
                        {sub && <span className="services-sub">{sub}</span>}
                      </td>
                      <td className="services-notice">
                        {notice ? (
                          <>
                            <span className="services-notice-label">{t("Latest security notice", "Letzte Sicherheitsmeldung")}</span>
                            {notice.severity && SEVERITIES.has(notice.severity) && (
                              <SeverityTag severity={notice.severity as "critical" | "high" | "medium" | "low"}>
                                {severityLabel(notice.severity as "critical" | "high" | "medium" | "low", t)}
                              </SeverityTag>
                            )}{" "}
                            {noticeHref ? (
                              <a href={noticeHref} target="_blank" rel="noopener noreferrer" onClick={(e) => e.stopPropagation()}>
                                {notice.title}
                              </a>
                            ) : (
                              notice.title
                            )}
                            <span className="services-sub">
                              {[notice.cveIds.slice(0, 2).join(", "), formatDateOnly(notice.startedAt ?? notice.firstSeenAt)]
                                .filter(Boolean)
                                .join(" · ")}
                            </span>
                          </>
                        ) : (
                          <span className="inventory-systems-none">–</span>
                        )}
                      </td>
                      <td className="services-sources">
                        <div className="services-chips">
                          {sourceLabels(service, t).map((label) => <span key={label} className="chip">{label}</span>)}
                        </div>
                      </td>
                      <td className="inventory-cell-meta">{service.owner || <span className="inventory-systems-none">–</span>}</td>
                      <td className="inventory-cell-actions" onClick={(e) => e.stopPropagation()}>
                        <div className="inventory-actions">
                          <IconButton
                            label={t(`Check ${service.name} now`, `${service.name} jetzt prüfen`)}
                            onClick={() => void checkNow(service)}
                            disabled={checking === service.id}
                          >
                            <LuRefreshCw aria-hidden="true" className={checking === service.id ? "services-spin" : undefined} />
                          </IconButton>
                          <IconButton label={t(`Edit ${service.name}`, `${service.name} bearbeiten`)} onClick={() => setEditing(service)}>
                            <LuPencil aria-hidden="true" />
                          </IconButton>
                          <IconButton
                            label={t(`Stop following ${service.name}`, `${service.name} nicht mehr folgen`)}
                            className="inventory-delete"
                            onClick={() => setDeleteCandidate(service)}
                          >
                            <LuTrash2 aria-hidden="true" />
                          </IconButton>
                        </div>
                      </td>
                    </tr>
                    {open && (
                      <tr className="inventory-expansion-row">
                        <td colSpan={6}><ServiceDetail service={service} /></td>
                      </tr>
                    )}
                  </tbody>
                );
              })}
            </table>
          </div>
        )}
      </Section>

      {deleteCandidate && (
        <ConfirmDialog
          title={t(`Stop following ${deleteCandidate.name}?`, `${deleteCandidate.name} nicht mehr folgen?`)}
          message={t(
            "Hecate stops reading its sources and drops its history. Security notices already joined to advisory topics stay there.",
            "Hecate liest seine Quellen nicht mehr und verwirft den Verlauf. Sicherheitsmeldungen, die schon in Meldungs-Themen stehen, bleiben dort.",
          )}
          confirmLabel={t("Stop following", "Nicht mehr folgen")}
          onConfirm={() => remove(deleteCandidate)}
          onCancel={() => setDeleteCandidate(null)}
        />
      )}

      {editing && (
        <ServiceDialog
          editing={editing}
          followed={services}
          onClose={() => setEditing(null)}
          onSaved={async () => {
            setEditing(null);
            await onChanged();
          }}
        />
      )}
    </>
  );
};

type DetectState = { busy: boolean; result?: ServiceDetectResult; error?: string };

/** Follow a service or change one: catalogue, status page, components, security feeds, terms. */
const ServiceDialog = ({
  editing,
  followed,
  onClose,
  onSaved,
}: {
  editing: FollowedService | "new";
  followed: FollowedService[];
  onClose: () => void;
  onSaved: () => Promise<void>;
}) => {
  const { t } = useI18n();
  const { showToast } = useToastContext();
  const [form, setForm] = useState<ServiceForm>(editing === "new" ? EMPTY_SERVICE_FORM : formFromService(editing));
  const [catalog, setCatalog] = useState<ServiceCatalogEntry[]>([]);
  const [pageComponents, setPageComponents] = useState<ServiceComponentState[]>([]);
  const [statusCheck, setStatusCheck] = useState<DetectState>({ busy: false });
  const [feedChecks, setFeedChecks] = useState<Record<number, DetectState>>({});
  const [saving, setSaving] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  useEffect(() => {
    if (editing !== "new") {
      fetchFollowedService(editing.id)
        .then((service) => setPageComponents(service.pageComponents ?? []))
        .catch(() => undefined);
      return;
    }
    fetchServiceCatalog().then(setCatalog).catch(() => undefined);
  }, [editing]);

  const followedCatalog = new Set(followed.map((s) => s.catalogId).filter(Boolean));
  const offered = catalog.filter((entry) => !followedCatalog.has(entry.id));

  const pick = (entry: ServiceCatalogEntry) => {
    setForm({ ...formFromCatalog(entry), owner: form.owner, notes: form.notes, critical: form.critical });
    setStatusCheck({ busy: false });
    setFeedChecks({});
    setPageComponents([]);
    if (entry.status) void detectStatus(entry.status.url);
  };

  const detectStatus = async (url = form.statusUrl) => {
    if (!url.trim()) return;
    setStatusCheck({ busy: true });
    try {
      const result = await detectServiceSource(url.trim(), "status");
      setStatusCheck({ busy: false, result });
      if (result.ok) {
        setPageComponents(result.components);
        setForm((current) => ({
          ...current,
          statusUrl: result.url ?? current.statusUrl,
          statusAdapter: result.adapter ?? current.statusAdapter,
          name: current.name || result.pageName || "",
          components: current.components.filter((c) => result.components.some((p) => p.name === c)),
        }));
      }
    } catch (err) {
      setStatusCheck({ busy: false, error: describeError(err).detail || t("The check failed.", "Die Prüfung ist fehlgeschlagen.") });
    }
  };

  const checkFeed = async (index: number) => {
    const feed = form.securityFeeds[index];
    if (!feed?.url.trim()) return;
    setFeedChecks((c) => ({ ...c, [index]: { busy: true } }));
    try {
      const result = await detectServiceSource(feed.url.trim(), "security", feed.category);
      setFeedChecks((c) => ({ ...c, [index]: { busy: false, result } }));
      if (result.ok && result.url) setFeed(index, { url: result.url });
    } catch (err) {
      setFeedChecks((c) => ({ ...c, [index]: { busy: false, error: describeError(err).detail || "" } }));
    }
  };

  const setFeed = (index: number, patch: Partial<{ url: string; category: string | null }>) =>
    setForm((current) => ({
      ...current,
      securityFeeds: current.securityFeeds.map((feed, i) => (i === index ? { ...feed, ...patch } : feed)),
    }));

  const save = async () => {
    const input = inputFromForm(form);
    if (!input.name) {
      setFormError(t("A name is needed.", "Ein Name ist nötig."));
      return;
    }
    if (input.statusUrl && !statusCheck.result?.ok && editing !== "new" && editing.statusUrl !== input.statusUrl) {
      // A changed address is checked first, so its kind (API or feed) is known.
      await detectStatus(input.statusUrl);
    }
    setSaving(true);
    setFormError(null);
    try {
      if (editing === "new") {
        await followService(input);
        showToast(t(`Following ${input.name}.`, `${input.name} wird gefolgt.`), "success");
      } else {
        await updateFollowedService(editing.id, input);
        showToast(t(`${input.name} saved.`, `${input.name} gespeichert.`), "success");
      }
      await onSaved();
    } catch (err) {
      const described = describeError(err);
      setFormError(
        described.status === 409
          ? t("You already follow a service of this name.", "Einem Dienst dieses Namens folgen Sie schon.")
          : described.detail || t("Saving failed.", "Speichern fehlgeschlagen."),
      );
    } finally {
      setSaving(false);
    }
  };

  const status = statusCheck.result;
  const componentOptions = pageComponents.map((c) => ({ value: c.name, label: c.name, hint: c.status.replace(/_/g, " ") }));

  return (
    <div className="dialog-overlay" role="presentation" onClick={onClose}>
      <div
        className="dialog dialog--wide inventory-dialog"
        role="dialog"
        aria-modal="true"
        aria-labelledby="service-dialog-title"
        onClick={(e) => e.stopPropagation()}
        onKeyDown={(e) => {
          if (e.key === "Escape") onClose();
        }}
      >
        <div className="dialog-head">
          <h3 id="service-dialog-title">
            {editing === "new" ? t("Follow service", "Dienst folgen") : t(`Edit ${editing.name}`, `${editing.name} bearbeiten`)}
          </h3>
          <button type="button" className="dialog-close" onClick={onClose} aria-label={t("Close", "Schließen")}>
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
          {editing === "new" && offered.length > 0 && (
            <fieldset className="inventory-field inventory-field--full services-catalog">
              <legend className="inventory-label">{t("Known services", "Bekannte Dienste")}</legend>
              <div className="services-catalog-list">
                {offered.map((entry) => (
                  <button
                    key={entry.id}
                    type="button"
                    className="services-catalog-item"
                    aria-pressed={form.catalogId === entry.id}
                    onClick={() => pick(entry)}
                  >
                    {entry.name}
                  </button>
                ))}
              </div>
              {form.catalogId && catalog.find((c) => c.id === form.catalogId)?.note && (
                <p className="inventory-systems-hint">{catalog.find((c) => c.id === form.catalogId)?.note}</p>
              )}
            </fieldset>
          )}
          <div className="inventory-field">
            <label className="inventory-label" htmlFor="service-name">{t("Name", "Name")}</label>
            <input
              id="service-name"
              type="text"
              className="inventory-input"
              value={form.name}
              onChange={(e) => setForm({ ...form, name: e.target.value })}
              placeholder="GitHub"
            />
          </div>
          <div className="inventory-field">
            <label className="inventory-label" htmlFor="service-owner">{t("Owner", "Verantwortlich")}</label>
            <input
              id="service-owner"
              type="text"
              className="inventory-input"
              value={form.owner}
              onChange={(e) => setForm({ ...form, owner: e.target.value })}
            />
          </div>

          <div className="inventory-field inventory-field--full">
            <label className="inventory-label" htmlFor="service-status-url">{t("Status page", "Statusseite")}</label>
            <div className="services-url-row">
              <input
                id="service-status-url"
                type="url"
                className="inventory-input"
                value={form.statusUrl}
                onChange={(e) => {
                  setForm({ ...form, statusUrl: e.target.value });
                  setStatusCheck({ busy: false });
                }}
                placeholder="https://www.githubstatus.com"
                aria-describedby="service-status-hint"
              />
              <button
                type="button"
                className="btn"
                onClick={() => void detectStatus()}
                disabled={!form.statusUrl.trim() || statusCheck.busy}
                aria-busy={statusCheck.busy || undefined}
              >
                <BusyLabel busy={statusCheck.busy}>{t("Detect", "Erkennen")}</BusyLabel>
              </button>
            </div>
            <p id="service-status-hint" className="inventory-systems-hint" role="status">
              {status?.ok
                ? status.adapter === "feed"
                  ? t(`Status feed found: ${status.items} entries.`, `Status-Feed gefunden: ${status.items} Einträge.`)
                  : t(
                    `${status.pageName ?? "Status page"} (${status.provider ?? "Statuspage API"}): ${status.components.length} components, open incidents: ${status.openIncidents}.`,
                    `${status.pageName ?? "Statusseite"} (${status.provider ?? "Statuspage-API"}): ${status.components.length} Komponenten, offene Störungen: ${status.openIncidents}.`,
                  )
                : status
                ? sourceError(status.errorKind, status.error, t)
                : statusCheck.error
                ? statusCheck.error
                : t(
                  "The public status page, or its RSS/Atom feed. Optional.",
                  "Die öffentliche Statusseite oder ihr RSS-/Atom-Feed. Optional.",
                )}
            </p>
          </div>

          {form.statusUrl.trim() && componentOptions.length > 0 && (
            <div className="inventory-field inventory-field--full">
              <ChecklistPicker
                id="service-components"
                legend={t("Components you use (none = all)", "Genutzte Komponenten (keine = alle)")}
                options={componentOptions}
                selected={form.components}
                onChange={(components) => setForm({ ...form, components })}
                filterPlaceholder={t("Filter components…", "Komponenten filtern…")}
                emptyText={t("No component matches.", "Keine Komponente passt.")}
              />
            </div>
          )}

          <fieldset className="inventory-field inventory-field--full services-feeds">
            <legend className="inventory-label">{t("Security notices", "Sicherheitsmeldungen")}</legend>
            {form.securityFeeds.map((feed, index) => {
              const check = feedChecks[index];
              return (
                <div key={index} className="services-feed">
                  <input
                    type="url"
                    className="inventory-input"
                    aria-label={t(`Feed ${index + 1} address`, `Adresse von Feed ${index + 1}`)}
                    value={feed.url}
                    placeholder="https://blog.example.com/feed/"
                    onChange={(e) => {
                      setFeed(index, { url: e.target.value });
                      setFeedChecks((c) => ({ ...c, [index]: { busy: false } }));
                    }}
                  />
                  <input
                    type="text"
                    className="inventory-input services-feed-category"
                    aria-label={t(`Feed ${index + 1} category`, `Kategorie von Feed ${index + 1}`)}
                    value={feed.category ?? ""}
                    placeholder={t("Category (optional)", "Kategorie (optional)")}
                    list={`service-feed-categories-${index}`}
                    onChange={(e) => setFeed(index, { category: e.target.value || null })}
                  />
                  <datalist id={`service-feed-categories-${index}`}>
                    {(check?.result?.categories ?? []).map((c) => <option key={c} value={c} />)}
                  </datalist>
                  <button
                    type="button"
                    className="btn"
                    onClick={() => void checkFeed(index)}
                    disabled={!feed.url.trim() || check?.busy}
                    aria-busy={check?.busy || undefined}
                  >
                    <BusyLabel busy={Boolean(check?.busy)}>{t("Check", "Prüfen")}</BusyLabel>
                  </button>
                  <IconButton
                    label={t(`Remove feed ${index + 1}`, `Feed ${index + 1} entfernen`)}
                    onClick={() =>
                      setForm({ ...form, securityFeeds: form.securityFeeds.filter((_, i) => i !== index) })
                    }
                  >
                    <LuTrash2 aria-hidden="true" />
                  </IconButton>
                  {(check?.result || check?.error) && (
                    <p className="inventory-systems-hint services-feed-result" role="status">
                      {check.result?.ok
                        ? feed.category
                          ? t(
                            `${check.result.items} entries, ${check.result.matchingItems} in “${feed.category}”. Latest: ${check.result.latestTitle ?? "–"}`,
                            `${check.result.items} Einträge, ${check.result.matchingItems} in „${feed.category}“. Neuester: ${check.result.latestTitle ?? "–"}`,
                          )
                          : t(
                            `${check.result.items} entries. Latest: ${check.result.latestTitle ?? "–"}`,
                            `${check.result.items} Einträge. Neuester: ${check.result.latestTitle ?? "–"}`,
                          )
                        : check.result
                        ? sourceError(check.result.errorKind, check.result.error, t)
                        : check.error}
                    </p>
                  )}
                </div>
              );
            })}
            {form.securityFeeds.length < 5 && (
              <button
                type="button"
                className="btn services-add-feed"
                onClick={() => setForm({ ...form, securityFeeds: [...form.securityFeeds, { url: "", category: null }] })}
              >
                <LuPlus aria-hidden="true" />
                {t("Add feed", "Feed hinzufügen")}
              </button>
            )}
          </fieldset>

          <div className="inventory-field inventory-field--full">
            <label className="inventory-label" htmlFor="service-terms">{t("Look for in CERT advisories", "In CERT-Meldungen suchen nach")}</label>
            <input
              id="service-terms"
              type="text"
              className="inventory-input"
              value={form.terms}
              onChange={(e) => setForm({ ...form, terms: e.target.value })}
              placeholder={form.name || "GitHub, github.com"}
              aria-describedby="service-terms-hint"
            />
            <p id="service-terms-hint" className="inventory-systems-hint">
              {t("Comma-separated, whole words. Empty: the name.", "Durch Komma getrennt, ganze Wörter. Leer: der Name.")}
            </p>
          </div>
          <label className="inventory-field inventory-field--full services-critical-field">
            <input type="checkbox" checked={form.critical} onChange={(e) => setForm({ ...form, critical: e.target.checked })} />
            <span>
              {t(
                "Business critical: every incident of it shows under Needs attention",
                "Geschäftskritisch: jede Störung erscheint unter Handlungsbedarf",
              )}
            </span>
          </label>
          <div className="inventory-field inventory-field--full">
            <label className="inventory-label" htmlFor="service-notes">{t("Notes", "Notizen")}</label>
            <textarea
              id="service-notes"
              className="inventory-input"
              rows={2}
              value={form.notes}
              onChange={(e) => setForm({ ...form, notes: e.target.value })}
            />
          </div>
          {formError && <p className="inventory-systems-error inventory-field--full" role="alert">{formError}</p>}
          <div className="dialog-actions inventory-dialog-actions inventory-field--full">
            <button type="button" className="btn" onClick={onClose} disabled={saving}>
              {t("Cancel", "Abbrechen")}
            </button>
            <button type="submit" className="btn btn-primary" disabled={saving} aria-busy={saving || undefined}>
              <BusyLabel busy={saving}>{editing === "new" ? t("Follow", "Folgen") : t("Save", "Speichern")}</BusyLabel>
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};
