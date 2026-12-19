import type { FollowedServiceInput } from "../api/services";
import type {
  FollowedService,
  ServiceCatalogEntry,
  ServiceCsafSourceOption,
  ServiceEvent,
  ServiceSecurityFeed,
  ServiceState,
  ServiceStatusAdapter,
} from "../types";

type Translate = (en: string, de: string) => string;

/** Worst first; unknown (no readable status page) is not a disruption. */
const STATE_RANK: Record<ServiceState, number> = {
  critical: 5, major: 4, minor: 3, maintenance: 2, unknown: 1, operational: 0,
};

export const stateLabel = (state: ServiceState, t: Translate): string => {
  switch (state) {
    case "critical": return t("Major outage", "Größere Störung");
    case "major": return t("Partial outage", "Teilstörung");
    case "minor": return t("Degraded", "Beeinträchtigt");
    case "maintenance": return t("Maintenance", "Wartung");
    case "operational": return t("Operational", "Betriebsbereit");
    default: return t("Unknown", "Unbekannt");
  }
};

/** A disruption: something is broken right now (maintenance is planned, unknown is no news). */
export const isDisrupted = (state: ServiceState): boolean => state === "minor" || state === "major" || state === "critical";

/** The state an event stands for in the history: its impact while open, its kind otherwise. */
export const eventState = (event: ServiceEvent): ServiceState => {
  if (event.kind === "maintenance") return "maintenance";
  if (event.kind !== "incident") return "unknown";
  if (event.impact === "critical" || event.impact === "major" || event.impact === "minor") return event.impact;
  return "minor";
};

const STATUS_DE: Record<string, string> = {
  investigating: "Untersuchung",
  identified: "Ursache gefunden",
  monitoring: "Beobachtung",
  resolved: "Behoben",
  postmortem: "Nachbetrachtung",
  scheduled: "Geplant",
  "in progress": "Läuft",
  in_progress: "Läuft",
  verifying: "Prüfung",
  completed: "Abgeschlossen",
  complete: "Abgeschlossen",
};

/** An event's status word as the page says it ("in_progress" → "In progress"). */
export const eventStatusLabel = (status: string | null | undefined, t: Translate): string => {
  if (!status) return "";
  const key = status.toLowerCase();
  const english = key.replace(/_/g, " ");
  return t(english.charAt(0).toUpperCase() + english.slice(1), STATUS_DE[key] ?? english);
};

export const eventKindLabel = (kind: ServiceEvent["kind"], t: Translate): string => {
  switch (kind) {
    case "incident": return t("Incident", "Störung");
    case "maintenance": return t("Maintenance", "Wartung");
    case "security": return t("Security notice", "Sicherheitsmeldung");
    default: return t("Mention", "Erwähnung");
  }
};

export interface ServiceFilters {
  query: string;
  /** "" = all, "disrupted" = minor/major/critical. */
  state: "" | "disrupted" | "maintenance" | "operational" | "unknown";
  /** Only services with a security notice or a mention in 30 days. */
  withNews?: boolean;
}

export const matchesServiceFilters = (service: FollowedService, filters: ServiceFilters): boolean => {
  const query = filters.query.trim().toLowerCase();
  if (query) {
    const hay = [service.name, service.vendor, service.owner, service.notes, ...service.components]
      .filter(Boolean)
      .join(" ")
      .toLowerCase();
    if (!query.split(/\s+/).every((word) => hay.includes(word))) return false;
  }
  if (filters.state === "disrupted" && !isDisrupted(service.state)) return false;
  if (filters.state && filters.state !== "disrupted" && service.state !== filters.state) return false;
  if (filters.withNews && service.security30d + service.mentions30d === 0) return false;
  return true;
};

/** Worst state first, business-critical ones first within a state, then by name. */
export const sortServices = (services: FollowedService[]): FollowedService[] =>
  [...services].sort(
    (a, b) =>
      STATE_RANK[b.state] - STATE_RANK[a.state] ||
      Number(b.critical) - Number(a.critical) ||
      a.name.localeCompare(b.name, undefined, { sensitivity: "base" }),
  );

export interface ServiceStats {
  total: number;
  disrupted: number;
  maintenance: number;
  security30d: number;
  mentions30d: number;
}

export const serviceStats = (services: FollowedService[]): ServiceStats => ({
  total: services.length,
  disrupted: services.filter((s) => isDisrupted(s.state)).length,
  maintenance: services.filter((s) => s.state === "maintenance" || s.upcomingEvents.length > 0).length,
  security30d: services.reduce((sum, s) => sum + s.security30d, 0),
  mentions30d: services.reduce((sum, s) => sum + s.mentions30d, 0),
});

export const hostOf = (url: string | null | undefined): string => {
  if (!url) return "";
  try {
    return new URL(url).host.replace(/^www\./, "");
  } catch {
    return url;
  }
};

/** An outside link, only as an http(s) address (the backend checks it too). */
export const safeHref = (url: string | null | undefined): string | undefined =>
  url && /^https?:\/\//i.test(url) ? url : undefined;

/** The service's sources as short labels for the list. */
export const sourceLabels = (service: FollowedService, t: Translate): string[] => {
  const labels: string[] = [];
  if (service.statusUrl) {
    labels.push(service.statusAdapter === "feed" ? t("Status feed", "Status-Feed") : t("Status page", "Statusseite"));
  }
  for (const feed of service.securityFeeds) {
    labels.push(feed.category ? `${hostOf(feed.url)}: ${feed.category}` : t("Security feed", "Sicherheitsfeed"));
  }
  for (const link of service.csafSources ?? []) {
    labels.push(`CSAF: ${link.sourceName ?? t("removed source", "entfernte Quelle")}`);
  }
  labels.push(t("CERT mentions", "CERT-Erwähnungen"));
  return labels;
};

/** Comma- or line-separated words, trimmed and without repeats (case ignored). */
export const parseList = (text: string): string[] => {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const part of text.split(/[,\n]/)) {
    const value = part.trim().replace(/\s+/g, " ");
    if (value && !seen.has(value.toLowerCase())) {
      seen.add(value.toLowerCase());
      out.push(value);
    }
  }
  return out;
};

export interface ServiceForm {
  name: string;
  catalogId: string | null;
  vendor: string;
  statusUrl: string;
  statusAdapter: ServiceStatusAdapter | null;
  components: string[];
  securityFeeds: ServiceSecurityFeed[];
  /** Products as typed (comma-separated). */
  csafSources: { sourceId: string; products: string }[];
  terms: string;
  owner: string;
  notes: string;
  critical: boolean;
}

export const EMPTY_SERVICE_FORM: ServiceForm = {
  name: "", catalogId: null, vendor: "", statusUrl: "", statusAdapter: null, components: [],
  securityFeeds: [], csafSources: [], terms: "", owner: "", notes: "", critical: false,
};

/**
 * The form for a catalogue entry. Its CSAF products are only filled in when a
 * configured source comes from the entry's provider preset.
 */
export const formFromCatalog = (entry: ServiceCatalogEntry, csafSources: ServiceCsafSourceOption[] = []): ServiceForm => ({
  ...EMPTY_SERVICE_FORM,
  csafSources: entry.csaf
    ? csafSources
      .filter((source) => source.presetId === entry.csaf?.preset)
      .slice(0, 1)
      .map((source) => ({ sourceId: source.id, products: entry.csaf?.products.join(", ") ?? "" }))
    : [],
  name: entry.name,
  catalogId: entry.id,
  vendor: entry.vendor ?? "",
  statusUrl: entry.status?.url ?? "",
  statusAdapter: entry.status?.adapter ?? null,
  securityFeeds: entry.securityFeeds.map((feed) => ({ url: feed.url, category: feed.category ?? null })),
  terms: entry.terms.join(", "),
});

export const formFromService = (service: FollowedService): ServiceForm => ({
  name: service.name,
  catalogId: service.catalogId ?? null,
  vendor: service.vendor ?? "",
  statusUrl: service.statusUrl ?? "",
  statusAdapter: service.statusAdapter ?? null,
  components: [...service.components],
  securityFeeds: service.securityFeeds.map((feed) => ({ url: feed.url, category: feed.category ?? null })),
  csafSources: (service.csafSources ?? []).map((link) => ({ sourceId: link.sourceId, products: link.products.join(", ") })),
  terms: service.terms.join(", "),
  owner: service.owner ?? "",
  notes: service.notes ?? "",
  critical: service.critical,
});

/** What to send: blank fields as null, feeds without a URL dropped, no status adapter without a URL. */
export const inputFromForm = (form: ServiceForm): FollowedServiceInput & { name: string } => {
  const statusUrl = form.statusUrl.trim();
  return {
    name: form.name.trim(),
    catalogId: form.catalogId,
    vendor: form.vendor.trim() || null,
    statusUrl: statusUrl || null,
    statusAdapter: statusUrl ? form.statusAdapter ?? "statuspage" : null,
    components: statusUrl ? form.components : [],
    securityFeeds: form.securityFeeds
      .map((feed) => ({ url: feed.url.trim(), category: feed.category?.trim() || null }))
      .filter((feed) => feed.url),
    csafSources: form.csafSources
      .filter((link) => link.sourceId)
      .map((link) => ({ sourceId: link.sourceId, products: parseList(link.products) })),
    terms: parseList(form.terms),
    owner: form.owner.trim() || null,
    notes: form.notes.trim() || null,
    critical: form.critical,
  };
};

const DAY_MS = 24 * 60 * 60 * 1000;

export interface ServiceAttentionRow {
  service: FollowedService;
  event: ServiceEvent;
  reason: "outage" | "security";
}

/**
 * What a followed service puts under Needs attention: an open incident of a major or
 * critical impact, or of any impact on a business-critical service, that touches the
 * followed components; and a security notice of the last `days` days that names a CVE
 * or carries a high or critical severity. Outages first, then newest first.
 */
export const serviceAttentionRows = (
  services: FollowedService[],
  now: Date = new Date(),
  days = 7,
): ServiceAttentionRow[] => {
  const rows: ServiceAttentionRow[] = [];
  for (const service of services) {
    for (const event of service.openEvents) {
      if (event.kind !== "incident" || !event.affectsFollowed) continue;
      const state = eventState(event);
      if (state === "major" || state === "critical" || service.critical) rows.push({ service, event, reason: "outage" });
    }
    const notice = service.lastSecurity;
    if (notice) {
      const at = Date.parse(notice.startedAt ?? notice.firstSeenAt ?? "");
      const recent = Number.isFinite(at) && now.getTime() - at <= days * DAY_MS;
      const weighty = notice.cveIds.length > 0 || notice.severity === "high" || notice.severity === "critical";
      if (recent && weighty) rows.push({ service, event: notice, reason: "security" });
    }
  }
  const time = (row: ServiceAttentionRow) => Date.parse(row.event.startedAt ?? row.event.firstSeenAt ?? "") || 0;
  return rows.sort((a, b) => (a.reason === b.reason ? time(b) - time(a) : a.reason === "outage" ? -1 : 1));
};

