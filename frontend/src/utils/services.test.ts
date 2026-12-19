import { describe, expect, it } from "vitest";

import type { FollowedService, ServiceEvent } from "../types";
import {
  EMPTY_SERVICE_FORM,
  eventState,
  eventStatusLabel,
  formFromCatalog,
  inputFromForm,
  matchesServiceFilters,
  parseList,
  serviceAttentionRows,
  serviceStats,
  sortServices,
  sourceLabels,
} from "./services";

const t = (en: string) => en;
const de = (_en: string, german: string) => german;

const event = (overrides: Partial<ServiceEvent>): ServiceEvent => ({
  id: "e", serviceId: "s", kind: "incident", title: "Incident", components: [], cveIds: [],
  latestUpdate: "", resolved: false, open: true, upcoming: false, affectsFollowed: true, ...overrides,
});

const service = (overrides: Partial<FollowedService>): FollowedService => ({
  id: overrides.name ?? "s", name: "s", components: [], securityFeeds: [], csafSources: [], terms: [], critical: false,
  state: "operational", feeds: [], openEvents: [], upcomingEvents: [], security30d: 0, mentions30d: 0,
  ...overrides,
});

describe("service state", () => {
  it("reads an event's state from its impact, a maintenance as maintenance", () => {
    expect(eventState(event({ impact: "critical" }))).toBe("critical");
    expect(eventState(event({ impact: null }))).toBe("minor");
    expect(eventState(event({ kind: "maintenance" }))).toBe("maintenance");
    expect(eventState(event({ kind: "security" }))).toBe("unknown");
  });

  it("names a status word in both languages", () => {
    expect(eventStatusLabel("in_progress", t)).toBe("In progress");
    expect(eventStatusLabel("identified", de)).toBe("Ursache gefunden");
    expect(eventStatusLabel("Something new", de)).toBe("something new");
    expect(eventStatusLabel(null, t)).toBe("");
  });

  it("sorts the worst first, critical services first within a state", () => {
    const sorted = sortServices([
      service({ name: "Zoom" }),
      service({ name: "Okta", state: "unknown", critical: true }),
      service({ name: "Slack", state: "major" }),
      service({ name: "GitHub", state: "major", critical: true }),
      service({ name: "Cloudflare", state: "maintenance" }),
    ]);
    expect(sorted.map((s) => s.name)).toEqual(["GitHub", "Slack", "Cloudflare", "Okta", "Zoom"]);
  });

  it("counts disruptions, maintenances and notices", () => {
    const stats = serviceStats([
      service({ state: "minor", security30d: 2 }),
      service({ state: "maintenance" }),
      service({ upcomingEvents: [event({ kind: "maintenance", upcoming: true })], mentions30d: 1 }),
    ]);
    expect(stats).toEqual({ total: 3, disrupted: 1, maintenance: 2, security30d: 2, mentions30d: 1 });
  });
});

describe("filters", () => {
  const github = service({ name: "GitHub", owner: "Platform", state: "major", components: ["Actions"] });
  it("searches name, owner and components word by word", () => {
    expect(matchesServiceFilters(github, { query: "platform actions", state: "" })).toBe(true);
    expect(matchesServiceFilters(github, { query: "okta", state: "" })).toBe(false);
  });
  it("groups minor, major and critical as disrupted", () => {
    expect(matchesServiceFilters(github, { query: "", state: "disrupted" })).toBe(true);
    expect(matchesServiceFilters(github, { query: "", state: "operational" })).toBe(false);
    expect(matchesServiceFilters(github, { query: "", state: "", withNews: true })).toBe(false);
  });
});

describe("form", () => {
  it("fills a catalogue entry and sends it back cleaned", () => {
    const form = formFromCatalog({
      id: "github", name: "GitHub", vendor: "github",
      status: { url: "https://www.githubstatus.com", adapter: "statuspage" },
      securityFeeds: [{ url: "https://blog.github.com/feed/", category: "Security" }], terms: ["GitHub"],
    });
    const input = inputFromForm({ ...form, owner: "  ", components: ["Actions"], securityFeeds: [...form.securityFeeds, { url: " " }] });
    expect(input).toMatchObject({
      name: "GitHub", catalogId: "github", statusAdapter: "statuspage", components: ["Actions"], owner: null,
      securityFeeds: [{ url: "https://blog.github.com/feed/", category: "Security" }], terms: ["GitHub"],
    });
  });

  it("drops the adapter and components without a status URL", () => {
    const input = inputFromForm({ ...EMPTY_SERVICE_FORM, name: "Personio", statusAdapter: "feed", components: ["x"] });
    expect(input.statusUrl).toBeNull();
    expect(input.statusAdapter).toBeNull();
    expect(input.components).toEqual([]);
  });

  it("takes a catalogue entry's CSAF products only when its provider is a configured source", () => {
    const entry = {
      id: "microsoft-365", name: "Microsoft 365", securityFeeds: [], terms: [],
      csaf: { preset: "microsoft", products: ["Teams", "Entra ID"] },
    };
    expect(formFromCatalog(entry, []).csafSources).toEqual([]);
    const form = formFromCatalog(entry, [
      { id: "src-cisco", name: "Cisco", presetId: "cisco", documents: 3 },
      { id: "src-msrc", name: "MSRC", presetId: "microsoft", documents: 9 },
    ]);
    expect(form.csafSources).toEqual([{ sourceId: "src-msrc", products: "Teams, Entra ID" }]);
    const input = inputFromForm({ ...form, csafSources: [...form.csafSources, { sourceId: "", products: "x" }] });
    expect(input.csafSources).toEqual([{ sourceId: "src-msrc", products: ["Teams", "Entra ID"] }]);
  });

  it("splits a list on commas and lines without repeats", () => {
    expect(parseList("GitHub, github.com\nGITHUB,, ")).toEqual(["GitHub", "github.com"]);
  });

  it("labels the sources", () => {
    const labels = sourceLabels(service({
      statusUrl: "https://www.githubstatus.com", statusAdapter: "statuspage",
      securityFeeds: [{ url: "https://blog.github.com/feed/", category: "Security" }],
    }), t);
    expect(labels).toEqual(["Status page", "blog.github.com: Security", "CERT mentions"]);
    expect(sourceLabels(service({ csafSources: [{ sourceId: "x", products: [], sourceName: "MSRC" }] }), t))
      .toEqual(["CSAF: MSRC", "CERT mentions"]);
  });
});

describe("attention", () => {
  const now = new Date("2026-12-18T12:00:00Z");
  it("lists major outages, outages of critical services and weighty recent notices", () => {
    const rows = serviceAttentionRows([
      service({ name: "Slack", openEvents: [event({ impact: "minor" })] }),
      service({ name: "GitHub", openEvents: [event({ impact: "major", startedAt: "2026-12-18T11:00:00Z" })] }),
      service({ name: "Okta", critical: true, openEvents: [event({ impact: "minor", affectsFollowed: false })] }),
      service({ name: "Zoom", critical: true, openEvents: [event({ impact: "minor" })] }),
      service({ name: "Cloudflare", lastSecurity: event({ kind: "security", cveIds: ["CVE-2026-1"], startedAt: "2026-12-16T00:00:00Z" }) }),
      service({ name: "Old", lastSecurity: event({ kind: "security", severity: "critical", startedAt: "2026-11-01T00:00:00Z" }) }),
      service({ name: "Plain", lastSecurity: event({ kind: "security", startedAt: "2026-12-17T00:00:00Z" }) }),
    ], now);
    expect(rows.map((r) => `${r.reason}:${r.service.name}`)).toEqual(["outage:GitHub", "outage:Zoom", "security:Cloudflare"]);
  });
});
