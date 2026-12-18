import { describe, expect, it } from "vitest";

import type { FollowedService, NotificationRule } from "../types";
import { serviceRuleDescription, serviceRuleEvents } from "./serviceRules";

const t = (en: string) => en;
const rule = (overrides: Partial<NotificationRule>): NotificationRule => ({
  id: "r", name: "r", enabled: true, ruleType: "service", appriseTag: "all", eventTypes: [],
  createdAt: "", updatedAt: "", ...overrides,
});
const github = { id: "s1", name: "GitHub" } as FollowedService;

describe("service rules", () => {
  it("keeps only service events, in form order", () => {
    expect(serviceRuleEvents(["service_security", "scan_completed", "service_incident"])).toEqual([
      "service_incident",
      "service_security",
    ]);
  });

  it("describes events and scope", () => {
    expect(serviceRuleDescription(rule({
      eventTypes: ["service_incident", "service_security"], serviceIds: ["s1"], serviceMinImpact: "major",
      scanSeverityThreshold: "high",
    }), [github], t)).toBe("Incidents, Security notices; GitHub, impact >= major, start and end, >= high");
    expect(serviceRuleDescription(rule({ eventTypes: ["service_mention"], serviceIds: ["gone"] }), [github], t))
      .toBe("Named in a CERT advisory; 1 services");
    expect(serviceRuleDescription(rule({ eventTypes: ["service_maintenance"], serviceNotifyOn: "start" }), [], t))
      .toBe("Maintenance; start only");
  });
});
