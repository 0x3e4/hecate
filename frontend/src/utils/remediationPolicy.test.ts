import { describe, expect, it } from "vitest";

import type { RemediationPolicy } from "../api/remediation";
import { draftFromPolicy, emptyRule, moveRule, policyFromDraft, ruleProblems, samePolicy, splitList } from "./remediationPolicy";

const policy: RemediationPolicy = {
  days: { kev: 7, critical: 15, high: 30, medium: 90, low: 180 },
  internetStepUp: true,
  rules: [{ id: "a", name: "DMZ", groups: ["prod/dmz"], environments: [], exposure: null, days: { critical: 3 } }],
};

describe("remediation policy draft", () => {
  it("splits lists and drops duplicates", () => {
    expect(splitList(" prod/dmz, kunde-*; PROD/DMZ\ndev ,")).toEqual(["prod/dmz", "kunde-*", "dev"]);
  });

  it("round-trips a policy unchanged", () => {
    const back = policyFromDraft(draftFromPolicy(policy));
    expect(back).toEqual(policy);
    expect(samePolicy(back, policy)).toBe(true);
  });

  it("leaves empty rule days out and trims group slashes", () => {
    const draft = draftFromPolicy(policy);
    draft.rules[0].groups = "/prod/dmz/, dev";
    draft.rules[0].days.high = "7";
    expect(policyFromDraft(draft)?.rules[0]).toMatchObject({ groups: ["prod/dmz", "dev"], days: { critical: 3, high: 7 } });
  });

  it("names what is missing in a rule", () => {
    const rule = emptyRule();
    expect(ruleProblems(rule)).toEqual(["name", "condition"]);
    rule.name = "Prod";
    rule.exposure = "internet";
    rule.days.kev = "0";
    expect(ruleProblems(rule)).toEqual(["days"]);
    rule.days.kev = "";
    expect(ruleProblems(rule)).toEqual([]);
  });

  it("refuses to save while defaults or a rule are invalid", () => {
    const draft = draftFromPolicy(policy);
    draft.days.low = "";
    expect(policyFromDraft(draft)).toBeNull();
    const other = draftFromPolicy(policy);
    other.rules.push(emptyRule());
    expect(policyFromDraft(other)).toBeNull();
  });

  it("moves rules within bounds", () => {
    const draft = draftFromPolicy({ ...policy, rules: [...policy.rules, { ...policy.rules[0], id: "b", name: "Dev" }] });
    expect(moveRule(draft.rules, 1, -1).map((r) => r.name)).toEqual(["Dev", "DMZ"]);
    expect(moveRule(draft.rules, 0, -1)).toBe(draft.rules);
  });
});
