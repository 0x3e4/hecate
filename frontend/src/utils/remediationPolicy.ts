import type { RemediationPolicy, RemediationRule, RemediationTier } from "../api/remediation";
import { TIERS } from "./fixFirst";

export const MAX_DAYS = 3650;
export const MAX_RULES = 20;

export type DaysDraft = Record<RemediationTier, string>;

export interface RuleDraft {
  /** Stable React key; the server id travels in ``id``. */
  key: string;
  id: string | null;
  name: string;
  groups: string;
  environments: string;
  exposure: "" | "internet" | "internal";
  days: DaysDraft;
}

export interface PolicyDraft {
  days: DaysDraft;
  internetStepUp: boolean;
  rules: RuleDraft[];
}

export type RuleProblem = "name" | "condition" | "days";

let counter = 0;
const nextKey = () => `rule-${++counter}`;

/** "prod/dmz, kunde-*; dev" -> ["prod/dmz", "kunde-*", "dev"] (trimmed, duplicates dropped, case kept). */
export const splitList = (value: string): string[] => {
  const out: string[] = [];
  for (const part of value.split(/[,;\n]/)) {
    const text = part.trim();
    if (text && !out.some((o) => o.toLowerCase() === text.toLowerCase())) out.push(text);
  }
  return out;
};

const daysDraft = (days: Partial<Record<RemediationTier, number | null>>): DaysDraft =>
  Object.fromEntries(TIERS.map((tier) => [tier, days[tier] == null ? "" : String(days[tier])])) as DaysDraft;

export const emptyRule = (): RuleDraft => ({
  key: nextKey(),
  id: null,
  name: "",
  groups: "",
  environments: "",
  exposure: "",
  days: daysDraft({}),
});

export const draftFromPolicy = (policy: RemediationPolicy): PolicyDraft => ({
  days: daysDraft(policy.days),
  internetStepUp: policy.internetStepUp,
  rules: policy.rules.map((rule) => ({
    key: nextKey(),
    id: rule.id,
    name: rule.name,
    groups: rule.groups.join(", "),
    environments: rule.environments.join(", "),
    exposure: rule.exposure ?? "",
    days: daysDraft(rule.days),
  })),
});

/** A day count, or null for an empty field; NaN when the text is no whole number in range. */
const parseDays = (value: string): number | null => {
  const text = value.trim();
  if (!text) return null;
  const n = Number(text);
  return Number.isInteger(n) && n >= 1 && n <= MAX_DAYS ? n : Number.NaN;
};

export const ruleProblems = (rule: RuleDraft): RuleProblem[] => {
  const problems: RuleProblem[] = [];
  if (!rule.name.trim()) problems.push("name");
  if (!splitList(rule.groups).length && !splitList(rule.environments).length && !rule.exposure) problems.push("condition");
  if (TIERS.some((tier) => Number.isNaN(parseDays(rule.days[tier])))) problems.push("days");
  return problems;
};

export const defaultDaysValid = (days: DaysDraft): boolean =>
  TIERS.every((tier) => {
    const n = parseDays(days[tier]);
    return n !== null && !Number.isNaN(n);
  });

/** The policy to save, or null while anything is invalid. */
export const policyFromDraft = (draft: PolicyDraft): RemediationPolicy | null => {
  if (!defaultDaysValid(draft.days) || draft.rules.some((rule) => ruleProblems(rule).length > 0)) return null;
  const rules: RemediationRule[] = draft.rules.map((rule) => ({
    id: rule.id,
    name: rule.name.trim(),
    groups: splitList(rule.groups).map((g) => g.replace(/^\/+|\/+$/g, "")).filter(Boolean),
    environments: splitList(rule.environments),
    exposure: rule.exposure || null,
    days: Object.fromEntries(
      TIERS.flatMap((tier) => {
        const n = parseDays(rule.days[tier]);
        return n === null ? [] : [[tier, n]];
      }),
    ),
  }));
  return {
    days: Object.fromEntries(TIERS.map((tier) => [tier, parseDays(draft.days[tier]) as number])) as RemediationPolicy["days"],
    internetStepUp: draft.internetStepUp,
    rules,
  };
};

/** Same content? Keys and server ids aside, for the Save button. */
export const samePolicy = (a: RemediationPolicy | null, b: RemediationPolicy | null): boolean => {
  if (!a || !b) return false;
  const strip = (p: RemediationPolicy) => ({ ...p, rules: p.rules.map((rule) => ({ ...rule, id: null })) });
  return JSON.stringify(strip(a)) === JSON.stringify(strip(b));
};

export const moveRule = (rules: RuleDraft[], index: number, by: -1 | 1): RuleDraft[] => {
  const target = index + by;
  if (target < 0 || target >= rules.length) return rules;
  const next = [...rules];
  [next[index], next[target]] = [next[target], next[index]];
  return next;
};
