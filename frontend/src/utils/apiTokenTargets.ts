import type { ApiTokenScope } from "../types";

/** The scopes that write into a scan target, and so the ones target patterns limit (backend TARGET_SCOPES). */
export const TARGET_SCOPES: readonly ApiTokenScope[] = ["scan:submit", "sbom:import"];

export const MAX_TARGET_PATTERNS = 20;

export const limitsTargets = (scopes: readonly ApiTokenScope[]): boolean =>
  scopes.some((scope) => TARGET_SCOPES.includes(scope));

/** One pattern per line: trimmed, blanks and repeats dropped; null when nothing is left (any target). */
export const parseTargetPatterns = (text: string): string[] | null => {
  const kept: string[] = [];
  for (const line of text.split(/\r?\n/)) {
    const pattern = line.trim();
    if (pattern && !kept.includes(pattern)) kept.push(pattern);
  }
  return kept.length ? kept : null;
};
