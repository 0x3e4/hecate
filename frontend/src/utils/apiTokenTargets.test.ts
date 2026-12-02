import { describe, expect, it } from "vitest";

import { limitsTargets, parseTargetPatterns } from "./apiTokenTargets";

describe("parseTargetPatterns", () => {
  it("takes one pattern per line, trimmed, without blanks or repeats", () => {
    expect(parseTargetPatterns(" k8s:prod/* \r\n\nghcr.io/acme/*\nk8s:prod/*\n  ")).toEqual(["k8s:prod/*", "ghcr.io/acme/*"]);
  });

  it("is null when nothing is left, which means any target", () => {
    expect(parseTargetPatterns("")).toBeNull();
    expect(parseTargetPatterns(" \n \n")).toBeNull();
  });
});

describe("limitsTargets", () => {
  it("is true only for the scopes that write a scan target", () => {
    expect(limitsTargets(["scan:submit"])).toBe(true);
    expect(limitsTargets(["inventory:report", "sbom:import"])).toBe(true);
    expect(limitsTargets(["inventory:report", "inventory:sync"])).toBe(false);
    expect(limitsTargets([])).toBe(false);
  });
});
