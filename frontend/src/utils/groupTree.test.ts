import { describe, expect, it } from "vitest";

import { buildGroupTree, flattenGroupTree, groupSegments } from "./groupTree";

const t = (id: string, group: string | null) => ({ id, group });

describe("groupSegments", () => {
  it("splits at slashes and drops empty or blank parts", () => {
    expect(groupSegments("prod/shop/web")).toEqual(["prod", "shop", "web"]);
    expect(groupSegments(" prod // shop/ ")).toEqual(["prod", "shop"]);
    expect(groupSegments("Hecate")).toEqual(["Hecate"]);
    expect(groupSegments("")).toEqual([]);
    expect(groupSegments(null)).toEqual([]);
  });
});

describe("buildGroupTree", () => {
  const targets = [
    t("nginx", "prod/shop"),
    t("api", "prod/shop/backend"),
    t("worker", "prod/shop/backend"),
    t("grafana", "prod/monitoring"),
    t("app", "Hecate"),
    t("loose", null),
  ];

  it("nests the levels, sorts them and counts everything below", () => {
    const { roots, ungrouped } = buildGroupTree(targets);
    expect(roots.map(r => r.label)).toEqual(["Hecate", "prod"]);
    const prod = roots[1];
    expect(prod.all.map(x => x.id)).toEqual(["nginx", "api", "worker", "grafana"]);
    expect(prod.targets).toEqual([]);
    expect(prod.children.map(c => c.path)).toEqual(["prod/monitoring", "prod/shop"]);
    const shop = prod.children[1];
    expect(shop.targets.map(x => x.id)).toEqual(["nginx"]);
    expect(shop.children[0]).toMatchObject({ path: "prod/shop/backend", label: "backend", depth: 2 });
    expect(ungrouped.map(x => x.id)).toEqual(["loose"]);
  });

  it("draws a level's own targets before its sub-levels and hides what a collapsed level holds", () => {
    const { roots } = buildGroupTree(targets);
    const open = flattenGroupTree(roots, {}).map(r => (r.kind === "group" ? `#${r.node.path}` : `${r.target.id}@${r.depth}`));
    expect(open).toEqual([
      "#Hecate", "app@1",
      "#prod", "#prod/monitoring", "grafana@2", "#prod/shop", "nginx@2", "#prod/shop/backend", "api@3", "worker@3",
    ]);
    const folded = flattenGroupTree(roots, { "prod/shop": true }).map(r => (r.kind === "group" ? `#${r.node.path}` : r.target.id));
    expect(folded).toEqual(["#Hecate", "app", "#prod", "#prod/monitoring", "grafana", "#prod/shop"]);
  });
});
