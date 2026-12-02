/**
 * Target groups as a tree: a group's name is a path ("prod/shop/web"), each
 * segment a level. A level counts every target below it, so a collapsed
 * cluster still says how many workloads and what severities it holds.
 */

export interface GroupNode<T> {
  /** The path up to this level, also the key of its collapsed state ("prod/shop"). */
  path: string;
  /** This level's own segment ("shop"). */
  label: string;
  depth: number;
  children: GroupNode<T>[];
  /** Targets whose group is exactly this path. */
  targets: T[];
  /** Every target at or below this level. */
  all: T[];
}

export type TreeRow<T> =
  | { kind: "group"; node: GroupNode<T>; collapsed: boolean }
  | { kind: "target"; target: T; depth: number };

/** The path's segments: split at "/", trimmed, empty ones dropped ("prod//shop/" → prod, shop). */
export function groupSegments(group: string | null | undefined): string[] {
  return (group ?? "").split("/").map(s => s.trim()).filter(Boolean);
}

export function buildGroupTree<T extends { group?: string | null }>(
  targets: T[],
): { roots: GroupNode<T>[]; ungrouped: T[] } {
  const roots: GroupNode<T>[] = [];
  const ungrouped: T[] = [];
  const byPath = new Map<string, GroupNode<T>>();
  for (const target of targets) {
    const segments = groupSegments(target.group);
    if (segments.length === 0) {
      ungrouped.push(target);
      continue;
    }
    let siblings = roots;
    let node: GroupNode<T> | undefined;
    segments.forEach((label, depth) => {
      const path = segments.slice(0, depth + 1).join("/");
      node = byPath.get(path);
      if (!node) {
        node = { path, label, depth, children: [], targets: [], all: [] };
        byPath.set(path, node);
        siblings.push(node);
      }
      node.all.push(target);
      siblings = node.children;
    });
    node!.targets.push(target);
  }
  const sortLevel = (nodes: GroupNode<T>[]) => {
    nodes.sort((a, b) => a.label.localeCompare(b.label));
    nodes.forEach(n => sortLevel(n.children));
  };
  sortLevel(roots);
  return { roots, ungrouped };
}

/** The rows to draw, depth first: a level, its own targets, then its sub-levels. Collapsed levels hide everything below. */
export function flattenGroupTree<T>(roots: GroupNode<T>[], collapsed: Record<string, boolean>): TreeRow<T>[] {
  const rows: TreeRow<T>[] = [];
  const walk = (node: GroupNode<T>) => {
    const isCollapsed = !!collapsed[node.path];
    rows.push({ kind: "group", node, collapsed: isCollapsed });
    if (isCollapsed) return;
    node.targets.forEach(target => rows.push({ kind: "target", target, depth: node.depth + 1 }));
    node.children.forEach(walk);
  };
  roots.forEach(walk);
  return rows;
}
