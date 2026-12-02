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
  /** ``parent`` is the level the row sits under: one item can sit under several. */
  | { kind: "target"; target: T; depth: number; parent: string };

/** The path's segments: split at "/", trimmed, empty ones dropped ("prod//shop/" → prod, shop). */
export function groupSegments(group: string | null | undefined): string[] {
  return (group ?? "").split("/").map(s => s.trim()).filter(Boolean);
}

/**
 * Builds the tree. ``groupsOf`` names an item's groups; by default its one ``group`` (SCA
 * targets). An item with several groups (an Ansible host in ``webservers`` and ``prod``)
 * sits under each of them, but every level counts it once in ``all``, also when two of
 * its groups meet higher up (``prod/web`` and ``prod/db`` both under ``prod``).
 */
export function buildGroupTree<T>(
  items: T[],
  groupsOf: (item: T) => (string | null | undefined)[] = (item) => [(item as { group?: string | null }).group],
): { roots: GroupNode<T>[]; ungrouped: T[] } {
  const roots: GroupNode<T>[] = [];
  const ungrouped: T[] = [];
  const byPath = new Map<string, GroupNode<T>>();
  const counted = new Map<string, Set<T>>();
  for (const item of items) {
    const paths = groupsOf(item).map(groupSegments).filter((segments) => segments.length > 0);
    if (paths.length === 0) {
      ungrouped.push(item);
      continue;
    }
    const placed = new Set<string>();
    for (const segments of paths) {
      let siblings = roots;
      let node: GroupNode<T> | undefined;
      segments.forEach((label, depth) => {
        const path = segments.slice(0, depth + 1).join("/");
        node = byPath.get(path);
        if (!node) {
          node = { path, label, depth, children: [], targets: [], all: [] };
          byPath.set(path, node);
          counted.set(path, new Set());
          siblings.push(node);
        }
        const seen = counted.get(path)!;
        if (!seen.has(item)) {
          seen.add(item);
          node.all.push(item);
        }
        siblings = node.children;
      });
      if (!placed.has(node!.path)) {
        placed.add(node!.path);
        node!.targets.push(item);
      }
    }
  }
  const sortLevel = (nodes: GroupNode<T>[]) => {
    nodes.sort((a, b) => a.label.localeCompare(b.label));
    nodes.forEach(n => sortLevel(n.children));
  };
  sortLevel(roots);
  return { roots, ungrouped };
}

/** Every level's path, depth first: the keys that "Collapse all" folds. */
export function groupPaths<T>(roots: GroupNode<T>[]): string[] {
  const paths: string[] = [];
  const walk = (node: GroupNode<T>) => {
    paths.push(node.path);
    node.children.forEach(walk);
  };
  roots.forEach(walk);
  return paths;
}

/** The rows to draw, depth first: a level, its own targets, then its sub-levels. Collapsed levels hide everything below. */
export function flattenGroupTree<T>(roots: GroupNode<T>[], collapsed: Record<string, boolean>): TreeRow<T>[] {
  const rows: TreeRow<T>[] = [];
  const walk = (node: GroupNode<T>) => {
    const isCollapsed = !!collapsed[node.path];
    rows.push({ kind: "group", node, collapsed: isCollapsed });
    if (isCollapsed) return;
    node.targets.forEach(target => rows.push({ kind: "target", target, depth: node.depth + 1, parent: node.path }));
    node.children.forEach(walk);
  };
  roots.forEach(walk);
  return rows;
}
