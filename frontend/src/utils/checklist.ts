/** Pure helpers of the checkbox picker ([ChecklistPicker](../components/ChecklistPicker.tsx)). */

export interface ChecklistOption {
  value: string;
  label: string;
  /** Second line, searched too (a product's version, a system's groups). */
  hint?: string;
}

/** Options whose label or hint holds every word of the query (casefolded); all of them for a blank query. */
export const filterChecklist = <T extends ChecklistOption>(options: T[], query: string): T[] => {
  const words = query.toLocaleLowerCase().split(/\s+/).filter(Boolean);
  if (words.length === 0) return options;
  return options.filter((option) => {
    const text = `${option.label} ${option.hint ?? ""}`.toLocaleLowerCase();
    return words.every((word) => text.includes(word));
  });
};

/**
 * Puts the options in `pinned` first, both groups in their own order. The
 * picker pins what was selected when it opened, not the live selection, so a
 * row never jumps away from the pointer when it is ticked.
 */
export const pinnedFirst = <T extends ChecklistOption>(options: T[], pinned: ReadonlySet<string>): T[] => {
  if (pinned.size === 0) return options;
  return [...options.filter((o) => pinned.has(o.value)), ...options.filter((o) => !pinned.has(o.value))];
};

/** How many of the shown options are selected: drives the "all shown" checkbox (checked / mixed / empty). */
export const shownSelection = (selected: string[], shown: ChecklistOption[]): "all" | "some" | "none" => {
  if (shown.length === 0) return "none";
  const chosen = new Set(selected);
  const count = shown.filter((option) => chosen.has(option.value)).length;
  if (count === 0) return "none";
  return count === shown.length ? "all" : "some";
};

/** Adds every shown option to the selection (order kept, no duplicates). */
export const selectShown = (selected: string[], shown: ChecklistOption[]): string[] => {
  const chosen = new Set(selected);
  return [...selected, ...shown.map((option) => option.value).filter((value) => !chosen.has(value))];
};

/** Removes every shown option from the selection; hidden ones stay selected. */
export const clearShown = (selected: string[], shown: ChecklistOption[]): string[] => {
  const hidden = new Set(shown.map((option) => option.value));
  return selected.filter((value) => !hidden.has(value));
};

export const toggleValue = (selected: string[], value: string): string[] =>
  selected.includes(value) ? selected.filter((v) => v !== value) : [...selected, value];

/**
 * The one value the linked records agree on, for taking environment or owner
 * over from the other side: blanks are ignored, spelling differences in case
 * count as the same value (the first spelling wins), and two different values
 * mean there is nothing to take over.
 */
export const sharedValue = (values: (string | null | undefined)[]): string | null => {
  let found: string | null = null;
  for (const raw of values) {
    const value = (raw ?? "").trim();
    if (!value) continue;
    if (found === null) found = value;
    else if (found.toLocaleLowerCase() !== value.toLocaleLowerCase()) return null;
  }
  return found;
};
