import { useEffect, useId, useMemo, useRef, useState } from "react";
import { useI18n } from "../i18n/context";
import {
  clearShown,
  filterChecklist,
  pinnedFirst,
  selectShown,
  shownSelection,
  toggleValue,
  type ChecklistOption,
} from "../utils/checklist";

/**
 * A filterable list of checkboxes for picking many records at once: type
 * "log0", tick "All shown" and every match is in. Used for the links between
 * inventory products and systems (both dialogs). What was selected when the
 * picker opened is listed first, so the existing links are visible without
 * scrolling a long list.
 */
export const ChecklistPicker = ({
  id,
  legend,
  options,
  selected,
  onChange,
  filterPlaceholder,
  emptyText,
}: {
  id: string;
  legend: string;
  options: ChecklistOption[];
  selected: string[];
  onChange: (values: string[]) => void;
  filterPlaceholder: string;
  /** Shown when the filter matches nothing. */
  emptyText: string;
}) => {
  const { t } = useI18n();
  const [query, setQuery] = useState("");
  // Captured once: re-sorting on every tick would move the row under the pointer.
  const [pinned] = useState(() => new Set(selected));
  const shown = useMemo(() => pinnedFirst(filterChecklist(options, query), pinned), [options, query, pinned]);
  const state = shownSelection(selected, shown);
  const allRef = useRef<HTMLInputElement>(null);
  const countId = useId();
  useEffect(() => {
    if (allRef.current) allRef.current.indeterminate = state === "some";
  }, [state]);

  const known = new Set(options.map((o) => o.value));
  const selectedCount = selected.filter((value) => known.has(value)).length;
  const shownValues = new Set(shown.map((o) => o.value));
  const hiddenSelected = selected.filter((value) => known.has(value) && !shownValues.has(value)).length;

  return (
    <fieldset className="checklist-picker">
      <legend className="inventory-label">{legend}</legend>
      <div className="checklist-picker-bar">
        <input
          id={id}
          type="text"
          className="inventory-input checklist-picker-filter"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          onKeyDown={(e) => {
            // Enter in the filter must not submit the dialog's form.
            if (e.key === "Enter") e.preventDefault();
          }}
          placeholder={filterPlaceholder}
          aria-label={t("Filter", "Filtern")}
          aria-describedby={countId}
        />
        <label className="checklist-picker-all">
          <input
            ref={allRef}
            type="checkbox"
            checked={state === "all"}
            disabled={shown.length === 0}
            onChange={() => onChange(state === "all" ? clearShown(selected, shown) : selectShown(selected, shown))}
          />
          {query.trim()
            ? t(`All ${shown.length} shown`, `Alle ${shown.length} angezeigten`)
            : t(`All ${shown.length}`, `Alle ${shown.length}`)}
        </label>
      </div>
      <p id={countId} className="checklist-picker-count" aria-live="polite">
        {t(`${selectedCount} selected`, `${selectedCount} ausgewählt`)}
        {hiddenSelected > 0 && t(`, ${hiddenSelected} of them not shown`, `, davon ${hiddenSelected} nicht angezeigt`)}
      </p>
      {shown.length === 0 ? (
        <p className="checklist-picker-empty">{emptyText}</p>
      ) : (
        <ul className="checklist-picker-list">
          {shown.map((option) => (
            <li key={option.value}>
              <label>
                <input
                  type="checkbox"
                  checked={selected.includes(option.value)}
                  onChange={() => onChange(toggleValue(selected, option.value))}
                />
                <span className="checklist-picker-label">{option.label}</span>
                {option.hint && <span className="checklist-picker-hint">{option.hint}</span>}
              </label>
            </li>
          ))}
        </ul>
      )}
    </fieldset>
  );
};

/**
 * "Use prod from the linked systems": takes environment or owner over from the
 * other side of a link, offered only when the field holds something else.
 */
export const TakeOverHint = ({
  value,
  current,
  source,
  onUse,
}: {
  /** The value the linked records agree on (sharedValue), or null. */
  value: string | null;
  current: string;
  /** Who it comes from: "the linked systems" / "the products on it". */
  source: string;
  onUse: (value: string) => void;
}) => {
  const { t } = useI18n();
  if (!value || value.toLocaleLowerCase() === current.trim().toLocaleLowerCase()) return null;
  return (
    <button type="button" className="inventory-takeover" onClick={() => onUse(value)}>
      {t(`Use “${value}” from ${source}`, `„${value}“ von ${source} übernehmen`)}
    </button>
  );
};
