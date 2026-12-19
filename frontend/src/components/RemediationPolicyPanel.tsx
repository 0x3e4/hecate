import { useEffect, useMemo, useState, type KeyboardEvent } from "react";
import { LuArrowDown, LuArrowUp, LuChevronDown, LuPlus, LuTrash2, LuX } from "react-icons/lu";
import { Link } from "react-router-dom";

import {
  fetchRemediationPolicy,
  fetchRemediationPolicyContext,
  updateRemediationPolicy,
  type RemediationPolicy,
  type RemediationPolicyContext,
  type RemediationTier,
} from "../api/remediation";
import { useI18n } from "../i18n/context";
import { BusyLabel, ErrorState, IconButton, Section } from "../ui/primitives";
import { TIERS, tierLabel } from "../utils/fixFirst";
import {
  MAX_DAYS,
  MAX_RULES,
  addTokens,
  cleanGroup,
  draftFromPolicy,
  emptyRule,
  moveRule,
  policyFromDraft,
  ruleProblems,
  samePolicy,
  type DaysDraft,
  type PolicyDraft,
  type RuleDraft,
} from "../utils/remediationPolicy";
import { DocsLink } from "./DocsLink";
import { LoadingRegion, SkeletonRows } from "./Skeleton";
import { useToastContext } from "./ToastProvider";

type Translate = (en: string, de: string) => string;

/** Chips plus a text field: Enter, comma or leaving the field adds; suggestions from a datalist. */
const TokenField = ({
  id,
  label,
  values,
  onChange,
  suggestions,
  placeholder,
  clean,
}: {
  id: string;
  label: string;
  values: string[];
  onChange: (values: string[]) => void;
  suggestions: string[];
  placeholder: string;
  clean?: (value: string) => string;
}) => {
  const { t } = useI18n();
  const [text, setText] = useState("");
  const commit = () => {
    if (text.trim()) onChange(addTokens(values, text, clean));
    setText("");
  };
  const onKeyDown = (event: KeyboardEvent<HTMLInputElement>) => {
    if (event.key === "Enter" || event.key === ",") {
      event.preventDefault();
      commit();
    } else if (event.key === "Backspace" && !text && values.length) {
      onChange(values.slice(0, -1));
    }
  };
  const offered = suggestions.filter((s) => !values.some((v) => v.toLowerCase() === s.toLowerCase()));
  return (
    <div className="remediation-token-field">
      <label className="remediation-token-label" htmlFor={id}>{label}</label>
      <div className="remediation-tokens">
        {values.map((value) => (
          <span key={value} className="chip remediation-token">
            <span>{value}</span>
            <button
              type="button"
              className="remediation-token-remove"
              aria-label={t(`Remove ${value}`, `${value} entfernen`)}
              onClick={() => onChange(values.filter((v) => v !== value))}
            >
              <LuX aria-hidden="true" />
            </button>
          </span>
        ))}
        <input
          id={id}
          className="remediation-token-input"
          value={text}
          list={`${id}-list`}
          placeholder={values.length ? "" : placeholder}
          onChange={(event) => {
            const value = event.target.value;
            // A pick from the datalist arrives as one whole value: take it at once.
            if (offered.includes(value)) {
              onChange(addTokens(values, value, clean));
              setText("");
            } else {
              setText(value);
            }
          }}
          onKeyDown={onKeyDown}
          onBlur={commit}
        />
        <datalist id={`${id}-list`}>
          {offered.map((s) => <option key={s} value={s} />)}
        </datalist>
      </div>
    </div>
  );
};

/** One day count; empty in a rule = the default, shown as the placeholder. */
const DayInput = ({
  value,
  fallback,
  label,
  invalid,
  onChange,
}: {
  value: string;
  fallback?: string;
  label: string;
  invalid: boolean;
  onChange: (value: string) => void;
}) => (
  <input
    className="remediation-day-input"
    type="text"
    inputMode="numeric"
    maxLength={4}
    aria-label={label}
    aria-invalid={invalid || undefined}
    data-inherited={fallback !== undefined && !value.trim() ? true : undefined}
    value={value}
    placeholder={fallback}
    onChange={(event) => onChange(event.target.value.replace(/[^0-9]/g, ""))}
  />
);

const dayInvalid = (value: string, required: boolean): boolean => {
  const text = value.trim();
  if (!text) return required;
  const n = Number(text);
  return !Number.isInteger(n) || n < 1 || n > MAX_DAYS;
};

const exposureLabel = (exposure: RuleDraft["exposure"], t: Translate): string =>
  exposure === "internet" ? t("internet-facing", "aus dem Internet erreichbar") : t("internal", "intern");

/** "Groups prod/dmz, kunde-* · Environment prod · internet-facing". */
const ruleSummary = (rule: RuleDraft, t: Translate): string => {
  const parts: string[] = [];
  if (rule.groups.length) parts.push(`${t("Groups", "Gruppen")} ${rule.groups.join(", ")}`);
  if (rule.environments.length) {
    parts.push(`${rule.environments.length > 1 ? t("Environments", "Umgebungen") : t("Environment", "Umgebung")} ${rule.environments.join(", ")}`);
  }
  if (rule.exposure) parts.push(exposureLabel(rule.exposure, t));
  return parts.join(" · ");
};

const itemsText = (count: number | undefined, t: Translate): string | null =>
  count === undefined ? null : count === 1 ? t("1 open item", "1 offener Eintrag") : t(`${count} open items`, `${count} offene Einträge`);

/**
 * System -> Policies: the fix-first deadlines as one table. Rules are checked top
 * to bottom, the first that fits sets the days; "Everything else" is the default
 * and also fills a rule's empty cells.
 */
export const RemediationPolicyPanel = () => {
  const { t } = useI18n();
  const { showToast } = useToastContext();
  const [saved, setSaved] = useState<RemediationPolicy | null>(null);
  const [draft, setDraft] = useState<PolicyDraft | null>(null);
  const [context, setContext] = useState<RemediationPolicyContext | null>(null);
  const [open, setOpen] = useState<Set<string>>(new Set());
  const [failed, setFailed] = useState(false);
  const [saving, setSaving] = useState(false);

  const loadContext = () => fetchRemediationPolicyContext().then(setContext).catch(() => setContext(null));

  useEffect(() => {
    fetchRemediationPolicy()
      .then((policy) => {
        setSaved(policy);
        setDraft(draftFromPolicy(policy));
      })
      .catch(() => setFailed(true));
    void loadContext();
  }, []);

  const candidate = useMemo(() => (draft ? policyFromDraft(draft) : null), [draft]);
  // An invalid draft counts as changed: it cannot be the saved policy.
  const dirty = draft !== null && saved !== null && (candidate === null || !samePolicy(candidate, saved));

  const updateRule = (key: string, patch: Partial<RuleDraft>) =>
    setDraft((current) => current && { ...current, rules: current.rules.map((r) => (r.key === key ? { ...r, ...patch } : r)) });

  const toggle = (key: string) =>
    setOpen((current) => {
      const next = new Set(current);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });

  const addRule = () => {
    const rule = emptyRule();
    setDraft((current) => current && { ...current, rules: [...current.rules, rule] });
    setOpen((current) => new Set(current).add(rule.key));
  };

  const discard = () => {
    if (!saved) return;
    setDraft(draftFromPolicy(saved));
    setOpen(new Set());
  };

  const handleSave = async () => {
    if (!candidate) return;
    setSaving(true);
    try {
      const policy = await updateRemediationPolicy(candidate);
      setSaved(policy);
      setDraft(draftFromPolicy(policy));
      setOpen(new Set());
      void loadContext();
      showToast(t("Deadlines saved. Open items follow them now.", "Fristen gespeichert. Offene Einträge folgen ihnen jetzt."), "success");
    } catch {
      showToast(t("The deadlines could not be saved.", "Die Fristen konnten nicht gespeichert werden."), "error");
    } finally {
      setSaving(false);
    }
  };

  const problemText = (rule: RuleDraft): string | null => {
    const problems = ruleProblems(rule);
    if (problems.includes("name")) return t("Give the rule a name.", "Gib der Regel einen Namen.");
    if (problems.includes("condition"))
      return t("Say whom it is for: a group, an environment or an exposure.", "Sag, für wen sie gilt: Gruppe, Umgebung oder Erreichbarkeit.");
    if (problems.includes("days")) return t(`Days are whole numbers from 1 to ${MAX_DAYS}.`, `Tage sind ganze Zahlen von 1 bis ${MAX_DAYS}.`);
    return null;
  };

  const tierHeads = TIERS.map((tier) => (
    <span key={tier} className="remediation-matrix-day-head">{tierLabel(tier, t)}</span>
  ));

  const dayCells = (
    days: DaysDraft,
    onChange: (tier: RemediationTier, value: string) => void,
    rowName: string,
    fallback?: DaysDraft,
  ) => (
    <div className="remediation-matrix-days">
      {TIERS.map((tier) => (
        <label key={tier} className="remediation-matrix-day">
          <span className="remediation-matrix-day-label" aria-hidden="true">{tierLabel(tier, t)}</span>
          <DayInput
            value={days[tier]}
            fallback={fallback?.[tier]}
            label={t(`${tierLabel(tier, t)}: days for ${rowName}`, `${tierLabel(tier, t)}: Tage für ${rowName}`)}
            invalid={dayInvalid(days[tier], fallback === undefined)}
            onChange={(value) => onChange(tier, value)}
          />
        </label>
      ))}
    </div>
  );

  return (
    <Section title={t("Fix-first deadlines", "Fristen für „Zuerst beheben“")}>
      <p className="system-section-help">
        {t("Days to fix, counted from when Hecate first saw an item, on the ", "Tage zum Beheben, gezählt ab der ersten Sichtung, auf der Seite ")}
        <Link to="/fix-first">{t("Fix first", "Zuerst beheben")}</Link>
        {t(" page. ", ". ")}
        <DocsLink path="guide/fix-first/#deadlines">{t("Deadlines", "Fristen")}</DocsLink>
      </p>
      {failed ? (
        <ErrorState title={t("The deadlines could not be loaded.", "Die Fristen konnten nicht geladen werden.")} />
      ) : draft === null ? (
        <LoadingRegion label={t("Loading deadlines", "Fristen werden geladen")}>
          <SkeletonRows rows={3} height={44} />
        </LoadingRegion>
      ) : (
        <form
          className="remediation-policy"
          onSubmit={(event) => {
            event.preventDefault();
            if (dirty && candidate) void handleSave();
          }}
        >
          <div className="remediation-matrix" role="group" aria-label={t("Deadlines in days", "Fristen in Tagen")}>
            <div className="remediation-matrix-head" aria-hidden="true">
              <span>#</span>
              <span>{t("Applies to", "Gilt für")}</span>
              <div className="remediation-matrix-days">{tierHeads}</div>
              <span />
            </div>

            {draft.rules.map((rule, index) => {
              const problem = problemText(rule);
              const expanded = open.has(rule.key) || Boolean(problem && ruleProblems(rule).some((p) => p !== "days"));
              const id = `remediation-rule-${rule.key}`;
              const name = rule.name.trim() || t("New rule", "Neue Regel");
              const summary = ruleSummary(rule, t);
              const count = rule.id ? itemsText(context?.ruleItems[rule.id] ?? (context ? 0 : undefined), t) : null;
              return (
                <div key={rule.key} className="remediation-matrix-row" data-invalid={problem ? true : undefined}>
                  <span className="remediation-matrix-order">{index + 1}</span>
                  <div className="remediation-matrix-who">
                    <button
                      type="button"
                      className="remediation-matrix-name"
                      aria-expanded={expanded}
                      aria-controls={`${id}-conditions`}
                      onClick={() => toggle(rule.key)}
                    >
                      <span>{name}</span>
                      <LuChevronDown aria-hidden="true" />
                    </button>
                    <span className="remediation-matrix-summary">
                      {summary || t("No condition yet", "Noch keine Bedingung")}
                      {count && <span className="remediation-matrix-count"> · {count}</span>}
                    </span>
                  </div>
                  {dayCells(rule.days, (tier, value) => updateRule(rule.key, { days: { ...rule.days, [tier]: value } }), name, draft.days)}
                  <div className="remediation-matrix-actions">
                    <IconButton
                      label={t(`Move ${name} up`, `${name} nach oben`)}
                      disabled={index === 0}
                      onClick={() => setDraft({ ...draft, rules: moveRule(draft.rules, index, -1) })}
                    >
                      <LuArrowUp aria-hidden="true" />
                    </IconButton>
                    <IconButton
                      label={t(`Move ${name} down`, `${name} nach unten`)}
                      disabled={index === draft.rules.length - 1}
                      onClick={() => setDraft({ ...draft, rules: moveRule(draft.rules, index, 1) })}
                    >
                      <LuArrowDown aria-hidden="true" />
                    </IconButton>
                    <IconButton
                      label={t(`Remove ${name}`, `${name} entfernen`)}
                      onClick={() => setDraft({ ...draft, rules: draft.rules.filter((r) => r.key !== rule.key) })}
                    >
                      <LuTrash2 aria-hidden="true" />
                    </IconButton>
                  </div>
                  {expanded && (
                    <div id={`${id}-conditions`} className="remediation-matrix-editor">
                      <div className="remediation-token-field">
                        <label className="remediation-token-label" htmlFor={`${id}-name`}>{t("Name", "Name")}</label>
                        <input
                          id={`${id}-name`}
                          className="system-input remediation-name-input"
                          value={rule.name}
                          maxLength={80}
                          placeholder={t("Customer DMZ", "Kunden-DMZ")}
                          onChange={(event) => updateRule(rule.key, { name: event.target.value })}
                        />
                      </div>
                      <TokenField
                        id={`${id}-groups`}
                        label={t("Groups (also everything below)", "Gruppen (auch alles darunter)")}
                        values={rule.groups}
                        suggestions={context?.groups ?? []}
                        placeholder={t("prod/dmz, customer-*", "prod/dmz, kunde-*")}
                        clean={cleanGroup}
                        onChange={(groups) => updateRule(rule.key, { groups })}
                      />
                      <TokenField
                        id={`${id}-env`}
                        label={t("Environments", "Umgebungen")}
                        values={rule.environments}
                        suggestions={context?.environments ?? []}
                        placeholder="prod"
                        onChange={(environments) => updateRule(rule.key, { environments })}
                      />
                      <div className="remediation-token-field">
                        <label className="remediation-token-label" htmlFor={`${id}-exposure`}>{t("Exposure", "Erreichbarkeit")}</label>
                        <select
                          id={`${id}-exposure`}
                          className="system-input"
                          value={rule.exposure}
                          onChange={(event) => updateRule(rule.key, { exposure: event.target.value as RuleDraft["exposure"] })}
                        >
                          <option value="">{t("Any", "Egal")}</option>
                          <option value="internet">{t("Internet-facing", "Aus dem Internet erreichbar")}</option>
                          <option value="internal">{t("Internal", "Intern")}</option>
                        </select>
                      </div>
                      <p className="remediation-matrix-editor-hint">
                        {t("All conditions you set must fit. * matches any text.", "Alle gesetzten Bedingungen müssen passen. * steht für beliebigen Text.")}
                      </p>
                    </div>
                  )}
                  {problem && <p className="remediation-matrix-problem" role="status">{problem}</p>}
                </div>
              );
            })}

            <div className="remediation-matrix-row remediation-matrix-default">
              <span className="remediation-matrix-order" aria-hidden="true">–</span>
              <div className="remediation-matrix-who">
                <span className="remediation-matrix-name remediation-matrix-name--static">
                  {draft.rules.length ? t("Everything else", "Alles andere") : t("Everything", "Alles")}
                </span>
                <span className="remediation-matrix-summary">
                  {t("Default; also fills a rule's empty cells", "Standard; füllt auch leere Felder einer Regel")}
                  {context && <span className="remediation-matrix-count"> · {itemsText(context.defaultItems, t)}</span>}
                </span>
              </div>
              {dayCells(
                draft.days,
                (tier, value) => setDraft({ ...draft, days: { ...draft.days, [tier]: value } }),
                t("everything else", "alles andere"),
              )}
              <span />
            </div>
          </div>

          <div className="remediation-policy-below">
            {draft.rules.length < MAX_RULES && (
              <button type="button" className="btn btn-secondary remediation-policy-add" onClick={addRule}>
                <LuPlus aria-hidden="true" /> {t("Add rule", "Regel hinzufügen")}
              </button>
            )}
            <p className="remediation-policy-hint">
              {t("Checked from the top; the first rule that fits sets the days.", "Geprüft von oben; die erste passende Regel bestimmt die Tage.")}
            </p>
          </div>

          <label className="remediation-policy-switch">
            <input
              type="checkbox"
              role="switch"
              checked={draft.internetStepUp}
              onChange={(event) => setDraft({ ...draft, internetStepUp: event.target.checked })}
            />
            <span>
              {t("Internet-facing items get the next tighter deadline", "Aus dem Internet erreichbare bekommen die nächstkürzere Frist")}
              <span className="remediation-policy-hint">
                {" "}
                {t("(high gets critical's days, after the rule)", "(Hoch bekommt die Tage von Kritisch, nach der Regel)")}
              </span>
            </span>
          </label>

          <div className="remediation-policy-actions" data-dirty={dirty || undefined}>
            {dirty && (
              <span className="remediation-policy-unsaved" role="status">
                {candidate ? t("Unsaved changes", "Nicht gespeicherte Änderungen") : t("Fix the marked rows to save", "Markierte Zeilen korrigieren, um zu speichern")}
              </span>
            )}
            {dirty && (
              <button type="button" className="btn" onClick={discard} disabled={saving}>
                {t("Discard", "Verwerfen")}
              </button>
            )}
            <button type="submit" className="btn btn-primary" disabled={!dirty || !candidate || saving} aria-busy={saving || undefined}>
              <BusyLabel busy={saving}>{t("Save", "Speichern")}</BusyLabel>
            </button>
          </div>
        </form>
      )}
    </Section>
  );
};
