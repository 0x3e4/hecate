import { useEffect, useMemo, useState } from "react";
import { LuArrowDown, LuArrowUp, LuPlus, LuTrash2 } from "react-icons/lu";
import { Link } from "react-router-dom";

import { fetchRemediationPolicy, updateRemediationPolicy, type RemediationPolicy, type RemediationTier } from "../api/remediation";
import { useI18n } from "../i18n/context";
import { BusyLabel, ErrorState, IconButton, Section } from "../ui/primitives";
import { TIERS, tierLabel } from "../utils/fixFirst";
import {
  MAX_DAYS,
  MAX_RULES,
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

const DaysFields = ({
  days,
  onChange,
  placeholders,
  idPrefix,
}: {
  days: DaysDraft;
  onChange: (tier: RemediationTier, value: string) => void;
  placeholders?: DaysDraft;
  idPrefix: string;
}) => {
  const { t } = useI18n();
  return (
    <div className="remediation-policy-days">
      {TIERS.map((tier) => (
        <label key={tier} className="remediation-policy-field" htmlFor={`${idPrefix}-${tier}`}>
          <span>{tierLabel(tier, t)}</span>
          <span className="remediation-policy-input">
            <input
              id={`${idPrefix}-${tier}`}
              className="system-input"
              type="number"
              min={1}
              max={MAX_DAYS}
              inputMode="numeric"
              value={days[tier]}
              placeholder={placeholders?.[tier]}
              onChange={(event) => onChange(tier, event.target.value)}
            />
            <span>{t("days", "Tage")}</span>
          </span>
        </label>
      ))}
    </div>
  );
};

/** System -> Policies: days to fix per urgency, and rules that give groups their own days. */
export const RemediationPolicyPanel = () => {
  const { t } = useI18n();
  const { showToast } = useToastContext();
  const [saved, setSaved] = useState<RemediationPolicy | null>(null);
  const [draft, setDraft] = useState<PolicyDraft | null>(null);
  const [failed, setFailed] = useState(false);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    fetchRemediationPolicy()
      .then((policy) => {
        setSaved(policy);
        setDraft(draftFromPolicy(policy));
      })
      .catch(() => setFailed(true));
  }, []);

  const candidate = useMemo(() => (draft ? policyFromDraft(draft) : null), [draft]);
  const changed = draft !== null && candidate !== null && !samePolicy(candidate, saved);

  const updateRule = (key: string, patch: Partial<RuleDraft>) =>
    setDraft((current) => current && { ...current, rules: current.rules.map((r) => (r.key === key ? { ...r, ...patch } : r)) });

  const handleSave = async () => {
    if (!candidate) return;
    setSaving(true);
    try {
      const policy = await updateRemediationPolicy(candidate);
      setSaved(policy);
      setDraft(draftFromPolicy(policy));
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
      return t("Set a group, an environment or an exposure.", "Setze eine Gruppe, eine Umgebung oder eine Erreichbarkeit.");
    if (problems.includes("days")) return t(`Days are whole numbers from 1 to ${MAX_DAYS}.`, `Tage sind ganze Zahlen von 1 bis ${MAX_DAYS}.`);
    return null;
  };

  return (
    <Section title={t("Fix-first deadlines", "Fristen für „Zuerst beheben“")}>
      <p className="system-section-help">
        {t("Days from first sighting to the deadline on the ", "Tage von der ersten Sichtung bis zur Frist auf der Seite ")}
        <Link to="/fix-first">{t("Fix first", "Zuerst beheben")}</Link>
        {t(" page. Rules give groups their own days. ", ". Regeln geben Gruppen eigene Fristen. ")}
        <DocsLink path="guide/fix-first/#deadlines">{t("Deadlines", "Fristen")}</DocsLink>
      </p>
      {failed ? (
        <ErrorState title={t("The deadlines could not be loaded.", "Die Fristen konnten nicht geladen werden.")} />
      ) : draft === null ? (
        <LoadingRegion label={t("Loading deadlines", "Fristen werden geladen")}>
          <SkeletonRows rows={1} height={56} />
        </LoadingRegion>
      ) : (
        <form
          className="remediation-policy"
          onSubmit={(event) => {
            event.preventDefault();
            if (changed) void handleSave();
          }}
        >
          <fieldset className="remediation-policy-group">
            <legend>{t("Default", "Standard")}</legend>
            <DaysFields
              idPrefix="remediation-default"
              days={draft.days}
              onChange={(tier, value) => setDraft({ ...draft, days: { ...draft.days, [tier]: value } })}
            />
          </fieldset>

          <label className="remediation-policy-switch">
            <input
              type="checkbox"
              role="switch"
              checked={draft.internetStepUp}
              onChange={(event) => setDraft({ ...draft, internetStepUp: event.target.checked })}
            />
            <span>{t("Internet-facing items move one step up", "Aus dem Internet erreichbare rücken eine Stufe hoch")}</span>
          </label>

          <fieldset className="remediation-policy-group">
            <legend>{t("Rules for groups", "Regeln für Gruppen")}</legend>
            <p className="remediation-policy-hint">
              {t(
                "The first rule that fits decides. An empty field keeps the default days.",
                "Die erste passende Regel entscheidet. Ein leeres Feld behält die Standardfrist.",
              )}
            </p>
            {draft.rules.map((rule, index) => {
              const problem = problemText(rule);
              const id = `remediation-rule-${rule.key}`;
              return (
                <div key={rule.key} className="remediation-rule well" aria-invalid={problem ? true : undefined}>
                  <div className="remediation-rule-head">
                    <span className="remediation-rule-order" aria-hidden="true">
                      {index + 1}
                    </span>
                    <label className="remediation-policy-field remediation-rule-name" htmlFor={`${id}-name`}>
                      <span>{t("Name", "Name")}</span>
                      <input
                        id={`${id}-name`}
                        className="system-input"
                        value={rule.name}
                        maxLength={80}
                        placeholder={t("Production DMZ", "Produktion DMZ")}
                        onChange={(event) => updateRule(rule.key, { name: event.target.value })}
                      />
                    </label>
                    <div className="remediation-rule-actions">
                      <IconButton
                        label={t("Move up", "Nach oben")}
                        disabled={index === 0}
                        onClick={() => setDraft({ ...draft, rules: moveRule(draft.rules, index, -1) })}
                      >
                        <LuArrowUp aria-hidden="true" />
                      </IconButton>
                      <IconButton
                        label={t("Move down", "Nach unten")}
                        disabled={index === draft.rules.length - 1}
                        onClick={() => setDraft({ ...draft, rules: moveRule(draft.rules, index, 1) })}
                      >
                        <LuArrowDown aria-hidden="true" />
                      </IconButton>
                      <IconButton
                        label={t("Remove rule", "Regel entfernen")}
                        onClick={() => setDraft({ ...draft, rules: draft.rules.filter((r) => r.key !== rule.key) })}
                      >
                        <LuTrash2 aria-hidden="true" />
                      </IconButton>
                    </div>
                  </div>
                  <div className="remediation-rule-conditions">
                    <label className="remediation-policy-field" htmlFor={`${id}-groups`}>
                      <span>{t("Groups", "Gruppen")}</span>
                      <input
                        id={`${id}-groups`}
                        className="system-input"
                        value={rule.groups}
                        placeholder={t("prod/dmz, customer-*", "prod/dmz, kunde-*")}
                        onChange={(event) => updateRule(rule.key, { groups: event.target.value })}
                      />
                    </label>
                    <label className="remediation-policy-field" htmlFor={`${id}-env`}>
                      <span>{t("Environments", "Umgebungen")}</span>
                      <input
                        id={`${id}-env`}
                        className="system-input"
                        value={rule.environments}
                        placeholder="prod, staging"
                        onChange={(event) => updateRule(rule.key, { environments: event.target.value })}
                      />
                    </label>
                    <label className="remediation-policy-field" htmlFor={`${id}-exposure`}>
                      <span>{t("Exposure", "Erreichbarkeit")}</span>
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
                    </label>
                  </div>
                  <DaysFields
                    idPrefix={id}
                    days={rule.days}
                    placeholders={draft.days}
                    onChange={(tier, value) => updateRule(rule.key, { days: { ...rule.days, [tier]: value } })}
                  />
                  {problem && <p className="remediation-rule-problem">{problem}</p>}
                </div>
              );
            })}
            {draft.rules.length < MAX_RULES && (
              <button
                type="button"
                className="btn btn-secondary remediation-policy-add"
                onClick={() => setDraft({ ...draft, rules: [...draft.rules, emptyRule()] })}
              >
                <LuPlus aria-hidden="true" /> {t("Add rule", "Regel hinzufügen")}
              </button>
            )}
          </fieldset>

          <div className="remediation-policy-actions">
            <button type="submit" className="btn btn-primary" disabled={!changed || saving} aria-busy={saving || undefined}>
              <BusyLabel busy={saving}>{t("Save", "Speichern")}</BusyLabel>
            </button>
          </div>
        </form>
      )}
    </Section>
  );
};
