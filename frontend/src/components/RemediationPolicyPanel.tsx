import { useEffect, useState } from "react";
import { Link } from "react-router-dom";

import { fetchRemediationPolicy, updateRemediationPolicy, type RemediationPolicy } from "../api/remediation";
import { useI18n } from "../i18n/context";
import { BusyLabel, ErrorState, Section } from "../ui/primitives";
import { TIERS, tierLabel } from "../utils/fixFirst";
import { DocsLink } from "./DocsLink";
import { LoadingRegion, SkeletonRows } from "./Skeleton";
import { useToastContext } from "./ToastProvider";

const MAX_DAYS = 3650;

/** System -> Policies: days to fix per urgency, used by the Fix first page. */
export const RemediationPolicyPanel = () => {
  const { t } = useI18n();
  const { showToast } = useToastContext();
  const [saved, setSaved] = useState<RemediationPolicy | null>(null);
  const [draft, setDraft] = useState<Record<string, string>>({});
  const [failed, setFailed] = useState(false);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    fetchRemediationPolicy()
      .then((policy) => {
        setSaved(policy);
        setDraft(Object.fromEntries(TIERS.map((tier) => [tier, String(policy[tier])])));
      })
      .catch(() => setFailed(true));
  }, []);

  const parsed = Object.fromEntries(TIERS.map((tier) => [tier, Number(draft[tier])])) as RemediationPolicy;
  const valid = TIERS.every((tier) => Number.isInteger(parsed[tier]) && parsed[tier] >= 1 && parsed[tier] <= MAX_DAYS);
  const changed = saved !== null && TIERS.some((tier) => parsed[tier] !== saved[tier]);

  const handleSave = async () => {
    setSaving(true);
    try {
      const policy = await updateRemediationPolicy(parsed);
      setSaved(policy);
      setDraft(Object.fromEntries(TIERS.map((tier) => [tier, String(policy[tier])])));
      showToast(t("Deadlines saved. Open items follow them now.", "Fristen gespeichert. Offene Einträge folgen ihnen jetzt."), "success");
    } catch {
      showToast(t("The deadlines could not be saved.", "Die Fristen konnten nicht gespeichert werden."), "error");
    } finally {
      setSaving(false);
    }
  };

  return (
    <Section title={t("Fix-first deadlines", "Fristen für „Zuerst beheben“")}>
      <p className="system-section-help">
        {t("Days from first sighting to the deadline on the ", "Tage von der ersten Sichtung bis zur Frist auf der Seite ")}
        <Link to="/fix-first">{t("Fix first", "Zuerst beheben")}</Link>
        {t(" page. Internet-facing items move one step up. ", ". Aus dem Internet erreichbare rücken eine Stufe hoch. ")}
        <DocsLink path="guide/fix-first/">{t("Deadlines", "Fristen")}</DocsLink>
      </p>
      {failed ? (
        <ErrorState title={t("The deadlines could not be loaded.", "Die Fristen konnten nicht geladen werden.")} />
      ) : saved === null ? (
        <LoadingRegion label={t("Loading deadlines", "Fristen werden geladen")}>
          <SkeletonRows rows={1} height={56} />
        </LoadingRegion>
      ) : (
        <form
          className="remediation-policy"
          onSubmit={(event) => {
            event.preventDefault();
            if (valid && changed) void handleSave();
          }}
        >
          {TIERS.map((tier) => (
            <label key={tier} className="remediation-policy-field">
              <span>{tierLabel(tier, t)}</span>
              <span className="remediation-policy-input">
                <input
                  className="system-input"
                  type="number"
                  min={1}
                  max={MAX_DAYS}
                  inputMode="numeric"
                  value={draft[tier] ?? ""}
                  onChange={(event) => setDraft({ ...draft, [tier]: event.target.value })}
                />
                <span>{t("days", "Tage")}</span>
              </span>
            </label>
          ))}
          <div className="remediation-policy-actions">
            <button type="submit" className="btn btn-primary" disabled={!valid || !changed || saving} aria-busy={saving || undefined}>
              <BusyLabel busy={saving}>{t("Save", "Speichern")}</BusyLabel>
            </button>
          </div>
        </form>
      )}
    </Section>
  );
};
