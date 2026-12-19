import { useEffect, useState } from "react";
import type { AxiosError } from "axios";
import { LuPlus, LuRefreshCw } from "react-icons/lu";

import "../screens/advisory-feeds.css";

import {
  createCsafSource,
  deleteCsafSource,
  fetchCsafPresets,
  fetchCsafSources,
  pullCsafSource,
  updateCsafSource,
  type CsafPreset,
  type CsafPresetGroup,
  type CsafRunResult,
  type CsafSource,
} from "../api/csaf";
import { useI18n, type TranslateFn } from "../i18n/context";
import { BusyLabel, EmptyState, ErrorState, Section } from "../ui/primitives";
import { formatDateTime } from "../utils/dateFormat";
import { ConfirmDialog } from "./ConfirmDialog";
import { DocsLink } from "./DocsLink";
import { LoadingRegion, SkeletonRows } from "./Skeleton";
import { useToastContext } from "./ToastProvider";

const errorDetail = (error: unknown, fallback: string): string => {
  const detail = (error as AxiosError<{ detail?: unknown }>).response?.data?.detail;
  return typeof detail === "string" ? detail : fallback;
};

export const runSummary = (result: CsafRunResult, t: TranslateFn): string => {
  const parts = [t(`${result.new} new`, `${result.new} neu`), t(`${result.updated} updated`, `${result.updated} geändert`)];
  if (result.failed) parts.push(t(`${result.failed} failed`, `${result.failed} fehlgeschlagen`));
  if (result.pending) parts.push(t(`${result.pending} left for the next run`, `${result.pending} für den nächsten Lauf`));
  return parts.join(" · ");
};

interface FormState {
  name: string;
  url: string;
  allowGreen: boolean;
}

const EMPTY_FORM: FormState = { name: "", url: "", allowGreen: false };

const PRESET_GROUPS: { id: CsafPresetGroup; en: string; de: string }[] = [
  { id: "coordinator", en: "CERTs and coordinators", de: "CERTs und Koordinatoren" },
  { id: "software", en: "Software and network", de: "Software und Netzwerk" },
  { id: "industrial", en: "Industrial (OT)", de: "Industrie (OT)" },
];

/** System -> Data: CSAF providers Hecate reads vendor advisories from. */
export const CsafSourcesPanel = () => {
  const { t } = useI18n();
  const { showToast } = useToastContext();
  const [sources, setSources] = useState<CsafSource[]>([]);
  const [presets, setPresets] = useState<CsafPreset[]>([]);
  const [enabled, setEnabled] = useState(true);
  const [status, setStatus] = useState<"loading" | "ready" | "error">("loading");
  const [editing, setEditing] = useState<string | null>(null);
  const [form, setForm] = useState<FormState>(EMPTY_FORM);
  const [saving, setSaving] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [pullingId, setPullingId] = useState<string | null>(null);
  const [deleting, setDeleting] = useState<CsafSource | null>(null);

  useEffect(() => {
    fetchCsafSources()
      .then((list) => {
        setSources(list.items);
        setEnabled(list.enabled);
        setStatus("ready");
      })
      .catch(() => setStatus("error"));
    fetchCsafPresets().then(setPresets).catch(() => setPresets([]));
  }, []);

  const edited = editing ? sources.find((s) => s.id === editing) : undefined;
  const replace = (updated: CsafSource) => setSources((current) => current.map((s) => (s.id === updated.id ? updated : s)));
  const unusedPresets = presets.filter((p) => !sources.some((s) => s.url === p.url || s.name.toLowerCase() === p.name.toLowerCase()));
  const pickedPreset = presets.find((p) => p.url === form.url);

  const openForm = (source?: CsafSource) => {
    setEditing(source?.id ?? "");
    setForm(source ? { name: source.name, url: source.url, allowGreen: source.allowGreen } : EMPTY_FORM);
  };
  const closeForm = () => {
    setEditing(null);
    setForm(EMPTY_FORM);
  };

  const handleSave = async () => {
    setSaving(true);
    try {
      if (edited) {
        const updated = await updateCsafSource(edited.id, {
          name: form.name.trim(),
          allowGreen: form.allowGreen,
          ...(form.url.trim() !== edited.url ? { url: form.url.trim() } : {}),
        });
        replace(updated);
        showToast(t(`Source "${updated.name}" saved.`, `Quelle „${updated.name}“ gespeichert.`), "success");
      } else {
        const created = await createCsafSource({ name: form.name.trim(), url: form.url.trim(), allowGreen: form.allowGreen });
        setSources((current) => [...current, created]);
        showToast(
          t(`Source "${created.name}" added. Use Read now or wait for the next run.`, `Quelle „${created.name}“ hinzugefügt. Jetzt lesen oder auf den nächsten Lauf warten.`),
          "success",
        );
      }
      closeForm();
    } catch (error) {
      showToast(errorDetail(error, t("Failed to save the source.", "Quelle konnte nicht gespeichert werden.")), "error");
    } finally {
      setSaving(false);
    }
  };

  const handleToggle = async (source: CsafSource) => {
    setBusyId(source.id);
    try {
      replace(await updateCsafSource(source.id, { enabled: !source.enabled }));
    } catch (error) {
      showToast(errorDetail(error, t("Failed to save the source.", "Quelle konnte nicht gespeichert werden.")), "error");
    } finally {
      setBusyId(null);
    }
  };

  const handlePull = async (source: CsafSource) => {
    setPullingId(source.id);
    try {
      const answer = await pullCsafSource(source.id);
      if (answer.source) replace(answer.source);
      if (answer.ok && answer.result) {
        showToast(`${source.name}: ${runSummary(answer.result, t)}`, "success");
      } else {
        showToast(`${source.name}: ${answer.error ?? t("Reading failed.", "Lesen fehlgeschlagen.")}`, "error");
      }
    } catch (error) {
      showToast(errorDetail(error, t("Reading failed.", "Lesen fehlgeschlagen.")), "error");
    } finally {
      setPullingId(null);
    }
  };

  const handleDelete = async (source: CsafSource) => {
    try {
      await deleteCsafSource(source.id);
      setSources((current) => current.filter((s) => s.id !== source.id));
      if (editing === source.id) closeForm();
      showToast(t(`Source "${source.name}" removed.`, `Quelle „${source.name}“ entfernt.`), "success");
    } catch (error) {
      showToast(errorDetail(error, t("Failed to remove the source.", "Quelle konnte nicht entfernt werden.")), "error");
    } finally {
      setDeleting(null);
    }
  };

  const canSave = form.name.trim().length > 0 && form.url.trim().length > 0 && !saving;

  return (
    <Section
      title={t("Vendor advisories (CSAF)", "Herstellermeldungen (CSAF)")}
      actions={
        <button type="button" className="btn btn-secondary" onClick={() => openForm()} disabled={editing !== null}>
          <LuPlus aria-hidden="true" />
          {t("Add source", "Quelle hinzufügen")}
        </button>
      }
    >
      <p className="system-section-help">
        {t(
          "Machine-readable advisories from vendors and CERTs. Hecate checks your inventory against the product versions they name.",
          "Maschinenlesbare Meldungen von Herstellern und CERTs. Hecate gleicht dein Inventar mit den Produktversionen darin ab.",
        )}{" "}
        <DocsLink path="guide/csaf/">{t("CSAF sources", "CSAF-Quellen")}</DocsLink>
      </p>

      {!enabled && (
        <p className="advisory-feeds-note" role="status">
          {t("CSAF is switched off on the server, so no source is read.", "CSAF ist auf dem Server abgeschaltet, deshalb wird keine Quelle gelesen.")}
        </p>
      )}

      {editing !== null && (
        <form
          className="well system-form advisory-feeds-form"
          onSubmit={(event) => {
            event.preventDefault();
            if (canSave) void handleSave();
          }}
        >
          {!edited && unusedPresets.length > 0 && (
            <fieldset className="advisory-feeds-field--wide csaf-catalog">
              <legend>{t("Known providers", "Bekannte Anbieter")}</legend>
              {PRESET_GROUPS.map((group) => {
                const entries = unusedPresets.filter((p) => p.group === group.id);
                if (entries.length === 0) return null;
                return (
                  <div key={group.id} className="csaf-catalog-group">
                    <span className="csaf-catalog-group-name">{t(group.en, group.de)}</span>
                    <div className="csaf-catalog-list">
                      {entries.map((preset) => (
                        <button
                          key={preset.id}
                          type="button"
                          className="csaf-catalog-item"
                          aria-pressed={form.url === preset.url}
                          onClick={() => setForm({ ...form, name: preset.name, url: preset.url })}
                        >
                          {preset.name}
                        </button>
                      ))}
                    </div>
                  </div>
                );
              })}
              {pickedPreset?.note && <p className="csaf-catalog-note">{pickedPreset.note}</p>}
            </fieldset>
          )}
          <label className="advisory-feeds-field">
            <span>{t("Name", "Name")}</span>
            <input
              className="system-input"
              value={form.name}
              maxLength={120}
              onChange={(event) => setForm({ ...form, name: event.target.value })}
              placeholder="Siemens ProductCERT"
            />
          </label>
          <label className="advisory-feeds-field">
            <span>URL</span>
            <input
              className="system-input mono"
              value={form.url}
              maxLength={500}
              inputMode="url"
              onChange={(event) => setForm({ ...form, url: event.target.value })}
              placeholder="https://example.com/.well-known/csaf/provider-metadata.json"
            />
          </label>
          <label className="advisory-feeds-kind csaf-green">
            <input type="checkbox" checked={form.allowGreen} onChange={(event) => setForm({ ...form, allowGreen: event.target.checked })} />
            <span>
              <strong>{t("Also read TLP:GREEN", "Auch TLP:GREEN lesen")}</strong>
              <span className="advisory-feeds-kind-help">
                {t(
                  "Only if your organisation may receive them. They stay on this instance; AMBER and RED are never read.",
                  "Nur wenn deine Organisation sie bekommen darf. Sie bleiben in dieser Instanz; AMBER und RED werden nie gelesen.",
                )}
              </span>
            </span>
          </label>
          <p className="advisory-feeds-hint">
            {t(
              "A provider-metadata.json, a ROLIE feed, a directory with changes.csv or an RSS feed that links CSAF documents. A domain alone means its /.well-known/csaf/provider-metadata.json.",
              "Eine provider-metadata.json, ein ROLIE-Feed, ein Verzeichnis mit changes.csv oder ein RSS-Feed, der CSAF-Dokumente verlinkt. Eine Domain allein meint ihre /.well-known/csaf/provider-metadata.json.",
            )}
          </p>
          <div className="advisory-feeds-actions">
            <button type="submit" className="btn btn-primary" disabled={!canSave} aria-busy={saving || undefined}>
              <BusyLabel busy={saving}>{edited ? t("Save", "Speichern") : t("Add source", "Quelle hinzufügen")}</BusyLabel>
            </button>
            <button type="button" className="btn btn-secondary" onClick={closeForm}>
              {t("Cancel", "Abbrechen")}
            </button>
          </div>
        </form>
      )}

      {status === "loading" ? (
        <LoadingRegion label={t("Loading CSAF sources", "CSAF-Quellen werden geladen")} className="system-skeleton">
          <SkeletonRows rows={2} height={36} />
        </LoadingRegion>
      ) : status === "error" ? (
        <ErrorState title={t("CSAF sources could not be loaded.", "CSAF-Quellen konnten nicht geladen werden.")} />
      ) : sources.length === 0 ? (
        <EmptyState title={t("No CSAF source yet.", "Noch keine CSAF-Quelle.")} />
      ) : (
        <div className="table-scroll">
          <table className="system-table advisory-feeds-table">
            <thead>
              <tr>
                <th scope="col">{t("Name", "Name")}</th>
                <th scope="col">{t("Documents", "Dokumente")}</th>
                <th scope="col">{t("Last read", "Zuletzt gelesen")}</th>
                <th scope="col">{t("State", "Zustand")}</th>
                <th scope="col" className="system-cell-action">{t("Actions", "Aktionen")}</th>
              </tr>
            </thead>
            <tbody>
              {sources.map((source) => (
                <tr key={source.id} className={source.enabled ? undefined : "advisory-feeds-off"}>
                  <td className="system-cell-name">
                    <strong>{source.name}</strong>
                    {source.publisher && source.publisher !== source.name && <div className="csaf-muted">{source.publisher}</div>}
                    <div className="advisory-feeds-url csaf-muted mono">{source.url}</div>
                  </td>
                  <td data-label={t("Documents", "Dokumente")}>{source.documents.toLocaleString()}</td>
                  <td data-label={t("Last read", "Zuletzt gelesen")}>
                    {source.lastRunAt ? formatDateTime(source.lastRunAt) : t("never", "nie")}
                    {source.lastStatus === "error" ? (
                      <div className="csaf-failed">
                        <strong>{t("Failed", "Fehlgeschlagen")}</strong> <span className="csaf-muted">{source.lastError}</span>
                      </div>
                    ) : source.lastResult ? (
                      <div className="csaf-muted">{runSummary(source.lastResult, t)}</div>
                    ) : null}
                  </td>
                  <td data-label={t("State", "Zustand")}>
                    <button
                      type="button"
                      className={`system-toggle${source.enabled ? "" : " system-toggle--off"}`}
                      aria-pressed={source.enabled}
                      disabled={busyId === source.id}
                      aria-busy={busyId === source.id || undefined}
                      onClick={() => void handleToggle(source)}
                      title={t("Click to switch on or off", "Klicken zum Ein- oder Ausschalten")}
                    >
                      <BusyLabel busy={busyId === source.id}>{source.enabled ? t("on", "an") : t("off", "aus")}</BusyLabel>
                    </button>
                    {source.allowGreen && <span className="chip csaf-tlp">TLP:GREEN</span>}
                  </td>
                  <td className="system-cell-action">
                    <span className="system-row-actions">
                      <button
                        type="button"
                        className="btn btn-secondary"
                        onClick={() => void handlePull(source)}
                        disabled={pullingId !== null || !enabled}
                        aria-busy={pullingId === source.id || undefined}
                      >
                        <BusyLabel busy={pullingId === source.id}>
                          {pullingId !== source.id && <LuRefreshCw aria-hidden="true" />}
                          {t("Read now", "Jetzt lesen")}
                        </BusyLabel>
                      </button>
                      <button type="button" className="btn btn-secondary" onClick={() => openForm(source)} disabled={editing !== null}>
                        {t("Edit", "Bearbeiten")}
                      </button>
                      <button type="button" className="btn btn-secondary system-btn-danger" onClick={() => setDeleting(source)}>
                        {t("Remove", "Entfernen")}
                      </button>
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {deleting && (
        <ConfirmDialog
          title={t(`Remove "${deleting.name}"?`, `„${deleting.name}“ entfernen?`)}
          message={t(
            "Its documents are deleted too, and the inventory matches they gave disappear.",
            "Ihre Dokumente werden mitgelöscht, und die Inventar-Treffer daraus verschwinden.",
          )}
          confirmLabel={t("Remove", "Entfernen")}
          onConfirm={() => handleDelete(deleting)}
          onCancel={() => setDeleting(null)}
        />
      )}
    </Section>
  );
};
