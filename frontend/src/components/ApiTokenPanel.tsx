import { useEffect, useState } from "react";
import type { AxiosError } from "axios";
import { LuCheck, LuCopy } from "react-icons/lu";

import "../screens/api-tokens.css";
import "../screens/scan-target.css";

import { createApiToken, fetchApiTokens, revokeApiToken } from "../api/apiTokens";
import { useI18n } from "../i18n/context";
import type { ApiToken, ApiTokenCreated, ApiTokenScope } from "../types";
import { BusyLabel, EmptyState, ErrorState, IconButton } from "../ui/primitives";
import { limitsTargets, MAX_TARGET_PATTERNS, parseTargetPatterns } from "../utils/apiTokenTargets";
import { formatDateOnly, formatDateTime } from "../utils/dateFormat";
import { LoadingRegion, SkeletonRows } from "./Skeleton";
import { DocsLink } from "./DocsLink";
import { useToastContext } from "./ToastProvider";

const DEFAULT_EXPIRY = "365";

/**
 * Admin manager for API tokens (System, Access Control). A token carries scopes
 * and opens only the routes of those scopes, so a pipeline never needs the admin
 * password, and one leaked token can be revoked without touching the others.
 */
export const ApiTokenPanel = () => {
  const { t } = useI18n();
  const { showToast } = useToastContext();
  const [tokens, setTokens] = useState<ApiToken[]>([]);
  const [status, setStatus] = useState<"loading" | "ready" | "unavailable" | "error">("loading");
  const [name, setName] = useState("");
  const [scopes, setScopes] = useState<ApiTokenScope[]>(["scan:submit"]);
  const [expiry, setExpiry] = useState(DEFAULT_EXPIRY);
  const [targetsText, setTargetsText] = useState("");
  const [created, setCreated] = useState<ApiTokenCreated | null>(null);
  const [copied, setCopied] = useState(false);
  const [creating, setCreating] = useState(false);
  const [confirmingId, setConfirmingId] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  useEffect(() => {
    fetchApiTokens()
      .then((items) => {
        setTokens(items);
        setStatus("ready");
      })
      .catch((error: AxiosError) => {
        setStatus(error.response?.status === 403 ? "unavailable" : "error");
      });
  }, []);

  useEffect(() => {
    if (!copied) return;
    const timer = setTimeout(() => setCopied(false), 1500);
    return () => clearTimeout(timer);
  }, [copied]);

  const scopeOptions: { value: ApiTokenScope; label: string }[] = [
    { value: "scan:submit", label: t("Submit scans", "Scans einreichen") },
    { value: "inventory:report", label: t("Report deployed versions", "Ausgerollte Versionen melden") },
    { value: "sbom:import", label: t("Import SBOMs (hosts, nodes)", "SBOMs importieren (Hosts, Nodes)") },
    { value: "inventory:sync", label: t("Sync server lists", "Serverlisten abgleichen") },
  ];

  const toggleScope = (scope: ApiTokenScope) => {
    setScopes((current) => (current.includes(scope) ? current.filter((s) => s !== scope) : [...current, scope]));
  };

  const showsTargets = limitsTargets(scopes);
  const targetPatterns = showsTargets ? parseTargetPatterns(targetsText) : null;
  const tooManyTargets = (targetPatterns?.length ?? 0) > MAX_TARGET_PATTERNS;

  const handleCreate = async () => {
    setCreating(true);
    try {
      const token = await createApiToken({
        name: name.trim(),
        scopes,
        expiresInDays: expiry ? Number(expiry) : null,
        targets: targetPatterns,
      });
      setTokens((current) => [token, ...current]);
      setCreated(token);
      setName("");
      setScopes(["scan:submit"]);
      setExpiry(DEFAULT_EXPIRY);
      setTargetsText("");
    } catch {
      showToast(t("Failed to create the token.", "Token konnte nicht erstellt werden."), "error");
    } finally {
      setCreating(false);
    }
  };

  const handleRevoke = async (token: ApiToken) => {
    setBusyId(token.id);
    try {
      await revokeApiToken(token.id);
      setTokens((current) => current.filter((item) => item.id !== token.id));
      if (created?.id === token.id) setCreated(null);
      showToast(t(`Token "${token.name}" revoked.`, `Token „${token.name}“ widerrufen.`), "success");
    } catch {
      showToast(t("Failed to revoke the token.", "Token konnte nicht widerrufen werden."), "error");
    } finally {
      setBusyId(null);
      setConfirmingId(null);
    }
  };

  const handleCopy = async (value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
    } catch {
      showToast(t("Failed to copy to clipboard", "Fehler beim Kopieren in die Zwischenablage"), "error");
    }
  };

  return (
    <div className="scan-target-access api-tokens">
      <h2>{t("API tokens", "API-Tokens")}</h2>
      <p className="scan-target-access-intro">
        {t(
          "A token goes to one pipeline or tool and opens only what its scopes allow. Send it as the X-API-Key header. Revoking one leaves the others working.",
          "Ein Token gehört zu einer Pipeline oder einem Werkzeug und öffnet nur, was seine Scopes erlauben. Es wird im Header X-API-Key gesendet. Wird eines widerrufen, laufen die anderen weiter."
        )}
      </p>

      {status === "loading" && (
        <LoadingRegion label={t("Loading API tokens", "API-Tokens werden geladen")} className="scan-target-access-skeleton">
          <SkeletonRows rows={2} height={36} />
        </LoadingRegion>
      )}

      {status === "unavailable" && (
        <EmptyState title={t("API tokens need a system password.", "API-Tokens brauchen ein Systempasswort.")}>
          {t(
            "Without one anyone could create a token.",
            "Ohne eines könnte jeder ein Token erstellen."
          )}{" "}
          <DocsLink path="security-access-control/#api-tokens">{t("API tokens", "API-Tokens")}</DocsLink>
        </EmptyState>
      )}

      {status === "error" && (
        <ErrorState title={t("Failed to load API tokens.", "API-Tokens konnten nicht geladen werden.")}>
          {t("Unlock with the system password, then reload the page.", "Entsperre mit dem Systempasswort und lade die Seite neu.")}
        </ErrorState>
      )}

      {status === "ready" && (
        <>
          <form
            className="api-tokens-form"
            onSubmit={(event) => {
              event.preventDefault();
              void handleCreate();
            }}
          >
            <label className="api-tokens-field">
              <span>{t("Name", "Name")}</span>
              <input
                className="system-input"
                value={name}
                maxLength={64}
                onChange={(event) => setName(event.target.value)}
                placeholder={t("deploy-prod", "deploy-prod")}
              />
            </label>
            <fieldset className="api-tokens-scopes">
              <legend>{t("Scopes", "Scopes")}</legend>
              {scopeOptions.map((option) => (
                <label key={option.value} className="api-tokens-scope">
                  <input
                    type="checkbox"
                    checked={scopes.includes(option.value)}
                    onChange={() => toggleScope(option.value)}
                  />
                  {option.label}
                </label>
              ))}
            </fieldset>
            <label className="api-tokens-field">
              <span>{t("Expires", "Läuft ab")}</span>
              <select className="system-input" value={expiry} onChange={(event) => setExpiry(event.target.value)}>
                <option value="30">{t("In 30 days", "In 30 Tagen")}</option>
                <option value="90">{t("In 90 days", "In 90 Tagen")}</option>
                <option value="365">{t("In one year", "In einem Jahr")}</option>
                <option value="">{t("Never", "Nie")}</option>
              </select>
            </label>
            {showsTargets && (
              <label className="api-tokens-field api-tokens-targets">
                <span>{t("Targets", "Targets")}</span>
                <textarea
                  className="system-input"
                  rows={2}
                  value={targetsText}
                  spellCheck={false}
                  aria-describedby="api-tokens-targets-hint"
                  aria-invalid={tooManyTargets || undefined}
                  onChange={(event) => setTargetsText(event.target.value)}
                  placeholder={"k8s:prod/*\nghcr.io/acme/*"}
                />
                <small id="api-tokens-targets-hint" className="api-tokens-hint">
                  {tooManyTargets
                    ? t(`At most ${MAX_TARGET_PATTERNS} patterns.`, `Höchstens ${MAX_TARGET_PATTERNS} Muster.`)
                    : t(
                        "Empty: any target. One target id per line, * and ? as wildcards. A limited token runs no checks.",
                        "Leer: jedes Target. Eine Target-ID pro Zeile, * und ? als Platzhalter. Ein begrenztes Token führt keine Checks aus."
                      )}{" "}
                  <DocsLink path="security-access-control/#limit-a-token-to-targets">{t("Target patterns", "Target-Muster")}</DocsLink>
                </small>
              </label>
            )}
            <button
              type="submit"
              className="btn-primary"
              disabled={creating || !name.trim() || scopes.length === 0 || tooManyTargets}
              aria-busy={creating || undefined}
            >
              <BusyLabel busy={creating}>{t("Create token", "Token erstellen")}</BusyLabel>
            </button>
          </form>

          {created && (
            <div className="api-tokens-created" role="status">
              <p>
                {t(
                  `Copy "${created.name}" now. It is not shown again.`,
                  `Kopiere „${created.name}“ jetzt. Es wird nicht noch einmal angezeigt.`
                )}
              </p>
              <div className="api-tokens-value">
                <code>{created.token}</code>
                <IconButton
                  label={copied ? t("Copied", "Kopiert") : t("Copy token", "Token kopieren")}
                  onClick={() => void handleCopy(created.token)}
                >
                  {copied ? <LuCheck aria-hidden="true" /> : <LuCopy aria-hidden="true" />}
                </IconButton>
              </div>
              <button type="button" className="btn-secondary" onClick={() => setCreated(null)}>
                {t("Done", "Fertig")}
              </button>
            </div>
          )}

          {tokens.length === 0 ? (
            <EmptyState title={t("No API tokens yet.", "Noch keine API-Tokens.")} />
          ) : (
            <div className="table-scroll scan-target-scroll">
              <table className="scan-target-table scan-target-access-table api-tokens-table">
                <thead>
                  <tr>
                    <th scope="col">{t("Name", "Name")}</th>
                    <th scope="col">{t("Token", "Token")}</th>
                    <th scope="col">{t("Scopes", "Scopes")}</th>
                    <th scope="col">{t("Targets", "Targets")}</th>
                    <th scope="col">{t("Expires", "Läuft ab")}</th>
                    <th scope="col">{t("Last used", "Zuletzt benutzt")}</th>
                    <th scope="col" className="scan-target-access-actions-head">{t("Actions", "Aktionen")}</th>
                  </tr>
                </thead>
                <tbody>
                  {tokens.map((token) => (
                    <tr key={token.id}>
                      <td className="scan-target-access-name">{token.name}</td>
                      <td className="mono scan-target-access-id">{token.tokenPrefix}…</td>
                      <td className="mono api-tokens-scope-list">
                        {token.scopes.map((scope) => (
                          <span key={scope}>{scope}</span>
                        ))}
                      </td>
                      <td data-label={t("Targets", "Targets")} className={token.targets ? "mono api-tokens-scope-list" : undefined}>
                        {token.targets
                          ? token.targets.map((pattern) => <span key={pattern}>{pattern}</span>)
                          : limitsTargets(token.scopes)
                            ? t("Any", "Alle")
                            : "—"}
                      </td>
                      <td data-label={t("Expires", "Läuft ab")}>
                        {token.expired
                          ? t("Expired", "Abgelaufen")
                          : token.expiresAt
                            ? formatDateOnly(token.expiresAt)
                            : t("Never", "Nie")}
                      </td>
                      <td data-label={t("Last used", "Zuletzt benutzt")}>
                        {token.lastUsedAt ? formatDateTime(token.lastUsedAt) : t("Never", "Nie")}
                      </td>
                      <td>
                        <div className="scan-target-access-actions">
                          {confirmingId === token.id ? (
                            <>
                              <button
                                type="button"
                                className="btn-secondary"
                                disabled={busyId === token.id}
                                aria-busy={busyId === token.id || undefined}
                                onClick={() => void handleRevoke(token)}
                              >
                                <BusyLabel busy={busyId === token.id}>{t("Confirm", "Bestätigen")}</BusyLabel>
                              </button>
                              <button type="button" className="btn-secondary" onClick={() => setConfirmingId(null)}>
                                {t("Cancel", "Abbrechen")}
                              </button>
                            </>
                          ) : (
                            <button type="button" className="btn-secondary" onClick={() => setConfirmingId(token.id)}>
                              {t("Revoke", "Widerrufen")}
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </div>
  );
};
