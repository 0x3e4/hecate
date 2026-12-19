import { useEffect, useState } from "react";

import { fetchServiceEvents } from "../api/services";
import { usePersistentState } from "../hooks/usePersistentState";
import { useI18n } from "../i18n/context";
import type { ServiceEvent } from "../types";
import { EmptyState, LoadingState, Section } from "../ui/primitives";
import { EventLine } from "./InventoryServicesPanel";

const SHOWN = 15;
const DAY_OPTIONS = [7, 30, 90, 180];
type KindFilter = "news" | "incident" | "maintenance" | "security" | "mention";

/** What a kind filter keeps. "news" leaves out planned and finished maintenances, which would bury the rest. */
const keep = (event: ServiceEvent, kind: KindFilter): boolean =>
  kind === "news" ? event.kind !== "maintenance" || event.open : event.kind === kind;

/**
 * Services page: what happened at the services you follow in the period, newest
 * first (incidents, maintenances, their own security notices, CERT advisories naming
 * them). `version` changes when a service was added, checked or removed.
 */
export const ServiceNewsSection = ({ version }: { version: number }) => {
  const { t } = useI18n();
  const [days, setDays] = usePersistentState<number>("hecate.services.days", 30);
  const [kind, setKind] = usePersistentState<KindFilter>("hecate.services.kind", "news");
  const [events, setEvents] = useState<ServiceEvent[] | null>(null);
  const [failed, setFailed] = useState(false);
  const [all, setAll] = useState(false);

  useEffect(() => {
    let cancelled = false;
    setFailed(false);
    fetchServiceEvents({ days, limit: 500 })
      .then((res) => !cancelled && setEvents(res.items))
      .catch(() => !cancelled && setFailed(true));
    return () => {
      cancelled = true;
    };
  }, [days, version]);

  const kept = (events ?? []).filter((event) => keep(event, kind));
  const shown = all ? kept : kept.slice(0, SHOWN);
  return (
    <Section title={t("What happened", "Was passiert ist")} className="services-news">
      <div className="filter-row services-news-filters">
        <label className="inventory-control">
          <span>{t("Show", "Zeigen")}</span>
          <select value={kind} onChange={(e) => setKind(e.target.value as KindFilter)}>
            <option value="news">{t("Incidents and notices", "Störungen und Meldungen")}</option>
            <option value="incident">{t("Incidents", "Störungen")}</option>
            <option value="maintenance">{t("Maintenance", "Wartungen")}</option>
            <option value="security">{t("Security notices", "Sicherheitsmeldungen")}</option>
            <option value="mention">{t("CERT mentions", "CERT-Erwähnungen")}</option>
          </select>
        </label>
        <label className="inventory-control">
          <span>{t("Period", "Zeitraum")}</span>
          <select value={days} onChange={(e) => setDays(Number(e.target.value))}>
            {DAY_OPTIONS.map((option) => (
              <option key={option} value={option}>{t(`Last ${option} days`, `Letzte ${option} Tage`)}</option>
            ))}
          </select>
        </label>
      </div>
      {failed ? (
        <p className="inventory-note">{t("The events could not be loaded.", "Die Ereignisse konnten nicht geladen werden.")}</p>
      ) : events === null ? (
        <LoadingState label={t("Loading events…", "Ereignisse werden geladen…")} />
      ) : kept.length === 0 ? (
        <EmptyState title={t("Nothing happened in this period.", "In diesem Zeitraum ist nichts passiert.")} />
      ) : (
        <>
          <ul className="services-events">
            {shown.map((event) => <EventLine key={event.id} event={event} showService />)}
          </ul>
          {kept.length > SHOWN && (
            <button type="button" className="btn services-more" onClick={() => setAll(!all)}>
              {all ? t("Show fewer", "Weniger zeigen") : t(`Show all ${kept.length}`, `Alle ${kept.length} zeigen`)}
            </button>
          )}
        </>
      )}
    </Section>
  );
};
