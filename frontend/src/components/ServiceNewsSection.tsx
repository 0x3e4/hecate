import { useEffect, useState } from "react";
import { Link } from "react-router-dom";

import { fetchServiceEvents } from "../api/services";
import { useI18n } from "../i18n/context";
import type { ServiceEvent } from "../types";
import { Section } from "../ui/primitives";
import { EventLine } from "./InventoryServicesPanel";

const SHOWN = 8;

/**
 * Advisories page: what happened at the services you follow in the period, newest
 * first (incidents, maintenances, their own security notices, CERT advisories naming
 * them). Nothing is shown while you follow none or nothing happened.
 */
export const ServiceNewsSection = ({ days }: { days: number }) => {
  const { t } = useI18n();
  const [events, setEvents] = useState<ServiceEvent[]>([]);
  const [all, setAll] = useState(false);

  useEffect(() => {
    let cancelled = false;
    fetchServiceEvents({ days, limit: 200 })
      // A maintenance is news while it runs; planned and finished ones stay on the service's page.
      .then((res) => !cancelled && setEvents(res.items.filter((e) => e.kind !== "maintenance" || e.open)))
      .catch(() => {
        /* followed services are optional context for this page */
      });
    return () => {
      cancelled = true;
    };
  }, [days]);

  if (events.length === 0) return null;
  const shown = all ? events : events.slice(0, SHOWN);
  return (
    <Section
      title={t("Your services", "Ihre Dienste")}
      className="cert-services"
      actions={
        <Link to="/inventory" state={{ tab: "services" }} className="btn">
          {t("Followed services", "Gefolgte Dienste")}
        </Link>
      }
    >
      <ul className="services-events">
        {shown.map((event) => <EventLine key={event.id} event={event} showService />)}
      </ul>
      {events.length > SHOWN && (
        <button type="button" className="btn cert-services-more" onClick={() => setAll(!all)}>
          {all ? t("Show fewer", "Weniger zeigen") : t(`Show all ${events.length}`, `Alle ${events.length} zeigen`)}
        </button>
      )}
    </Section>
  );
};
