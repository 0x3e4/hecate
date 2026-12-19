import { useCallback, useEffect, useState } from "react";

import { fetchFollowedServices } from "../api/services";
import { InventoryServicesPanel } from "../components/InventoryServicesPanel";
import { ServiceNewsSection } from "../components/ServiceNewsSection";
import { useI18n } from "../i18n/context";
import type { FollowedService } from "../types";
import { PageHeader } from "../ui/primitives";

/**
 * Services: the SaaS and cloud services you follow, what their status pages say
 * now, and what happened at them (docs/guide/services.md). Kept off the Advisories
 * page, which belongs to vulnerabilities.
 */
export const ServicesPage = () => {
  const { t } = useI18n();
  const [services, setServices] = useState<FollowedService[]>([]);
  const [watchEnabled, setWatchEnabled] = useState(true);
  const [loaded, setLoaded] = useState(false);
  const [version, setVersion] = useState(0);

  const load = useCallback(async () => {
    try {
      const response = await fetchFollowedServices();
      setServices(response.items);
      setWatchEnabled(response.watchEnabled);
    } catch {
      // The panel shows its empty state.
    } finally {
      setLoaded(true);
      setVersion((v) => v + 1);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  return (
    <div className="page services-page">
      <PageHeader
        title={t("Services", "Dienste")}
        description={t(
          "The SaaS and cloud services you rely on: their status now, outages and maintenances, their security notices and the CERT advisories that name them.",
          "Die SaaS- und Cloud-Dienste, auf die Sie sich verlassen: ihr Zustand jetzt, Störungen und Wartungen, ihre Sicherheitsmeldungen und die CERT-Meldungen, die sie nennen.",
        )}
      />
      <InventoryServicesPanel services={services} loaded={loaded} watchEnabled={watchEnabled} onChanged={load} />
      {loaded && services.length > 0 && <ServiceNewsSection version={version} />}
    </div>
  );
};
