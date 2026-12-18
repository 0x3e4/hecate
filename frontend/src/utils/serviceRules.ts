import type { TranslateFn } from "../i18n/context";
import type { FollowedService, NotificationRule, ServiceRuleEvent } from "../types";

/** The events a `service` notification rule can watch, in form order. */
export const SERVICE_RULE_EVENTS: ServiceRuleEvent[] = [
  "service_incident",
  "service_maintenance",
  "service_security",
  "service_mention",
];

export function serviceEventLabel(event: ServiceRuleEvent, t: TranslateFn): string {
  switch (event) {
    case "service_incident": return t("Incidents", "Störungen");
    case "service_maintenance": return t("Maintenance", "Wartungen");
    case "service_security": return t("Security notices", "Sicherheitsmeldungen");
    case "service_mention": return t("Named in a CERT advisory", "In einer CERT-Meldung genannt");
  }
}

/** Only the events a service rule takes, in form order. */
export function serviceRuleEvents(values: string[]): ServiceRuleEvent[] {
  return SERVICE_RULE_EVENTS.filter((event) => values.includes(event));
}

export function notifyOnLabel(value: string | null | undefined, t: TranslateFn): string {
  switch (value) {
    case "every": return t("every update", "jede Aktualisierung");
    case "start": return t("start only", "nur Beginn");
    default: return t("start and end", "Beginn und Ende");
  }
}

/** One line for the rule list: the events, then what narrows them. */
export function serviceRuleDescription(rule: NotificationRule, services: FollowedService[], t: TranslateFn): string {
  const events = serviceRuleEvents(rule.eventTypes);
  const scope: string[] = [];
  const ids = rule.serviceIds ?? [];
  if (ids.length) {
    const names = ids.map((id) => services.find((s) => s.id === id)?.name).filter((n): n is string => Boolean(n));
    scope.push(names.length === ids.length && names.length <= 3 ? names.join(", ") : t(`${ids.length} services`, `${ids.length} Dienste`));
  }
  if (rule.serviceCriticalOnly) scope.push(t("business critical only", "nur geschäftskritische"));
  if (events.includes("service_incident") && rule.serviceMinImpact) scope.push(`${t("impact", "Auswirkung")} >= ${rule.serviceMinImpact}`);
  if (events.some((e) => e === "service_incident" || e === "service_maintenance")) scope.push(notifyOnLabel(rule.serviceNotifyOn, t));
  if (events.includes("service_security") && rule.scanSeverityThreshold) scope.push(`>= ${rule.scanSeverityThreshold}`);
  const head = events.map((e) => serviceEventLabel(e, t)).join(", ") || "n/a";
  return `${head}; ${scope.join(", ") || t("all services", "alle Dienste")}`;
}
