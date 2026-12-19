import type { TranslateFn } from "../i18n/context";

/** Monday first, the backend's weekday numbering (0 = Monday). */
export const weekdayNames = (t: TranslateFn): string[] => [
  t("Monday", "Montag"),
  t("Tuesday", "Dienstag"),
  t("Wednesday", "Mittwoch"),
  t("Thursday", "Donnerstag"),
  t("Friday", "Freitag"),
  t("Saturday", "Samstag"),
  t("Sunday", "Sonntag"),
];

export const digestRuleDescription = (weekday: number, hour: number, t: TranslateFn): string => {
  const day = weekdayNames(t)[Math.min(Math.max(Math.trunc(weekday), 0), 6)];
  const time = `${String(Math.min(Math.max(Math.trunc(hour), 0), 23)).padStart(2, "0")}:00`;
  return t(`Every ${day} at ${time} (server time)`, `Jeden ${day} um ${time} (Serverzeit)`);
};
