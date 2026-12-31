// Links a CVSS vector to a calculator that opens with it filled in: FIRST's for 3.0, 3.1 and 4.0
// (the vector goes in the hash), NVD's for 2.0, which FIRST no longer hosts.

const FIRST_PATHS: Record<string, string> = {
  "4.0": "cvsscalc40",
  "3.1": "3.1",
  "3.0": "3.0",
};

/** "4.0" from "CVSS:4.0/AV:N/...", or the given version ("4", "v31", "3.1"); null if unknown. */
export const cvssVersionOf = (vector?: string | null, version?: string | null): string | null => {
  const prefix = vector?.trim().match(/^CVSS:(\d\.\d)\//i)?.[1];
  if (prefix) return prefix;
  const raw = version?.trim().replace(/^CVSS:/i, "").replace(/^v/i, "");
  if (!raw) return null;
  if (/^\d{2}$/.test(raw)) return `${raw[0]}.${raw[1]}`;
  if (/^\d$/.test(raw)) return `${raw}.0`;
  return /^\d\.\d$/.test(raw) ? raw : null;
};

export const cvssCalculatorUrl = (vector?: string | null, version?: string | null): string | null => {
  const value = vector?.trim();
  if (!value) return null;
  const v = cvssVersionOf(value, version);
  if (!v) return null;
  const firstPath = FIRST_PATHS[v];
  if (firstPath) return `https://www.first.org/cvss/calculator/${firstPath}#${value}`;
  if (v === "2.0") {
    const bare = value.replace(/^\(|\)$/g, "");
    return `https://nvd.nist.gov/vuln-metrics/cvss/v2-calculator?vector=${encodeURIComponent(`(${bare})`)}`;
  }
  return null;
};
