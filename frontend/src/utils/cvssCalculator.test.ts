import { describe, expect, it } from "vitest";

import { cvssCalculatorUrl, cvssVersionOf } from "./cvssCalculator";

describe("cvssCalculatorUrl", () => {
  it("opens FIRST's 4.0 calculator with the vector in the hash", () => {
    const vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N";
    expect(cvssCalculatorUrl(vector)).toBe(`https://www.first.org/cvss/calculator/cvsscalc40#${vector}`);
  });

  it("opens FIRST's 3.1 and 3.0 calculators", () => {
    expect(cvssCalculatorUrl("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")).toMatch(/calculator\/3\.1#CVSS:3\.1\//);
    expect(cvssCalculatorUrl("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")).toMatch(/calculator\/3\.0#CVSS:3\.0\//);
  });

  it("sends a 2.0 vector to NVD's calculator, which still has one", () => {
    expect(cvssCalculatorUrl("AV:N/AC:L/Au:N/C:P/I:P/A:P", "2.0")).toBe(
      "https://nvd.nist.gov/vuln-metrics/cvss/v2-calculator?vector=(AV%3AN%2FAC%3AL%2FAu%3AN%2FC%3AP%2FI%3AP%2FA%3AP)",
    );
  });

  it("gives no link without a vector or a version it knows", () => {
    expect(cvssCalculatorUrl(null)).toBeNull();
    expect(cvssCalculatorUrl("AV:N/AC:L")).toBeNull();
  });

  it("reads the version from the source's label", () => {
    expect(cvssVersionOf(null, "v31")).toBe("3.1");
    expect(cvssVersionOf(null, "4")).toBe("4.0");
    expect(cvssVersionOf(null, "CVSS:3.0")).toBe("3.0");
  });
});
