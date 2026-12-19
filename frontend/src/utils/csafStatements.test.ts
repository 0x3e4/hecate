import { describe, expect, it } from "vitest";

import type { CsafStatement } from "../api/csaf";
import { commonFix, csafStatusLabel, csafVersions, sortStatements } from "./csafStatements";

const en = (english: string) => english;
const st = (over: Partial<CsafStatement>): CsafStatement => ({
  status: "affected", vendor: "Siemens", product: "Mendix Runtime V10", version: "", range: "", fix: "",
  severity: null, score: null, inventory: [], ...over,
});

describe("csaf statements", () => {
  it("shows the range without the vers scheme", () => {
    expect(csafVersions(st({ range: "vers:intdot/<10.24.30" }))).toBe("<10.24.30");
    expect(csafVersions(st({ range: "vers:generic/>=1.0|<2.0" }))).toBe(">=1.0, <2.0");
    expect(csafVersions(st({ range: "vers:all/*" }))).toBe("");
    expect(csafVersions(st({ version: "9.3(3)" }))).toBe("9.3(3)");
    expect(csafStatusLabel("not_affected", en)).toBe("Not affected");
  });

  it("puts your inventory and affected statements first", () => {
    const sorted = sortStatements([
      st({ status: "fixed", product: "A" }),
      st({ status: "affected", product: "B" }),
      st({ status: "not_affected", product: "C", inventory: [{ itemId: "i", name: "n", version: "1" }] }),
    ]);
    expect(sorted.map((s) => s.product)).toEqual(["C", "B", "A"]);
  });

  it("finds a fix text shared by every statement", () => {
    expect(commonFix([st({ fix: "Update" }), st({ fix: "Update" }), st({ fix: "" })])).toBe("Update");
    expect(commonFix([st({ fix: "Update" }), st({ fix: "Other" })])).toBe("");
    expect(commonFix([st({ fix: "Update" })])).toBe("");
  });
});
