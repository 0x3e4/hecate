import { describe, expect, it } from "vitest";

import { digestRuleDescription, weekdayNames } from "./digestRules";

const en = (english: string) => english;
const de = (_english: string, german: string) => german;

describe("digest rules", () => {
  it("numbers the week from Monday like the backend", () => {
    expect(weekdayNames(en)[0]).toBe("Monday");
    expect(weekdayNames(en)[6]).toBe("Sunday");
  });

  it("describes the slot and clamps junk", () => {
    expect(digestRuleDescription(0, 8, en)).toBe("Every Monday at 08:00 (server time)");
    expect(digestRuleDescription(4, 17, de)).toBe("Jeden Freitag um 17:00 (Serverzeit)");
    expect(digestRuleDescription(9, 30, en)).toBe("Every Sunday at 23:00 (server time)");
  });
});
