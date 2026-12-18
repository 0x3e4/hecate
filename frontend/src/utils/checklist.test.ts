import { describe, expect, it } from "vitest";
import { clearShown, filterChecklist, pinnedFirst, selectShown, sharedValue, shownSelection, toggleValue } from "./checklist";

const options = [
  { value: "1", label: "log01.example.com", hint: "dmz" },
  { value: "2", label: "log02.example.com", hint: "dmz" },
  { value: "3", label: "web01.example.com", hint: "frontend" },
];

describe("filterChecklist", () => {
  it("keeps everything for a blank query", () => {
    expect(filterChecklist(options, "  ")).toHaveLength(3);
  });

  it("matches every word in label or hint, ignoring case", () => {
    expect(filterChecklist(options, "LOG0").map((o) => o.value)).toEqual(["1", "2"]);
    expect(filterChecklist(options, "frontend web").map((o) => o.value)).toEqual(["3"]);
    expect(filterChecklist(options, "log front")).toEqual([]);
  });
});

describe("selecting the shown options", () => {
  const shown = filterChecklist(options, "log0");

  it("adds the shown ones and keeps earlier picks", () => {
    expect(selectShown(["3"], shown)).toEqual(["3", "1", "2"]);
    expect(selectShown(["1"], shown)).toEqual(["1", "2"]);
  });

  it("clears only the shown ones", () => {
    expect(clearShown(["3", "1", "2"], shown)).toEqual(["3"]);
  });

  it("says whether all, some or none of them are selected", () => {
    expect(shownSelection([], shown)).toBe("none");
    expect(shownSelection(["1", "3"], shown)).toBe("some");
    expect(shownSelection(["1", "2"], shown)).toBe("all");
    expect(shownSelection(["1"], [])).toBe("none");
  });

  it("toggles one value", () => {
    expect(toggleValue(["1"], "2")).toEqual(["1", "2"]);
    expect(toggleValue(["1", "2"], "1")).toEqual(["2"]);
  });
});

describe("sharedValue", () => {
  it("returns the value all linked records agree on", () => {
    expect(sharedValue(["prod", " prod ", null, ""])).toBe("prod");
    expect(sharedValue(["Platform-Team", "platform-team"])).toBe("Platform-Team");
  });

  it("returns nothing when they differ or say nothing", () => {
    expect(sharedValue(["prod", "staging"])).toBeNull();
    expect(sharedValue([null, undefined, " "])).toBeNull();
    expect(sharedValue([])).toBeNull();
  });
});

describe("pinnedFirst", () => {
  it("moves the pinned options up and keeps both groups in order", () => {
    expect(pinnedFirst(options, new Set(["3", "2"])).map((o) => o.value)).toEqual(["2", "3", "1"]);
  });

  it("leaves the order alone without pins", () => {
    expect(pinnedFirst(options, new Set())).toBe(options);
  });
});
