import { describe, expect, it } from "vitest";
import { checkReport, findingID } from "./report";

describe("checkReport", () => {
  const ok = { findings: [], doomsday: [], coverage: [], fleet: {}, summary: {}, snapshot: {} };
  it("accepts the top-level shape", () => {
    expect(checkReport(ok)).toBe(ok);
  });
  it("refuses data the pages cannot render", () => {
    expect(() => checkReport(null)).toThrow(/not an object/);
    expect(() => checkReport({ ...ok, findings: null })).toThrow(/findings is not a list/);
    expect(() => checkReport({ ...ok, fleet: undefined })).toThrow(/fleet is missing/);
  });
});

describe("findingID", () => {
  it("matches only real finding IDs", () => {
    expect(findingID.test("EXM-R-001")).toBe(true);
    expect(findingID.test("EXM-F-016")).toBe(true);
    expect(findingID.test("../../../../attacker/repo")).toBe(false);
    expect(findingID.test("EXM-R-001/../../x")).toBe(false);
  });
});
