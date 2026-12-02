import { describe, expect, it } from "vitest";
import { buildGraph, FLEET_ID } from "./graph";
import { columns, layout } from "./layout";
import { report } from "./testdata/report";

describe("layout", () => {
  const g = buildGraph(report);

  it("puts approver groups left of identities, each hop further right, and the fleet last", () => {
    const col = columns(g);
    expect(col.get("approvers:MAA-Approvers")).toBe(0);
    expect(col.get("hal")).toBe(1);
    expect(col.get("sp1")).toBe(1);
    expect(col.get("g1")).toBe(2);
    expect(col.get("graph")).toBe(2);
    expect(col.get("r1")).toBe(3);
    expect(col.get(FLEET_ID)).toBe(4);
  });

  it("keeps every node inside the drawing and is deterministic", () => {
    const a = layout(g);
    const b = layout(g);
    expect([...a.pos]).toEqual([...b.pos]);
    for (const p of a.pos.values()) {
      expect(p.x).toBeGreaterThanOrEqual(0);
      expect(p.x).toBeLessThanOrEqual(a.width);
      expect(p.y).toBeGreaterThanOrEqual(0);
      expect(p.y).toBeLessThanOrEqual(a.height);
    }
    expect(a.pos.get("hal")!.x).toBeLessThan(a.pos.get(FLEET_ID)!.x);
    expect(a.pos.get("approvers:MAA-Approvers")!.x).toBeLessThan(a.pos.get("hal")!.x);
  });

  it("starts identities in column 0 when there is no approver group", () => {
    const noForgery = buildGraph({ ...report, findings: report.findings.filter((f) => !f.id.startsWith("EXM-F")) });
    const col = columns(noForgery);
    expect(col.get("hal")).toBe(0);
    expect(col.get(FLEET_ID)).toBe(3);
  });
});
