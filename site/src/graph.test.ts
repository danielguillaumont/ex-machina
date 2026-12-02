import { existsSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { buildGraph, FLEET_ID, nodesOf } from "./graph";
import type { Report } from "./report";
import { report } from "./testdata/report";

describe("buildGraph", () => {
  const g = buildGraph(report);

  it("orders principals by score and keeps only those with a principal ID", () => {
    expect(g.principals.map((p) => p.name)).toEqual(["Autopatch", "hal@x.test"]);
  });

  it("gives each node a kind and a colour role", () => {
    const byID = new Map(g.nodes.map((n) => [n.id, n]));
    expect(byID.get("hal")).toMatchObject({ kind: "User", role: "identity" });
    expect(byID.get("sp1")).toMatchObject({ kind: "ServicePrincipal", role: "identity" });
    expect(byID.get("g1")).toMatchObject({ kind: "Group", role: "other" });
    expect(byID.get("r1")).toMatchObject({ kind: "IntuneRole", role: "other" });
    expect(byID.get("graph")).toMatchObject({ kind: "Resource", role: "other" });
    expect(byID.get("approvers:MAA-Approvers")).toMatchObject({ kind: "ApproverGroup", role: "approver" });
    expect(byID.get(FLEET_ID)).toMatchObject({ kind: "Fleet", label: "100 managed devices" });
  });

  it("ends each reach path at the fleet with the capability", () => {
    const hal = g.principals.find((p) => p.id === "hal")!;
    expect(hal.devices).toBe(40);
    expect(hal.capabilities).toEqual(["wipe"]);
    expect([...nodesOf(g, hal.reach)].sort()).toEqual([FLEET_ID, "g1", "hal", "r1"].sort());
    const last = g.edges.find((e) => e.source === "r1" && e.target === FLEET_ID);
    expect(last).toMatchObject({ label: "can wipe", layer: "reach" });
  });

  it("adds a forgery edge to the approver group", () => {
    const hal = g.principals.find((p) => p.id === "hal")!;
    const [id] = [...hal.forgery];
    const e = g.edges.find((x) => x.id === id);
    expect(e).toMatchObject({ source: "hal", target: "approvers:MAA-Approvers", layer: "forgery", label: "can add members" });
    expect(hal.worst).toBe("critical");
  });

  it("takes capabilities and score from the Doomsday list", () => {
    const sp = g.principals[0]!;
    expect(sp.score).toBe(100);
    expect(sp.capabilities).toEqual(["wipe", "retire"]);
    expect(sp.findings).toHaveLength(0);
  });

  it("does not duplicate edges seen on several paths", () => {
    const ids = g.edges.map((e) => e.id);
    expect(new Set(ids).size).toBe(ids.length);
  });
});

// The CLI's real report on bluebook-forged-key, when `npm run data` has made
// it (CI always does, before the tests). This catches drift between the
// report schema and the site.
const realReport = resolve(dirname(fileURLToPath(import.meta.url)), "..", "public", "data", "report.json");

describe.skipIf(!existsSync(realReport))("buildGraph on the CLI's bluebook-forged-key report", () => {
  const real = JSON.parse(readFileSync(realReport, "utf8")) as Report;
  const g = buildGraph(real);
  const byName = new Map(g.principals.map((p) => [p.name, p]));

  it("puts the Doomsday list first, with the fleet-wide reach the answer key expects", () => {
    expect(g.principals.slice(0, 3).map((p) => p.name)).toEqual(real.doomsday.map((d) => d.principal));
    expect(byName.get("nathan@forged.bluebook.test")?.devices).toBe(100);
    expect(byName.get("hal@forged.bluebook.test")?.devices).toBe(40);
  });

  it("draws a forgery edge for each forgery finding", () => {
    const forgery = real.findings.filter((f) => ["EXM-F-010", "EXM-F-012", "EXM-F-017"].includes(f.id));
    const edges = new Set(forgery.map((f) => `${f.principalId}|${f.id}|${f.target}`));
    expect(g.edges.filter((e) => e.layer === "forgery")).toHaveLength(edges.size);
  });

  it("ends every reach path at the fleet", () => {
    for (const p of g.principals) {
      for (const path of p.paths) expect(path.steps.length).toBeGreaterThan(0);
      if (p.paths.length > 0) expect(nodesOf(g, p.reach).has(FLEET_ID)).toBe(true);
    }
  });
});
