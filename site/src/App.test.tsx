import { describe, expect, it } from "vitest";
import { parseHash, routes } from "./App";
import { docs } from "./docs";

describe("parseHash", () => {
  it("splits the route from the in-page anchor", () => {
    expect(parseHash("")).toEqual({ route: "", anchor: null });
    expect(parseHash("#/")).toEqual({ route: "", anchor: null });
    expect(parseHash("#/explorer")).toEqual({ route: "explorer", anchor: null });
    expect(parseHash("#/docs/methodology?a=6-four-eyes")).toEqual({ route: "docs/methodology", anchor: "6-four-eyes" });
  });
});

describe("routes", () => {
  it("lists every doc page, so the accessibility check covers it", () => {
    for (const d of docs) expect(routes.map((r) => r.path)).toContain(`docs/${d.slug}`);
  });
});
