import { afterEach, describe, expect, it } from "vitest";
import { cleanup, render, screen, within } from "@testing-library/react";
import { Compare } from "./Compare";
import { rows, sources, tools } from "../compare";

afterEach(cleanup);

describe("compare data", () => {
  it("has one cell per tool in every row", () => {
    for (const r of rows) expect(r.cells).toHaveLength(tools.length);
  });
  it("cites only https sources, each once", () => {
    for (const s of [...sources, ...tools]) expect(s.url).toMatch(/^https:\/\//);
    expect(new Set(sources.map((s) => s.url)).size).toBe(sources.length);
  });
});

describe("Compare", () => {
  it("renders an accessible table: caption, column and row headers", () => {
    render(<Compare />);
    const table = screen.getByRole("table");
    expect(within(table).getByText(/read 20\d\d-\d\d-\d\d/)).toBeTruthy();
    expect(within(table).getAllByRole("columnheader")).toHaveLength(tools.length + 1);
    expect(within(table).getAllByRole("rowheader")).toHaveLength(rows.length);
    expect(screen.getByRole("region", { name: /What each tool answers/ })).toBeTruthy();
  });
});
