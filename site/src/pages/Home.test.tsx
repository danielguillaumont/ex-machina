import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { Home, headline } from "./Home";
import { report } from "../testdata/report";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("headline", () => {
  it("computes every number from the report", () => {
    expect(headline(report)).toEqual({
      destroyers: 1, // the Doomsday list
      worstDevices: 100,
      forgers: 1, // hal, through EXM-F-010
      uncovered: 1, // retire
      capabilities: 2,
    });
  });
});

describe("Home", () => {
  it("shows the tagline, the numbers and the CLI's own output", async () => {
    const fetch = vi.fn().mockResolvedValue(new Response("THE SECOND KEY CAN BE FORGED\n"));
    vi.stubGlobal("fetch", fetch);
    render(<Home report={report} />);
    expect(screen.getByRole("heading", { level: 1 }).textContent).toBe("When your defense turns on you.");
    expect(screen.getByText(/modelled, not proven/)).toBeTruthy();
    expect(screen.getByText("1 of 2")).toBeTruthy();
    expect(screen.getByText(/live validation of device counts is still to come/)).toBeTruthy();
    expect(await screen.findByText(/THE SECOND KEY CAN BE FORGED/)).toBeTruthy();
    expect(fetch).toHaveBeenCalledWith(expect.stringMatching(/\/data\/stryker-test\.txt$/));
  });
});
