import { afterEach, describe, expect, it } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { Roadmap } from "./Roadmap";
import { sessions } from "../roadmap";

afterEach(cleanup);

describe("Roadmap", () => {
  it("marks Session 1 as shipped and says what it was validated on", () => {
    expect(sessions[0]).toMatchObject({ version: "v1.0", shipped: true });
    render(<Roadmap />);
    expect(screen.getByText(/Shipped: v1\.0\.0/)).toBeTruthy();
    expect(
      screen.getByText(
        "Validated on synthetic BlueBook tenants, and on a real lab tenant for everything except device counts; live validation of device counts is still to come.",
      ),
    ).toBeTruthy();
  });

  it("lists the later Sessions as not shipped", () => {
    expect(sessions.slice(1).every((s) => !s.shipped)).toBe(true);
  });
});
