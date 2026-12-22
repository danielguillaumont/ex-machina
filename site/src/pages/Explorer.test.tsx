import { afterEach, describe, expect, it } from "vitest";
import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { Explorer } from "./Explorer";
import { report } from "../testdata/report";

afterEach(cleanup);

describe("Explorer", () => {
  it("selects the highest-scoring identity first", () => {
    render(<Explorer report={report} />);
    expect(screen.getByRole("heading", { level: 2, name: "Autopatch" })).toBeTruthy();
  });

  it("selects an identity from the graph with the keyboard", () => {
    render(<Explorer report={report} />);
    const graph = screen.getByRole("group", { name: /Attack path graph/ });
    const hal = within(graph).getByRole("button", { name: /hal@x\.test/ });
    expect(hal.getAttribute("tabindex")).toBe("0");
    expect(hal.getAttribute("aria-pressed")).toBe("false");
    fireEvent.keyDown(hal, { key: "Enter" });
    expect(hal.getAttribute("aria-pressed")).toBe("true");
    expect(screen.getByRole("heading", { level: 2, name: "hal@x.test" })).toBeTruthy();
    expect(screen.getByText(/40 of 100/)).toBeTruthy();
    expect(screen.getByRole("status").textContent).toBe("Showing hal@x.test.");
  });

  it("selects an identity from the list, and the list and graph agree", () => {
    render(<Explorer report={report} />);
    const list = screen.getByRole("region", { name: "Identities" });
    fireEvent.click(within(list).getByRole("button", { name: /hal@x\.test/ }));
    const graph = screen.getByRole("group", { name: /Attack path graph/ });
    expect(within(graph).getByRole("button", { name: /hal@x\.test/ }).getAttribute("aria-pressed")).toBe("true");
  });

  it("hides forgery paths and Four Eyes findings when the toggle is off", () => {
    const { container } = render(<Explorer report={report} />);
    fireEvent.click(within(screen.getByRole("region", { name: "Identities" })).getByRole("button", { name: /hal@x\.test/ }));
    expect(container.querySelectorAll(".graph > svg line.forgery")).toHaveLength(1);
    expect(screen.getByRole("link", { name: "EXM-F-010" })).toBeTruthy();
    fireEvent.click(screen.getByRole("checkbox", { name: /Four Eyes layer/ }));
    expect(container.querySelectorAll(".graph > svg line.forgery")).toHaveLength(0);
    expect(screen.queryByRole("link", { name: "EXM-F-010" })).toBeNull();
  });
});

describe("Explorer with the visitor's own report", () => {
  it("names the report instead of BlueBook", () => {
    render(<Explorer report={report} own="mine.json" />);
    expect(screen.getByRole("heading", { level: 1, name: "Your tenant" })).toBeTruthy();
    expect(screen.getByText(/your report \(mine\.json\)/)).toBeTruthy();
  });
});
