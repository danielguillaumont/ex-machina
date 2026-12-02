import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { ErrorBoundary } from "./ErrorBoundary";

function Broken(): never {
  throw new Error("bad data");
}

describe("ErrorBoundary", () => {
  it("shows a message instead of unmounting the site", () => {
    const spy = vi.spyOn(console, "error").mockImplementation(() => {});
    render(<><nav>site nav</nav><ErrorBoundary resetKey="a"><Broken /></ErrorBoundary></>);
    expect(screen.getByRole("alert").textContent).toContain("bad data");
    expect(screen.getByText("site nav")).toBeTruthy();
    spy.mockRestore();
  });
});
