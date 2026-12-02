import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { DocPage, DocsIndex } from "./Docs";

afterEach(cleanup);

describe("DocPage", () => {
  it("renders the doc and scrolls to the anchor", () => {
    const scroll = vi.fn();
    Element.prototype.scrollIntoView = scroll;
    render(<DocPage slug="methodology" anchor="6-four-eyes" />);
    expect(screen.getByRole("heading", { level: 1, name: "Methodology" })).toBeTruthy();
    expect(scroll).toHaveBeenCalledTimes(1);
    expect((scroll.mock.contexts[0] as Element).id).toBe("6-four-eyes");
  });

  it("says when a doc does not exist", () => {
    render(<DocPage slug="nope" anchor={null} />);
    expect(screen.getByRole("heading", { level: 1, name: "Page not found" })).toBeTruthy();
  });
});

describe("DocsIndex", () => {
  it("links to every doc", () => {
    render(<DocsIndex />);
    expect(screen.getAllByRole("link").filter((a) => a.getAttribute("href")?.startsWith("#/docs/"))).toHaveLength(5);
  });
});
