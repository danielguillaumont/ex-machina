import { afterEach, describe, expect, it } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { HowItWorks, stages } from "./HowItWorks";

afterEach(cleanup);

describe("HowItWorks", () => {
  it("draws the pipeline with a text alternative and explains each step", () => {
    render(<HowItWorks />);
    const diagram = screen.getByRole("img", { name: "The Ex Machina pipeline" });
    for (const s of stages) expect(diagram.textContent).toContain(s.title);
    expect(diagram.querySelector("desc")?.textContent).toMatch(/GET requests only/);
    // One explained step per stage after Graph itself, plus the Graph step.
    expect(screen.getAllByRole("heading", { level: 2 })).toHaveLength(stages.length);
  });
});
