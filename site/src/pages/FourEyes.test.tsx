import { afterEach, describe, expect, it } from "vitest";
import { cleanup, render, screen, within } from "@testing-library/react";
import { FourEyes, forgeryMatrix } from "./FourEyes";
import { report } from "../testdata/report";
import type { Report } from "../report";

afterEach(cleanup);

const withForgery: Report = {
  ...report,
  findings: [
    ...report.findings,
    { id: "EXM-F-012", title: "t", severity: "critical", principal: "nat@x.test", principalId: "nat", principalKind: "User", target: "MAA-Approvers", detail: "d" },
    { id: "EXM-F-012", title: "t", severity: "critical", principal: "nat@x.test", principalId: "nat", principalKind: "User", target: "App-Approvers", detail: "d" },
    { id: "EXM-F-016", title: "t", severity: "critical", principal: "nat@x.test", principalId: "nat", principalKind: "User", detail: "d" },
  ],
};

describe("forgeryMatrix", () => {
  it("has one row per identity, its approver groups per technique, most techniques first", () => {
    const rows = forgeryMatrix(withForgery);
    expect(rows.map((r) => r.principal)).toEqual(["nat@x.test", "hal@x.test"]);
    expect(rows[0]).toMatchObject({ cells: { "EXM-F-012": ["App-Approvers", "MAA-Approvers"] }, selfApproves: true });
    expect(rows[1]).toMatchObject({ cells: { "EXM-F-010": ["MAA-Approvers"] }, selfApproves: false });
  });
});

describe("FourEyes", () => {
  it("shows coverage with a text status, not colour alone", () => {
    render(<FourEyes report={withForgery} />);
    const coverage = screen.getByRole("table", { name: /MAA access policies/ });
    const retire = within(coverage).getByRole("row", { name: /retire/ });
    expect(retire.textContent).toContain("no policy");
    expect(within(coverage).getByRole("row", { name: /wipe/ }).textContent).toContain("covered");
  });

  it("marks results as modelled and lists the group-hygiene findings", () => {
    render(<FourEyes report={withForgery} />);
    expect(screen.getByText("modelled")).toBeTruthy();
    expect(screen.getByRole("link", { name: "EXM-F-011" })).toBeTruthy();
  });
});
