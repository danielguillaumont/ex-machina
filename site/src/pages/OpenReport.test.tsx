import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { OpenReport, maxReportBytes, readReport } from "./OpenReport";
import { report } from "../testdata/report";

afterEach(cleanup);

function file(body: string, name = "exmachina-report.json"): File {
  return new File([body], name, { type: "application/json" });
}

describe("readReport", () => {
  it("reads a report", async () => {
    const r = await readReport(file(JSON.stringify(report)));
    expect(r.findings.length).toBe(report.findings.length);
  });

  it("refuses a file that is not JSON, or not a report", async () => {
    await expect(readReport(file("<html>", "page.html"))).rejects.toThrow(/page\.html is not JSON/);
    await expect(readReport(file(JSON.stringify({ findings: [] })))).rejects.toThrow(/doomsday is not a list/);
  });

  it("refuses a file over the size limit before reading it", async () => {
    const big = file("{}");
    Object.defineProperty(big, "size", { value: maxReportBytes + 1 });
    const text = vi.spyOn(big, "text");
    await expect(readReport(big)).rejects.toThrow(/limit is 64 MB/);
    expect(text).not.toHaveBeenCalled();
  });
});

describe("OpenReport", () => {
  it("opens a picked file and says it was not uploaded", async () => {
    const onOpen = vi.fn();
    render(<OpenReport current={null} onOpen={onOpen} onReset={() => {}} />);
    const input = screen.getByLabelText("Open your own report");
    fireEvent.change(input, { target: { files: [file(JSON.stringify(report), "mine.json")] } });
    await waitFor(() => expect(onOpen).toHaveBeenCalledTimes(1));
    expect(onOpen.mock.calls[0]?.[1]).toBe("mine.json");
    expect(screen.getByText(/never uploaded/)).toBeTruthy();
  });

  it("shows why a file was refused", async () => {
    render(<OpenReport current={null} onOpen={() => {}} onReset={() => {}} />);
    fireEvent.change(screen.getByLabelText("Open your own report"), { target: { files: [file("nope")] } });
    expect((await screen.findByRole("alert")).textContent).toMatch(/is not JSON/);
  });

  it("goes back to the demo", () => {
    const onReset = vi.fn();
    render(<OpenReport current="mine.json" onOpen={() => {}} onReset={onReset} />);
    expect(screen.getByRole("status").textContent).toMatch(/Showing your report mine\.json\. It stays in this browser tab: nothing was uploaded/);
    fireEvent.click(screen.getByRole("button", { name: "Back to the BlueBook demo" }));
    expect(onReset).toHaveBeenCalled();
  });
});
