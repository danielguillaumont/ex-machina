// Types for the parts of the JSON report (schemas/report.v1.json) the site
// uses. The report is produced by `exmachina stryker-test --format json` on
// fixtures/bluebook-forged-key (scripts/data.mjs).

export type Severity = "critical" | "high" | "medium" | "low";

export interface Step {
  kind: string;
  from: string;
  fromName: string;
  to: string;
  toName: string;
  via?: string;
}

export interface Path {
  capability: string;
  steps: Step[];
  devices: number;
  personal: number;
  hops: number;
  requiresPIMActivation: boolean;
  requiresHumanSignIn: boolean;
  standing: boolean;
  protectedBy?: string[];
}

export interface Finding {
  id: string;
  title: string;
  severity: Severity;
  principal?: string;
  principalId?: string;
  principalKind?: string;
  target?: string;
  capability?: string;
  role?: string;
  devices?: number;
  personal?: number;
  score?: number;
  detail: string;
  paths?: Path[];
}

export interface DoomsdayEntry {
  principal: string;
  principalId: string;
  principalKind: string;
  score: number;
  devices: number;
  personal: number;
  capabilities: string[];
  brake: string;
  best: Path;
}

export interface Coverage {
  capability: string;
  label: string;
  status: "covered" | "none" | "unproven" | string;
  policies: string[];
  excluded?: string[];
  unprovenBy?: string[];
  holders: number;
}

export interface Report {
  version: string;
  tool: { name: string; version: string };
  snapshot: { name: string; source: string; collectedAt: string };
  fleet: { devices: number; personal: number };
  summary: { findings: number; bySeverity: Record<Severity, number> };
  findings: Finding[];
  doomsday: DoomsdayEntry[];
  coverage: Coverage[];
  notice: string;
}

export const severityOrder: Severity[] = ["critical", "high", "medium", "low"];

/** dataURL is where scripts/data.mjs writes the site's data. */
export function dataURL(file: string): string {
  return `${import.meta.env.BASE_URL}data/${file}`;
}

export async function loadReport(): Promise<Report> {
  const res = await fetch(dataURL("report.json"));
  if (!res.ok) throw new Error(`report.json: ${res.status}`);
  return (await res.json()) as Report;
}
