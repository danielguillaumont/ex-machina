// The five Sessions (BUILD_PLAN.md, "The five Sessions"). Update the status
// here when a Session ships (docs/release-checklist.md).
export interface Session {
  version: string;
  name: string;
  theme: string;
  status: string;
  shipped: boolean;
  /** Shown under the status, for example what a release was validated on. */
  note?: string;
  modules: string;
  showcase: string;
}

export const sessions: Session[] = [
  {
    version: "v1.0",
    name: "Session 1",
    theme: "Know",
    status: "Shipped: v1.0.0 (3 December 2026), v1.1.0 (18 December 2026), v1.2.0, v1.3.0 and v1.3.1 (22 December 2026)",
    shipped: true,
    note: "Validated on synthetic BlueBook tenants, and on a real lab tenant for everything except device counts; live validation of device counts is still to come.",
    modules: "Reach (blast radius engine) and Four Eyes (approval-defeat analysis). Read-only.",
    showcase: "One command prints your doomsday list and forged-key paths.",
  },
  {
    version: "v2.0",
    name: "Session 2",
    theme: "Trap",
    status: "Planned",
    shipped: false,
    modules: "Hedwig canaries, Watch detections, Caleb approver analytics, Range v1 lab. Lab probes upgrade Four Eyes checks from modelled to proven or disproven.",
    showcase: "Live demo: a forged approval trips a canary.",
  },
  {
    version: "v3.0",
    name: "Session 3",
    theme: "Stop",
    status: "Planned",
    shipped: false,
    modules: "Wuxi pre-armed brakes, Latency Lab, Replay.",
    showcase: 'Research post: "How fast can you stop a wipe?"',
  },
  {
    version: "v4.0",
    name: "Session 4",
    theme: "Recover",
    status: "Planned",
    shipped: false,
    modules: "Phoenix: configuration snapshots, drift, rebuild drills.",
    showcase: "Wipe, then rebuild against the clock.",
  },
  {
    version: "v5.0",
    name: "Session 5",
    theme: "Beyond Intune",
    status: "Planned",
    shipped: false,
    modules: "Configuration Manager, Jamf and Kandji collectors, a read-only MCP server, posture over time.",
    showcase: "One graph across every console that can wipe a fleet.",
  },
];
