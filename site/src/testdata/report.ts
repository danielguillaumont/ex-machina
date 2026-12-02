import type { Report } from "../report";

// A small report in the shape of schemas/report.v1.json, modelled on
// bluebook-forged-key: hal reaches 40 devices through a group and an Intune
// role and can also add members to the approver group.
export const report: Report = {
  version: "1",
  tool: { name: "exmachina", version: "dev" },
  snapshot: { name: "s.exm.db", source: "replay:fixtures/x", collectedAt: "2026-12-01T00:00:00Z" },
  fleet: { devices: 100, personal: 10 },
  summary: { findings: 3, bySeverity: { critical: 2, high: 1, medium: 0, low: 0 } },
  notice: "Read-only.",
  coverage: [
    { capability: "wipe", label: "wipe", status: "covered", policies: ["Wipe needs approval"], holders: 2 },
    { capability: "retire", label: "retire", status: "none", policies: [], holders: 1 },
  ],
  findings: [
    {
      id: "EXM-R-001",
      title: "t",
      severity: "critical",
      principal: "hal@x.test",
      principalId: "hal",
      principalKind: "User",
      capability: "wipe",
      devices: 40,
      personal: 0,
      score: 48.7,
      detail: "d",
      paths: [
        {
          capability: "wipe",
          devices: 40,
          personal: 0,
          hops: 0,
          requiresPIMActivation: false,
          requiresHumanSignIn: true,
          standing: true,
          steps: [
            { kind: "MemberOf", from: "hal", fromName: "hal@x.test", to: "g1", toName: "Ops-Wipe" },
            { kind: "HasIntuneRole", from: "g1", fromName: "Ops-Wipe", to: "r1", toName: "Remote Wipe", via: "Remote Wipe" },
          ],
        },
      ],
    },
    {
      id: "EXM-F-010",
      title: "t",
      severity: "high",
      principal: "hal@x.test",
      principalId: "hal",
      principalKind: "User",
      target: "MAA-Approvers",
      detail: "d",
    },
    {
      id: "EXM-F-011",
      title: "group finding, no principal",
      severity: "medium",
      principalKind: "Group",
      target: "MAA-Approvers",
      detail: "d",
    },
  ],
  doomsday: [
    {
      principal: "Autopatch",
      principalId: "sp1",
      principalKind: "ServicePrincipal",
      score: 100,
      devices: 100,
      personal: 10,
      capabilities: ["wipe", "retire"],
      brake: "none",
      best: {
        capability: "wipe",
        devices: 100,
        personal: 10,
        hops: 0,
        requiresPIMActivation: false,
        requiresHumanSignIn: false,
        standing: true,
        steps: [{ kind: "HasAppPermission", from: "sp1", fromName: "Autopatch", to: "graph", toName: "Microsoft Graph", via: "P.All" }],
      },
    },
  ],
};
