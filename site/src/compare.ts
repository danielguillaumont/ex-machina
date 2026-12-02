// The comparison on #/compare. Every cell comes from a source in `sources`,
// read on `checked`. Keep this in step with the README's "How it compares".

export const checked = "2026-12-02";

export interface Tool {
  name: string;
  url: string;
}

export const tools: Tool[] = [
  { name: "Ex Machina", url: "https://github.com/danielguillaumont/ex-machina" },
  { name: "Maester", url: "https://maester.dev" },
  { name: "IntuneAccess", url: "https://github.com/ControlAltDeleteTechBits/intune-access" },
  { name: "BloodHound CE + AzureHound", url: "https://bloodhound.specterops.io" },
  { name: "Intune Multi Admin Approval", url: "https://learn.microsoft.com/en-us/intune/fundamentals/role-based-access-control/multi-admin-approval" },
];

export interface Row {
  question: string;
  /** One cell per tool, in the order of `tools`. */
  cells: [string, string, string, string, string];
}

export const rows: Row[] = [
  {
    question: "What it is",
    cells: [
      "Read-only command-line tool (Go)",
      "Microsoft 365 security test framework (PowerShell)",
      "Read-only Intune RBAC access analysis (PowerShell module)",
      "Attack-path graph for Active Directory, Entra ID and Azure",
      "Microsoft's control: a second admin approves protected changes",
    ],
  },
  {
    question: "Counts the devices each identity can wipe, retire or delete",
    cells: [
      "Yes, per path, scope group and scope tag",
      "No",
      "No: device-changing remote actions are “not part of the roadmap”",
      "No: AzureHound does not collect Intune roles or managed devices",
      "Not applicable",
    ],
  },
  {
    question: "Exact Intune RBAC per admin",
    cells: [
      "Yes, as used for reach",
      "MT.1103 checks that Intune RBAC groups are protected",
      "Yes, compared with audit activity",
      "No",
      "Not applicable",
    ],
  },
  {
    question: "Entra admin roles",
    cells: [
      "Yes",
      "Yes, many tests",
      "Out of scope",
      "Yes; AZExecuteCommand models Intune Administrator running scripts",
      "Not applicable",
    ],
  },
  {
    question: "Is Multi Admin Approval configured?",
    cells: [
      "Per action and script channel",
      "MT.1096: at least one policy, optionally of given types",
      "No",
      "No",
      "It is the control",
    ],
  },
  {
    question: "Can the second key be forged?",
    cells: [
      "Yes: group adders, new approver accounts, credential resets, excluded apps (from an exclusions file you supply: Graph does not expose MAA exclusions), PIM-eligible roles",
      "No",
      "No",
      "Not modelled",
      "Blocks self-approval; excluded apps bypass it",
    ],
  },
  {
    question: "Licence",
    cells: ["MIT", "MIT", "MIT", "BloodHound CE: Apache-2.0; AzureHound: GPL-3.0", "Built into Intune; participating admins need an Intune licence by default"],
  },
];

export interface Source {
  label: string;
  url: string;
  note: string;
}

export const sources: Source[] = [
  { label: "Maester repository", url: "https://github.com/maester365/maester", note: "v3.0.0, 2026-11-30; tests in tests/maester/intune" },
  { label: "Maester MT.1103", url: "https://github.com/maester365/maester/blob/main/tests/maester/intune/Test.MT.1103.md", note: "Intune RBAC groups are protected" },
  { label: "Maester MT.1096", url: "https://maester.dev/docs/tests/MT.1096", note: "Intune Multi Admin Approval policy configured" },
  { label: "IntuneAccess README", url: "https://github.com/ControlAltDeleteTechBits/intune-access", note: "v5.0.0, 2026-10-04" },
  { label: "AzureHound data permissions", url: "https://bloodhound.specterops.io/collect-data/azurehound-data-permissions", note: "no Intune or deviceManagement data" },
  { label: "BloodHound edge AZExecuteCommand", url: "https://bloodhound.specterops.io/resources/edges/az-execute-command", note: "Intune Administrator runs scripts on Windows devices" },
  { label: "BloodHound v8.0.0 release notes", url: "https://bloodhound.specterops.io/resources/release-notes/v8-0-0", note: "OpenGraph, 2025-07-29" },
  { label: "Licences", url: "https://github.com/maester365/maester/blob/main/LICENSE", note: "Maester MIT; IntuneAccess MIT (intune-access/LICENSE); BloodHound CE Apache-2.0 (BloodHound/LICENSE); AzureHound GPL-3.0 (AzureHound/LICENSE.md)" },
  { label: "Microsoft Learn: Multi Admin Approval", url: "https://learn.microsoft.com/en-us/intune/fundamentals/role-based-access-control/multi-admin-approval", note: "updated 2026-11-16" },
];
