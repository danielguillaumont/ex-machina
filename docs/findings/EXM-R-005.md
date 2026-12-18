# EXM-R-005: Standing (non-PIM) Global Admin / Intune Admin assignments

| | |
|---|---|
| Severity | high |
| Status | derived |
| Since | v1.0 |
| ATT&CK | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) Valid Accounts: Cloud Accounts |

## What it is

A principal holds Global Administrator or Intune Administrator permanently,
either directly or through a role-assignable group. The role is always
active, with no activation, approval or time limit.

## Why it matters

Both roles can wipe, retire and delete every Intune device. With a standing
assignment, a stolen session is enough on its own. A PIM-eligible assignment
must be activated first, and PIM role settings can require multifactor
authentication, a justification and approval on activation (Microsoft Learn,
"Configure Microsoft Entra role settings in PIM", updated 2026-04-23).

## How it is derived

- Entra role assignments at tenant scope (`/`) whose role template is listed
  under EXM-R-005 in `catalogs/findings.yaml`.
- Standing means not PIM-eligible and not a PIM activation (`assignmentType`
  `Activated`). One finding per principal and role.
- Without PIM data (no Entra ID P2), every active assignment counts as
  standing, and the collection summary shows that PIM was skipped.

## How to fix it

1. Convert the assignment to PIM-eligible, with MFA and approval on
   activation.
2. Keep two break-glass accounts as the only standing Global Administrators,
   and monitor their sign-ins.

## References

- PIM APIs (assignment and eligibility instances): <https://learn.microsoft.com/entra/id-governance/privileged-identity-management/pim-apis>
- PIM role settings: <https://learn.microsoft.com/entra/id-governance/privileged-identity-management/pim-how-to-change-default-settings>
- Intune Administrator: <https://learn.microsoft.com/entra/identity/role-based-access-control/permissions-reference#intune-administrator>
- [ADR-006](../adr/006-reach-findings.md) rule 7.
