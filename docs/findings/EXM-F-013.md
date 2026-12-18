# EXM-F-013: A principal is PIM-eligible for a role that grants approver membership or MAA policy management

| | |
|---|---|
| Severity | medium |
| Status | modelled |
| Since | v1.0 |
| ATT&CK | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) Valid Accounts: Cloud Accounts, [T1098](https://attack.mitre.org/techniques/T1098/) Account Manipulation |

## What it is

A principal is eligible through Privileged Identity Management (PIM) for an
Entra role that would let it add members to a Multi Admin Approval (MAA)
approver group, or change MAA access policies. There is one finding per
principal and role.

## Why it matters

Eligibility is safer than a standing assignment, but activation can be one
click away. Once the role is active, the principal can add an approver it
controls (EXM-F-010, EXM-F-012). How hard activation is depends on the
role's PIM settings: approval, MFA, justification and duration.

## How it is derived

- The role holds a power that adds members to at least one approver group
  (EXM-F-010 rule), or the `manage_maa` power. Both come from
  `catalogs/entra_roles.yaml`.
- The assignment is eligible and not activated. Activated assignments count
  as active and raise EXM-F-010 or EXM-F-012.
- The check runs only when the tenant has access policies.
- PIM activation settings are not collected in Session 1, so the finding
  does not say whether activation needs approval.

## How to fix it

1. In PIM, require approval to activate the role. Make the approvers
   different people from the MAA approvers.
2. Require MFA and a justification on activation, and keep the activation
   time short.
3. Remove eligibility from people who do not need the role.

## References

- Microsoft Learn, "Configure Microsoft Entra role settings in Privileged Identity Management": <https://learn.microsoft.com/entra/id-governance/privileged-identity-management/pim-how-to-change-default-settings>
- Microsoft Learn, "Use Multi Admin Approval in Intune", read 2026-12-01: <https://learn.microsoft.com/intune/fundamentals/role-based-access-control/multi-admin-approval>
