# EXM-F-005: No MAA policy protects MAA policy changes themselves

| | |
|---|---|
| Severity | medium |
| Status | modelled |
| Since | v1.0 |
| ATT&CK | [T1484](https://attack.mitre.org/techniques/T1484/) Domain or Tenant Policy Modification, [T1685](https://attack.mitre.org/techniques/T1685/) Disable or Modify Tools |

## What it is

The tenant has no Multi Admin Approval (MAA) access policy at all. Nothing
protects the creation or change of access policies.

## Why it matters

Learn says access policy changes are protected automatically: "Changes to
access policies require a second administrator's approval. Because this
resource type is automatically protected, it isn't available as a
selectable profile type." With no policy, there is no approver group to
approve anything. One admin decides alone what needs approval.

## How it is derived

- The finding is raised when no access policy was collected.
- When at least one policy exists, Ex Machina assumes the automatic
  protection applies and does not raise the finding. Whether the
  protection applies before the first policy exists is not documented
  (V-018, ADR-008 decision 2).

## How to fix it

1. Create the first access policies (see EXM-F-001 to EXM-F-004).
2. Limit who can manage MAA. That is Intune Administrators and custom
   roles with the Multi Admin Approval permissions.

## References

- Microsoft Learn, "Use Multi Admin Approval in Intune", read 2026-12-01: <https://learn.microsoft.com/intune/fundamentals/role-based-access-control/multi-admin-approval>
- `docs/adr/008-four-eyes-model.md`, decision 2; `docs/verify-list.md` V-018
