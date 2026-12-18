# EXM-F-010: A principal outside the approver group can add members to it: group owner, Groups Admin or User Admin (when the group is not role-assignable), or an app with `GroupMember.ReadWrite.All` / `Group.ReadWrite.All`

| | |
|---|---|
| Severity | high |
| Status | modelled |
| Since | v1.0 |
| ATT&CK | [T1098](https://attack.mitre.org/techniques/T1098/) Account Manipulation |

## What it is

A user or app that is not an approver can add members to a Multi Admin
Approval (MAA) approver group today. There is one finding per principal and
group. The detail says how: group owner, or which role or app permission.

## Why it matters

An approver only has to be a member of the approver group. Learn: the
account "must be a member of the approver group that's assigned to the
access policy". Whoever controls membership decides who can approve. An
attacker who controls such a principal can add an account they control,
then approve their own destructive request with it.

## How it is derived

- Approver groups are the `approverGroupIds` of every access policy.
- "Can add members" is the Reach rule (ADR-008 decision 5):
  - a user owner of the group;
  - `add_group_member`, or `add_security_group_member` for a security
    group, when the group is not role-assignable;
  - `add_role_assignable_group_member` when it is.
- Powers come from tenant-wide Entra roles and Graph app permissions in
  `catalogs/`. They can be held directly or through a role-assignable group.
- Standing and activated assignments count. PIM-eligible ones raise
  EXM-F-013 instead.
- Direct members of the group are approvers, not outsiders, and are not
  reported.

## How to fix it

1. Remove owners from approver groups, or make the approvers the only
   owners.
2. Use a role-assignable group (see EXM-F-011). Then Groups, User and Intune
   Administrators cannot change it.
3. Remove `GroupMember.ReadWrite.All`, `Group.ReadWrite.All` and
   `Directory.ReadWrite.All` from apps that do not need them.

## References

- Microsoft Learn, "Use Multi Admin Approval in Intune", read 2026-12-01: <https://learn.microsoft.com/intune/fundamentals/role-based-access-control/multi-admin-approval>
- Microsoft Entra built-in roles (Groups Administrator, User Administrator): <https://learn.microsoft.com/entra/identity/role-based-access-control/permissions-reference>
- `docs/adr/008-four-eyes-model.md`
