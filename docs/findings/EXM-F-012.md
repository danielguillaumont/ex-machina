# EXM-F-012: A principal can create a new account and make it an approver (for example Global Admin or User Administrator plus a membership path). This is the "attacker brings their own second key" path

| | |
|---|---|
| Severity | critical |
| Status | modelled |
| Since | v1.0 |
| ATT&CK | [T1136.003](https://attack.mitre.org/techniques/T1136/003/) Create Account: Cloud Account |

## What it is

A principal can create a user account and add it to a Multi Admin Approval
(MAA) approver group, both today. There is one finding per principal and
approver group. The detail names the grant behind each step.

## Why it matters

MAA stops one account from approving its own request: "An administrator
can't approve their own requests, even if they're a member of the approver
group." It does not stop one person from using two accounts. A principal
that can create an account and make it an approver brings its own second
key. Its requests then need no one else.

## How it is derived

- The principal holds `create_user` through an active (standing or
  activated) Entra role or Graph app permission. Examples are Global
  Administrator, User Administrator, Directory Writers and
  `User.ReadWrite.All`.
- It can also add members to the approver group, by the EXM-F-010 rule.
  Unlike EXM-F-010, approvers are included: an approver who creates a
  second account can approve their own requests too.
- An app can do this as well. It creates the user and sets its password,
  and a person signs in as that user to approve.
- Taking over an existing approver (for example with a password reset) is
  a different path. Session 1 does not report it (ADR-008 decision 8).

## How to fix it

1. Remove `create_user` from principals that do not need it, or make it
   PIM-eligible with approval.
2. Remove their way to add approvers (see EXM-F-010 and EXM-F-011).
3. Alert on new members of approver groups and on accounts that approve
   soon after they were created.

## References

- Microsoft Learn, "Use Multi Admin Approval in Intune", read 2026-12-01: <https://learn.microsoft.com/intune/fundamentals/role-based-access-control/multi-admin-approval>
- Microsoft Entra built-in roles: <https://learn.microsoft.com/entra/identity/role-based-access-control/permissions-reference>
- `docs/adr/008-four-eyes-model.md`, decision 8
