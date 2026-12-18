# EXM-F-015: Approver group has fewer than 2 enabled human members (operational and safety risk)

| | |
|---|---|
| Severity | medium |
| Status | modelled |
| Since | v1.0 |
| ATT&CK | [T1531](https://attack.mitre.org/techniques/T1531/) Account Access Removal |

## What it is

A Multi Admin Approval (MAA) approver group has fewer than two enabled
human users among its direct members.

## Why it matters

"An administrator can't approve their own requests, even if they're a
member of the approver group." With one approver, that person's own
requests can never be approved. With none, no request can be. The
operational pressure that follows often leads to a rushed fix: someone with
group rights adds a member. Whoever adds that member decides who approves.

## How it is derived

- Members are the direct members of the group. Learn: "Users must be direct
  members of the assigned groups. Nested group memberships may result in
  unreliable behavior."
- A member counts when it is a user, its account is enabled, and it is not
  an agent user. Apps cannot approve.
- If the approver group was not collected, it counts as empty, and a
  warning is added.

## How to fix it

1. Add at least two, and better three, enabled people as direct members.
2. Remove disabled accounts and nested groups from the approver group.

## References

- Microsoft Learn, "Use Multi Admin Approval in Intune", read 2026-12-01: <https://learn.microsoft.com/intune/fundamentals/role-based-access-control/multi-admin-approval>
