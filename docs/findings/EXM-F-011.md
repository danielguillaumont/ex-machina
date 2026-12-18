# EXM-F-011: Approver group is not role-assignable (`isAssignableToRole = false`), so a wider set of roles can change its membership

| | |
|---|---|
| Severity | medium |
| Status | modelled |
| Since | v1.0 |
| ATT&CK | [T1098](https://attack.mitre.org/techniques/T1098/) Account Manipulation |

## What it is

An approver group of a Multi Admin Approval (MAA) access policy has
`isAssignableToRole` set to false. The detail says how many principals can
add members to it today.

## Why it matters

Many roles can change the members of an ordinary security group: Groups
Administrator, User Administrator, Intune Administrator and Directory
Writers. Apps with group write permissions can too. Each one can add an
approver (EXM-F-010). For a role-assignable group, Learn says: "By default,
Privileged Role Administrators can manage the membership of a
role-assignable group". The other roles' member-update permissions all
exclude role-assignable groups.

## How it is derived

- The finding is raised for each collected approver group whose
  `isAssignableToRole` is false.
- MAA requires a security group. Learn does not say whether a
  role-assignable group is allowed as an approver group (V-020). Check it in
  a test tenant before you change a production group.

## How to fix it

1. Create a new security group with **Microsoft Entra roles can be assigned
   to the group** set to **Yes**. You need at least Privileged Role
   Administrator. Learn: "You can't make an existing group a role-assignable
   group."
2. Add the approvers as direct members.
3. Assign it to an Intune role and select it as the approver group of each
   access policy. Each policy change needs a second admin's approval.

## References

- Microsoft Learn, "Use Microsoft Entra groups to manage role assignments" (ms.date 2026-03-16), read 2026-12-01: <https://learn.microsoft.com/entra/identity/role-based-access-control/groups-concept>
- Microsoft Entra built-in roles: <https://learn.microsoft.com/entra/identity/role-based-access-control/permissions-reference>
- Microsoft Learn, "Use Multi Admin Approval in Intune": <https://learn.microsoft.com/intune/fundamentals/role-based-access-control/multi-admin-approval>
