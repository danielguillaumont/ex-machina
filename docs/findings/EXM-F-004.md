# EXM-F-004: No MAA policy covers Intune RBAC role changes

| | |
|---|---|
| Severity | high |
| Status | modelled |
| Since | v1.0 |
| ATT&CK | [T1098.003](https://attack.mitre.org/techniques/T1098/003/) Account Manipulation: Additional Cloud Roles |

## What it is

No Multi Admin Approval (MAA) access policy of type `role` exists. The
detail says how many principals can change Intune roles and role
assignments today.

## Why it matters

Whoever can change Intune RBAC can give any admin group wipe rights over
all devices. Without a role policy, that change needs no second admin.
It is a quiet first step before a destructive action.

## How it is derived

- A collected access policy with `policyType` `role` covers `change_rbac`
  (`catalogs/maa_policy_types.yaml`). Learn says the type "Applies to
  changes to roles, including modifications to role permissions, admin
  groups, or member group assignments."
- If no such policy exists, the finding is raised.

## How to fix it

1. In the Intune admin center, go to **Tenant administration** > **Multi
   Admin Approval** > **Access policies**.
2. Create a policy of type **Role-based access control**.

## References

- Microsoft Learn, "Use Multi Admin Approval in Intune", read 2026-12-01: <https://learn.microsoft.com/intune/fundamentals/role-based-access-control/multi-admin-approval>
