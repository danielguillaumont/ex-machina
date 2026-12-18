# EXM-R-006: Intune role assignment scoped to all devices or all users

| | |
|---|---|
| Severity | medium |
| Status | derived. `allLicensedUsers` reach is modelled (V-015) |
| Since | v1.0 |
| ATT&CK | [T1072](https://attack.mitre.org/techniques/T1072/) Software Deployment Tools, [T1485](https://attack.mitre.org/techniques/T1485/) Data Destruction |

## What it is

An Intune role assignment uses the scope type `allDevices`,
`allLicensedUsers` or `allDevicesAndLicensedUsers`, and its role grants at
least one capability: wipe, retire, delete, run scripts, deploy apps or
change RBAC. The finding names the assignment, not the people in it.

## Why it matters

Scope groups are the main way to limit what an Intune admin can manage. An
all-devices scope removes that limit for every member of the admin group,
now and in the future.

## How it is derived

- Every Intune role assignment with one of the scope types above, whose role
  definition matches a rule in `catalogs/intune_actions.yaml`.
- Device counts still apply the assignment's scope tags.

## How to fix it

1. Replace the all-devices scope with device or user groups.
2. Add scope tags so the role only sees the devices it should manage.
3. Remove remote-task permissions from roles that do not need them.

## References

- Intune RBAC overview: <https://learn.microsoft.com/intune/fundamentals/role-based-access-control/overview>
- Scope tags: <https://learn.microsoft.com/intune/fundamentals/role-based-access-control/scope-tags>
