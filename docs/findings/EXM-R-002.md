# EXM-R-002: App-only identity holds a destructive capability (no human sign-in needed)

| | |
|---|---|
| Severity | high |
| Status | derived. App-only reach is modelled as every device (V-012) |
| Since | v1.0 |
| ATT&CK | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) Valid Accounts: Cloud Accounts, [T1550.001](https://attack.mitre.org/techniques/T1550/001/) Use Alternate Authentication Material: Application Access Token, [T1485](https://attack.mitre.org/techniques/T1485/) Data Destruction |

## What it is

A service principal, managed identity or agent identity holds wipe, retire
or delete itself, without a user signing in. Most often it holds the
Microsoft Graph application permission
`DeviceManagementManagedDevices.PrivilegedOperations.All` (wipe and retire)
or `DeviceManagementManagedDevices.ReadWrite.All` (delete).

## Why it matters

An app-only identity has no person in the loop: there is no user to prompt
for MFA. Anyone with its client secret or certificate can call the wipe API
directly, and app credentials often live in scripts, pipelines and
automation accounts.

## How it is derived

- Principals that are not users, with a direct grant of wipe, retire or
  delete that reaches at least one device.
- Graph app permissions are mapped in `catalogs/graph_app_permissions.yaml`.
  Permission names are resolved from the tenant at collection time.
- Reported whether or not MAA covers the action. Each path lists the MAA
  policies in `protectedBy`.

## How to fix it

1. Remove the permission if the app does not need to wipe, retire or delete.
2. If it does, use a certificate or managed identity instead of a client
   secret, limit who can read it, and watch its sign-ins.
3. Protect the action with MAA, and check that the app is not excluded from
   the policy (Four Eyes).

## References

- Microsoft Graph permissions reference: <https://learn.microsoft.com/graph/permissions-reference>
- managedDevice wipe: <https://learn.microsoft.com/graph/api/intune-devices-manageddevice-wipe>
- [ADR-006](../adr/006-reach-findings.md) rules 1 and 2.
