# EXM-R-015: Company-owned Windows devices that can be wiped have no Autopilot registration

| | |
|---|---|
| Severity | medium |
| Status | modelled |
| Since | Unreleased |
| ATT&CK | [T1485](https://attack.mitre.org/techniques/T1485/) Data Destruction |

## What it is

The tenant uses Windows Autopilot, and some company-owned Windows devices
that at least one identity can wipe are not registered in it. The finding
is tenant-wide: one finding with the count, the number of identities that
can wipe those devices, and up to 5 device names.

## Why it matters

The other Reach findings measure how many devices an attacker can wipe.
This one measures how long the damage lasts. A Windows device registered
in Autopilot can set itself up again after a wipe: the user signs in and
Intune reinstalls apps and policy. A device that is not registered needs
someone to rebuild it by hand. After a mass wipe, those devices are the
ones still out of use days later.

## How it is derived

- Source: the optional `autopilot` collector
  (`GET /deviceManagement/windowsAutopilotDeviceIdentities`, v1.0,
  `DeviceManagementServiceConfig.Read.All`).
- A managed device is registered when an Autopilot record has its managed
  device ID, or its Entra device ID (case-insensitive).
- Devices at risk are the union, over every principal, of the devices it
  can wipe by any path Reach found (direct or through escalation).
- Only company-owned devices whose operating system is Windows count.
  Autopilot is Windows-only, and personal devices are not registered.
- The finding needs at least one Autopilot registration in the tenant. A
  tenant with none either did not grant the permission or rebuilds some
  other way, and Ex Machina cannot tell which (ADR-036).

## How to fix it

1. Register the listed devices in Windows Autopilot (hardware hash upload
   by the OEM, a reseller, or from the device), and give them a
   deployment profile.
2. Check that the deployment profile and the apps it needs still work: a
   drill on one device shows how long a rebuild takes.
3. Reduce who can wipe these devices in the first place (EXM-R-001,
   EXM-R-006).

## References

- Microsoft Learn, "List windowsAutopilotDeviceIdentities" (v1.0), read 2026-12-22: <https://learn.microsoft.com/graph/api/intune-enrollment-windowsautopilotdeviceidentity-list?view=graph-rest-1.0>
