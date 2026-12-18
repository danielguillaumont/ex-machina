# EXM-R-010: Can run code on a Tier 0 admin's device

| | |
|---|---|
| Severity | high |
| Status | derived from Intune reach and the device's primary user |
| Since | Unreleased |
| ATT&CK | [T1072](https://attack.mitre.org/techniques/T1072/) Software Deployment Tools, [T1651](https://attack.mitre.org/techniques/T1651/) Cloud Administration Command, [T1539](https://attack.mitre.org/techniques/T1539/) Steal Web Session Cookie |

## What it is

An identity can run scripts on, or deploy apps to, a device whose primary
user holds a Tier 0 role: Global Administrator, Intune Administrator,
Privileged Role Administrator or Privileged Authentication Administrator.
The role counts in any form: active or PIM-eligible, held directly or
through a group. One finding is reported per identity and admin.

## Why it matters

Intune scripts and app installs run with full rights on the device. Code
there can read the admin's signed-in session and act as the admin.
Mandiant reported this chain on 6 November 2024: an app with
`DeviceManagementConfiguration.ReadWrite.All` changed a script that ran on a
privileged admin's workstation, and the attacker became Global
Administrator. An eligible admin who activates a role on that device is
exposed the same way.

So device reach is also a path to the directory. A helpdesk role or a
packaging app that can push code to every device can push it to the admin
workstations too.

## How it is derived

- The identity holds a script capability or `deploy_app` directly over the
  device (Reach, no escalation).
- Scripts count only on platforms they run on: platform scripts and
  Remediations on Windows, shell scripts on macOS. Apps count on any
  platform. Reach itself does not model platforms, so other findings may
  still count a script capability on a device it cannot run on.
- The device's primary user (`managedDevice.userId`) holds one of the roles
  listed under EXM-R-010 in `catalogs/findings.yaml`.
- Identities that already hold one of those roles are left out: they gain
  nothing.

In `bluebook-small`, BlueBook Packaging can deploy apps to nathan's, ava's
and kyoko's workstations. BlueBook Autopatch can run Remediations on
nathan's and ava's Windows devices, but not on kyoko's Mac.

## How to fix it

Keep Tier 0 admins off devices that ordinary Intune roles and apps manage:
use privileged access workstations in their own scope tag and device group,
and keep them out of broad script and app assignments. Remove
`DeviceManagementConfiguration.ReadWrite.All`, `DeviceManagementScripts.ReadWrite.All`
and `DeviceManagementApps.ReadWrite.All` from apps that do not need them, and
require Multi Admin Approval for scripts and apps ([EXM-F-002](EXM-F-002.md),
[EXM-F-003](EXM-F-003.md)).

## References

- Mandiant, Abusing Intune permissions for lateral movement and privilege escalation in Entra ID native environments (6 Nov 2024): <https://cloud.google.com/blog/topics/threat-intelligence/abusing-intune-permissions-entra-id-environments>
- SpecterOps, Intune attack paths part 1 (15 Jan 2025): <https://specterops.io/blog/2025/01/15/intune-attack-paths-part-1/>
- managedDevice resource (`userId`): <https://learn.microsoft.com/graph/api/resources/intune-devices-manageddevice?view=graph-rest-1.0>
