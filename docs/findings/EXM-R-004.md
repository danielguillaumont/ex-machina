# EXM-R-004: Personal devices fall inside a destructive blast radius

| | |
|---|---|
| Severity | high |
| Status | derived. Device ownership comes from `managedDeviceOwnerType` |
| Since | v1.0 |
| ATT&CK | [T1485](https://attack.mitre.org/techniques/T1485/) Data Destruction, [T1561](https://attack.mitre.org/techniques/T1561/) Disk Wipe |

## What it is

The principal can wipe, retire or delete at least one device that Intune
records as personal (bring your own device), directly or through
escalation.

## Why it matters

A personal device holds the employee's own photos, messages and accounts.
Wiping it destroys personal data, which raises privacy and legal questions
beyond the business impact. Some Stryker employees reportedly said that
personal phones enrolled in Intune were affected (as reported in March 2026;
sources in `docs/threat-model.md`).

## How it is derived

- The union of wipe, retire and delete reach over every path, direct or
  escalated.
- Reported when that union includes at least one device whose owner type is
  `personal`. One finding per principal.

## How to fix it

1. Where you can, use user enrollment and app protection policies for
   personal devices instead of full device management.
2. Scope remote-action roles away from personal devices, for example with a
   scope tag that only covers corporate devices.
3. Protect wipe and retire with MAA.

## References

- managedDevice resource (`managedDeviceOwnerType`): <https://learn.microsoft.com/graph/api/resources/intune-devices-manageddevice>
- [ADR-006](../adr/006-reach-findings.md) rule 4.
