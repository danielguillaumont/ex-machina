# EXM-R-001: Principal can wipe / retire / delete >= threshold % of fleet with no MAA protection

| | |
|---|---|
| Severity | critical |
| Status | derived. Intune device counts use modelled scoping rules (V-011, V-014, V-015); app-only reach is modelled as tenant-wide (V-012) |
| Since | v1.0 |
| ATT&CK | [T1485](https://attack.mitre.org/techniques/T1485/) Data Destruction, [T1561](https://attack.mitre.org/techniques/T1561/) Disk Wipe |

## What it is

One identity can wipe, retire or delete at least `--threshold` percent of all
managed devices (default 10%), using access it holds today. No Multi Admin
Approval (MAA) policy covers that action, so no second admin has to approve.

## Why it matters

Wipe erases a device, and retire removes its corporate data. One stolen
session or secret for this identity is enough to do either at scale. On
11 March 2026 attackers reportedly used Intune's remote wipe against
Stryker's devices. Reported scale ranges from about 80,000 to 200,000 devices
(as reported by BleepingComputer and Security Affairs, March 2026; sources in
`docs/threat-model.md`).

## How it is derived

- Direct holdings only: Entra roles (active or PIM-eligible), Intune roles
  through admin groups, and Graph app permissions. Escalation is EXM-R-003.
- Device count: the union of devices across those grants
  (`docs/methodology.md` sections 2 and 3).
- Reported when `devices × 100 ≥ threshold × fleet` and no MAA policy covers
  the action for this principal. That means one of two things:
  - no policy of a type that covers the action exists
    (`catalogs/maa_policy_types.yaml`); or
  - the principal is an app-only identity that every covering policy lists
    as an exclusion (`docs/methodology.md` section 4).
- The excluded case has its own wording, for example: "Excluded from
  approval: BlueBook Autopatch can wipe 100 devices (10 personal) with no
  second approver, because MAA policy "Wipe needs approval" lists it as an
  exclusion." The verb follows the capability (wipe, retire, delete, run
  scripts on, deploy apps to).
- One finding per principal and action.

## How to fix it

1. Create MAA policies for device wipe, retire and delete, so that a second
   admin must approve each one. Then check the Four Eyes findings to make
   sure the approver group cannot be taken over.
2. Narrow the grant: scope Intune role assignments to device groups and scope
   tags instead of all devices, and remove Entra roles that are not needed.
3. Make privileged Entra roles eligible through PIM instead of permanent.

## References

- Intune Multi Admin Approval: <https://learn.microsoft.com/intune/fundamentals/role-based-access-control/multi-admin-approval>
- Intune scope tags: <https://learn.microsoft.com/intune/fundamentals/role-based-access-control/scope-tags>
- managedDevice wipe: <https://learn.microsoft.com/graph/api/intune-devices-manageddevice-wipe>
- [ADR-006](../adr/006-reach-findings.md) rules 1, 2, 5 and 6.
