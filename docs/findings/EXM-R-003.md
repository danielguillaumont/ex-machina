# EXM-R-003: Self-grant escalation: can give itself a destructive capability

| | |
|---|---|
| Severity | high |
| Status | derived. Escalation hops are listed in `docs/methodology.md` section 4; `grant_intune_role` is modelled as all devices (V-016) |
| Since | v1.0 |
| ATT&CK | [T1098.003](https://attack.mitre.org/techniques/T1098/003/) Account Manipulation: Additional Cloud Roles, [T1098.001](https://attack.mitre.org/techniques/T1098/001/) Account Manipulation: Additional Cloud Credentials |

## What it is

The principal cannot wipe, retire or delete these devices today, but it can
give itself that power. The search goes up to four hops, and the detail
gives the fewest hops on any path ("in 2 steps at the shortest"). Typical
hops:

- owning an app registration whose service principal can wipe, then adding a
  credential to it,
- adding itself to a group that holds an Intune role,
- resetting the password of a user who can wipe,
- assigning itself an Entra role or a Graph app permission.

## Why it matters

These identities do not look dangerous in a role review, because they hold no
wipe permission. An attacker who takes one over is a few steps away from the
same blast radius as an Intune Administrator.

## How it is derived

- A breadth-first search from every principal, at most 4 hops deep.
- Reported when the union of devices reached on any path includes a device
  that direct holdings do not. The finding reports that union and the
  escalation paths (shortest first, up to 3 more).

## How to fix it

1. Remove non-admin users as owners of privileged app registrations and
   service principals. Owners can add credentials to an app.
2. Make Intune admin groups role-assignable, or restrict who can manage
   their membership.
3. Treat roles that can reset passwords, add app credentials or assign roles
   as Tier 0, and make them PIM-eligible.

## References

- application addPassword (owners can call it): <https://learn.microsoft.com/graph/api/application-addpassword>
- Role-assignable groups: <https://learn.microsoft.com/entra/identity/role-based-access-control/groups-concept>
- Entra built-in roles: <https://learn.microsoft.com/entra/identity/role-based-access-control/permissions-reference>
- [ADR-006](../adr/006-reach-findings.md) rule 3.
