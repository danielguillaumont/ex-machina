# EXM-F-016: A destructive principal and its forgery path both exist: the combined finding "this identity can wipe N devices and can also supply its own approval"

| | |
|---|---|
| Severity | critical |
| Status | modelled |
| Since | v1.0 |
| ATT&CK | [T1485](https://attack.mitre.org/techniques/T1485/) Data Destruction, [T1098](https://attack.mitre.org/techniques/T1098/) Account Manipulation |

## What it is

A principal can wipe, retire or delete at least the threshold share of the
fleet. Multi Admin Approval (MAA) covers that action, and the principal can
also supply its own approval. There is one finding per principal. It counts
the devices across every action that qualifies.

## Why it matters

This is the case MAA exists to stop. Without the forgery path, the
principal's request would wait for a second person. With it, one actor can
create an approver account, approve the request, and destroy the devices.
On 11 March 2026, attackers reportedly used Intune's own remote wipe
against Stryker's managed devices (as reported by BleepingComputer and
Security Affairs, March 2026; sources in `docs/threat-model.md`). The
reports do not say whether MAA was in use. This finding asks whether MAA
would have stopped such an actor.

## How it is derived

- It is the EXM-R-001 that MAA silenced. The principal directly holds the
  action over at least the threshold share of the fleet (ADR-006), and the
  action is covered by at least one access policy.
- For at least one policy that covers the principal's direct paths to the
  action, the principal can forge one of the policy's approver groups
  (EXM-F-012).
- If two policies cover the same action, Microsoft does not document
  whether both must approve. Ex Machina assumes one approval from any
  covering policy's approver group is enough, because that is the weaker
  protection (ADR-008 decisions 9 and 14, V-021). The detail says so.
- An app excluded from the policy is not covered, so it raises EXM-R-001
  and EXM-F-006 instead.

## How to fix it

1. Break the forgery path first: see EXM-F-012, EXM-F-010 and EXM-F-011.
2. Then reduce the reach: scope the role to device groups, or make the
   assignment PIM-eligible (EXM-R-001, EXM-R-005).

## References

- Microsoft Learn, "Use Multi Admin Approval in Intune", read 2026-12-01: <https://learn.microsoft.com/intune/fundamentals/role-based-access-control/multi-admin-approval>
- `docs/adr/008-four-eyes-model.md`, decision 9
