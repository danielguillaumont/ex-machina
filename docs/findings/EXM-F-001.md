# EXM-F-001: No MAA policy covers device wipe / retire / delete

| | |
|---|---|
| Severity | high |
| Status | modelled |
| Since | v1.0 |
| ATT&CK | [T1485](https://attack.mitre.org/techniques/T1485/) Data Destruction, [T1561](https://attack.mitre.org/techniques/T1561/) Disk Wipe |

## What it is

No Multi Admin Approval (MAA) access policy covers one of the device
actions wipe, retire or delete. There is one finding per uncovered action,
so each can be fixed and checked on its own. The detail says how many
principals can take that action today.

## Why it matters

Without an access policy, one admin account can wipe, retire or delete
devices on its own. A stolen session or a single insider is enough. MAA
makes a second administrator approve each request first.

## How it is derived

- Each collected access policy's `policyType` is mapped to the actions it
  covers in `catalogs/maa_policy_types.yaml`: `deviceWipe` covers wipe,
  `deviceRetire` covers retire and `deviceDelete` covers delete.
- An action with no matching policy raises the finding.
- The principal count uses direct holdings (ADR-006), including
  PIM-eligible roles.

## How to fix it

1. In the Intune admin center, go to **Tenant administration** > **Multi
   Admin Approval** > **Access policies**.
2. Create a policy of type **Device actions** for each of wipe, retire and
   delete.
3. Choose an approver group that few people can change (see EXM-F-010 and
   EXM-F-011).

## References

- Microsoft Learn, "Use Multi Admin Approval in Intune", read 2026-12-01: <https://learn.microsoft.com/intune/fundamentals/role-based-access-control/multi-admin-approval>
  ("Device actions: Applies to wipe, retire, and delete device actions.")
- `docs/adr/008-four-eyes-model.md`, decision 1
