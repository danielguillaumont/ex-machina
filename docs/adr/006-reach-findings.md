# ADR-006: Reach finding rules

- Status: accepted
- Date: 2026-12-01

## Context

BUILD_PLAN.md §1.11 names eight Reach findings in one line each. Turning
them into code needs choices that change what a tenant owner sees: which
capabilities count as "destructive", which reach a finding reports, and
when Multi Admin Approval (MAA) silences a finding. The BlueBook answer
keys must match exactly, so these choices have to be fixed and written
down.

## Decision

1. **Destructive means wipe, retire or delete.** EXM-R-001 names these
   three, and EXM-R-002, -003 and -004 use the same set
   (`model.Capability.DeviceDestroying`). Running scripts, deploying apps
   and changing RBAC still appear as paths and scores, but they do not raise
   these findings in Session 1.
2. **EXM-R-001 and EXM-R-002 use direct holdings.** These are holdings
   without escalation, including PIM-eligible roles. Escalation has its own
   finding (EXM-R-003), so the same risk is not reported twice under two
   names.
3. **EXM-R-003 reports the union of reach over every escalation path.** It
   is raised when that union holds a device that direct holdings do not. A
   principal who already holds wipe over every device has nothing to
   escalate to.
4. **EXM-R-004 is per principal.** It reports the personal devices in the
   union of wipe, retire and delete over every path.
5. **MAA silences only EXM-R-001.** If an MAA policy's type covers the
   capability, EXM-R-001 is not raised. Whether that policy can be defeated
   is the job of Four Eyes (EXM-F). The other findings still show the policy
   in each path's `protectedBy`.
6. **The threshold is inclusive.** `devices × 100 ≥ threshold × fleet`. With
   the default 10%, 12 of 120 devices is reported.
7. **EXM-R-005 roles are data.** The list of roles lives in
   `catalogs/findings.yaml` as Entra role template IDs, not in code. A role
   held through a role-assignable group counts. A PIM-activated
   (time-bound) assignment does not.

## Consequences

- An app that can run scripts on every device, but cannot wipe, raises
  EXM-R-006 (if scoped to all devices) and scores high, but raises no
  EXM-R-002. Revisit in Session 2 if lab evidence shows scripts are the
  more common weapon.
- Changing any of these rules changes answer keys, so it needs a new ADR.
