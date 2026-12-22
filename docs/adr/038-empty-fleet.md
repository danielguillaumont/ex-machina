# ADR-038: A held capability counts when the tenant has no devices

Status: accepted, 2026-12-22

## Context

The first live lab run (docs/m11-lab-run.md) used a new tenant with no
enrolled devices. Every reach count was 0, so:

- EXM-R-002 did not report an app that holds
  `DeviceManagementManagedDevices.PrivilegedOperations.All`, because the
  finding needs at least one device in reach.
- EXM-F-001 said "0 principals can wipe devices" while five identities
  held wipe.

A new tenant, or one that has not enrolled devices yet, is exactly when
these grants are cheapest to fix. Every device enrolled later falls inside
them without anyone touching a role.

## Decision

When the fleet is empty (0 managed devices):

- The Multi Admin Approval holder count (EXM-F-001..004 and the coverage
  overview) counts every principal that holds the capability directly, and
  the detail says why.
- EXM-R-002 fires for an app-only identity that holds a destructive
  capability, with 0 devices and a detail that says it reaches devices
  enrolled later in its scope.
- EXM-R-006 and EXM-R-014 keep firing and say "every device enrolled later
  (none today)" instead of "0 devices".

With at least one device, nothing changes: a grant that reaches no device in
a populated fleet (an empty scope intersection, for example) is still not
counted. EXM-R-001 still needs a share of the fleet, so it cannot fire on
0 devices.

## Consequences

- Severity is unchanged. An empty-fleet EXM-R-002 is high, like any other.
- `fixtures/bluebook-empty-fleet` pins the behaviour, with a detail check on
  EXM-F-001.
- A scoped grant (scope groups or tags) is counted as held even though it
  may never reach a future device. With no devices there is no way to tell,
  and the finding says "in its scope".
