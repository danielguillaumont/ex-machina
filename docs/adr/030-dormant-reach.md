# ADR-030: Dormant standing reach (EXM-R-013)

- Status: accepted
- Date: 2026-12-17

## Context

Every Reach finding so far ranks paths by blast radius. None says whether
anyone uses the path. Standing reach on an unused account is the cheapest
risk to remove, and the one its owner is least likely to notice being
abused.

## Decision

- New optional collector `sign_ins`: `/v1.0/users` with
  `createdDateTime` and `signInActivity`, 500 per page
  (`AuditLog.Read.All`, Entra ID P1 or P2). It is separate from `users`,
  so a tenant without the permission or licence still gets a full user
  list.
- Snapshot schema 5 adds `sign_in_activity`. Idle days are computed at
  collection, from the latest of the three sign-in times, or from
  `createdDateTime` when none is set. Analysis does not read the clock, so
  the same snapshot always gives the same findings.
- Replays measure from a fixed time: BlueBook writes `as-of.txt`, and the
  replay source reads it. Fixture hashes do not change from day to day.
- New Reach finding EXM-R-013, medium, for an enabled user with standing
  wipe, retire, delete or script reach and 90 or more idle days. The
  window is a Go constant (`findings.DormantDays`), not a flag, so
  reports from different runs compare.
- Disabled users and PIM-eligible reach are left out.

## Consequences

- Service principal sign-in activity is not read. Its list endpoint is
  beta only (`servicePrincipalSignInActivity`). App-only identities are
  covered by EXM-R-002 and EXM-R-011 instead.
- The fix planner does not yet prefer dormant accounts. Its proofs work on
  reach, not on cost, so that needs its own change.
- `lastSignInDateTime` also counts failed sign-ins. Using the latest of the
  three times errs towards "active", so a finding is never caused by a
  failed attempt.
