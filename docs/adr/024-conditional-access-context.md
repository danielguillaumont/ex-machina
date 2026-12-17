# ADR-024: Conditional Access annotates approver takeover, it does not score it

- Status: accepted
- Date: 2026-12-17

## Context

EXM-F-017 counts a password reset of an MAA approver as a takeover. Until
now Ex Machina did not read Conditional Access, so the finding could not say
whether MFA stands in the way (V-025). A reviewer's first question is "but
we require MFA for admins".

Conditional Access is hard to evaluate from configuration alone. A policy
can be report-only, skip trusted locations, target some apps or client app
types, accept a compliant device instead of MFA, or exclude users through
groups and roles. Which role assignments bring a user into `includeRoles`
is not documented (V-029). A user with no MFA method registered may be
asked to register one at sign-in (V-030). None of this has been tested in a
lab.

## Decision

- A new optional collector, `conditional_access`, reads
  `GET /v1.0/identity/conditionalAccess/policies` with `Policy.Read.All`.
  A `403` is recorded as skipped, like the other optional collectors.
- Snapshot schema version 2 adds the `conditional_access_policies` table.
  The store reads version 1 snapshots: the new table reads as empty and the
  content hash is computed the way it was sealed. v1.0.0 snapshots keep
  working.
- Only the parts that decide coverage are stored. Any other condition that
  is set, including ones Graph adds later, is stored by name and makes the
  policy not count.
- A policy counts only when it is enabled, covers all apps and client app
  types, sets no other condition, and every way to satisfy its grant
  includes MFA. Scope is read against the defender: only active, direct,
  tenant-wide role assignments include a user, and any assignment excludes.
- For each password-only takeover, the detail names the covering policies,
  the number of approvers covered and, when registration details were read,
  how many of them have a method registered.
- The severity and score do not change. That needs Session 2 lab evidence
  (CLAUDE.md rule 7).

## Alternatives

- **Downgrade covered takeovers.** Rejected for now. A wrong downgrade hides
  a real path to the second key, and nothing has been tested.
- **Suppress covered takeovers.** Rejected for the same reason, more so.
- **Full Conditional Access evaluation** (locations, device filters, risk).
  Out of scope. It needs sign-in context that a configuration snapshot does
  not have.

## Consequences

- A tenant that grants `Policy.Read.All` gets a clearer EXM-F-017, and a
  reviewer can see which policy Ex Machina relied on.
- A tenant that does not grant it sees the same text as before.
- When the lab answers V-025, V-029 and V-030, the annotation can become a
  severity rule without a new collector.
