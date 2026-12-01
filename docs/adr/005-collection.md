# ADR-005: Collection runs, failures and joins

- Status: accepted
- Date: 2026-12-01

## Context

Collection makes a few dozen kinds of Graph calls against tenants of very
different sizes and licences. Some data needs a licence the tenant may not
have (PIM needs Entra ID P2, the authentication methods report needs P1 or
P2). Some calls can fail on their own. The M3 gate requires that the same
replay always gives the same snapshot hash.

## Decision

### Required and optional collectors

Each collector is either required or optional.

- A required collector that fails is stored as `failed`. The run continues,
  and the CLI exits 3 (partial). Analysis still runs, and the report says
  which data is missing.
- An optional collector that fails is stored as `skipped`, with the reason.
  The run is not partial.

Optional collectors are `entra_pim`, `auth_methods` and `agent_identities`.

### All-or-nothing for optional data

An optional collector writes nothing unless it finished. A tenant never ends
up with half its PIM eligibility, which would look like fewer eligible admins
rather than missing data.

### Order carries the joins

- `maa` runs before `groups`, because approver groups also need their direct
  members (MAA checks direct membership).
- `entra_pim` runs before `entra_roles`, so active assignments are stored
  with their PIM type in one pass. Rows are never updated.
- Intune role assignments have no `roleDefinitionId`. The join comes from
  each role definition's assignment list.

### One read for app permissions

Microsoft Graph app permissions are read once, as `appRoleAssignedTo` on the
Microsoft Graph service principal, not as `appRoleAssignments` on every
service principal. The cost stays flat as the number of apps grows. App role
IDs are resolved to names from the same service principal's `appRoles` at
run time (CLAUDE.md rule 3).

### Streaming and batching

List collectors stream to SQLite in chunks (1,000 records by default).
Per-object reads (members, owners, Intune assignments per role) go through
`$batch`, 20 requests each, from a bounded worker pool. Results are written
in input order, so concurrency never changes the snapshot.

### Stable status records

Collector status is part of the snapshot and its hash. Error text keeps the
HTTP status and Graph error code, but not request IDs or timestamps, so a
replay gives the same hash every time.

## Consequences

- A tenant without P2 or `AuditLog.Read.All` still gives a complete Reach
  analysis. Four Eyes findings that need those inputs say they are missing.
- The generator's direct snapshot (ADR-004) must equal what collectors
  produce from the generated JSON. That test caught no bugs in M3, and a
  mutation check showed it fails when one field is mis-mapped.
