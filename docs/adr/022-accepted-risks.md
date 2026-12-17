# ADR-022: Accepted risks change the report, not the analysis

- Status: accepted
- Date: 2026-12-17

## Context

Weekly runs with `--fail-on` fail on every known and accepted finding, such
as a break-glass Global Administrator (EXM-R-005). Users need to accept a
risk without hiding it or turning the check off. Other tools let you tag a
finding as a false positive (EntraFalcon) or list ignored IDs in a file.

(ADR-019 to ADR-021 are reserved for the Session 2 write boundary on the
`session-2` branch.)

## Decision

- Acceptances live in a YAML file passed to `report` and `stryker-test`
  (`--accepted-risks`) and the Action (`accepted-risks`). They are not
  stored in the snapshot.
- Matching happens at report time (`report.Report.Accept`). The sealed
  analysis is unchanged, so the doomsday list, `diff` and a later run
  without the file still show every finding.
- Every entry needs a reason, an owner and an expiry no more than 366 days
  after the run. Expired and unused entries produce warnings.
- SARIF keeps accepted findings as results with an `external`, `accepted`
  suppression, so code scanning closes the alert instead of losing it.

## Alternatives

- **Ignore by finding ID only** (like `.trivyignore`): too coarse. Accepting
  EXM-R-001 for a break-glass account would hide it for an attacker's account.
- **Store acceptances in the snapshot**: a snapshot is evidence of tenant
  state, sealed by its content hash. Policy decisions belong next to the
  workflow that applies them, where they are reviewed like code.
- **No expiry**: acceptances that never expire turn into permanent blind
  spots.
