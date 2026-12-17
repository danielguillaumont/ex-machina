# ADR-026: Admin MFA coverage is its own finding, ranked by reach

- Status: accepted
- Date: 2026-12-17

## Context

ADR-024 reads Conditional Access only to annotate approver takeover
(EXM-F-017), and never changes a severity. The same data answers a second
question: can an admin who can wipe devices sign in without MFA? The
Company Portal case (Bureau Veritas, 1 Jul 2026) shows one excluded app is
enough.

## Decision

- New Reach finding EXM-R-009 for a user who holds wipe, retire, delete or a
  script capability directly when no enabled policy requires MFA for them on
  every app. Coverage uses the same rules as ADR-024, now in
  `internal/condaccess`, so both findings agree.
- It is reported only when Conditional Access was collected. No policies
  read means no finding, not a guess.
- Severity follows reach: critical when the same user has EXM-R-001, high
  otherwise. Every other Reach finding ranks by blast radius, so this one
  does too.
- It never changes any other finding's severity, which keeps ADR-024's
  choice for EXM-F-017.

## Consequences

- Tenants without `Policy.Read.All` see no change.
- The finding is modelled. Whether a gap is reachable in practice (V-029,
  V-030) needs the lab run.
- Wording and severity are public. The repo owner left them to this ADR's
  reasoning and approved it (2026-12-17).
