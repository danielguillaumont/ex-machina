# ADR-037: Brakes, written not applied

Status: accepted, 2026-12-22

## Context

BUILD_PLAN.md Session 3 (Stop) describes "pre-armed brakes": emergency
Conditional Access policies staged in report-only mode and switched on in
one move. Applying them is a tenant write, and Session 1 is read-only
(CLAUDE.md rule 1). Deciding who they must block is a read, and it is the
same question Reach already answers.

## Decisions

1. **Write files, never policies.** `exmachina brakes` writes
   `conditionalAccessPolicy` JSON for an administrator to import. The Graph
   client's write refusal is unchanged.
2. **Report-only.** Every policy is
   `enabledForReportingButNotEnforced`. Turning one on is the
   administrator's decision.
3. **Break-glass is required.** `--break-glass` must name at least one user
   in the snapshot. Every brake excludes these accounts. A brake that could
   lock out every administrator is worse than no brake.
4. **Everyone with a path.** A brake includes every user with a path to
   wipe, retire or delete at least one device, standing, after PIM
   activation, or after an escalation step. In an attack you do not know
   which account is held.
5. **Two policies.** One for users, one for service principals
   (Conditional Access for workload identities, block only). Apps are
   included when their app registration is in this tenant; others,
   managed identities and agent identities are listed as uncovered with
   what to do instead.

## Consequences

- No new collector or permission.
- Whether a multitenant app registered in this tenant can be targeted, and
  whether Conditional Access can target Entra Agent ID identities, are not
  verified (V-037).
- The plan is as current as the snapshot. Run it again after access
  changes.
