# ADR-029: PIM activation without approval is its own finding (EXM-R-012)

- Status: accepted
- Date: 2026-12-17

## Context

Reach counts a PIM-eligible role like a held one (`RequiresPIMActivation`
on the path), and EXM-R-005 reports only standing assignments. Neither
asks what PIM requires before activation. A role that activates with no
approval gives an attacker with the admin's sign-in the role at once.
Approval is a second key, like Multi Admin Approval, and belongs in the
same analysis.

## Decision

- New optional collector `pim_policies`. It reads the role management
  policy of every directory role, with rules expanded, in one filtered
  list. Least privileged permission: `RoleManagementPolicy.Read.Directory`.
- Snapshot schema 4 adds `pim_role_policies`: approval required, primary
  approvers, enabled activation rules, maximum duration and authentication
  context. Older snapshots still open.
- New Reach finding EXM-R-012 for a principal holding wipe, retire, delete
  or a script capability only through an eligible Entra role whose policy
  needs no approval.
- Severity follows reach, as in ADR-026: critical when the same principal
  has EXM-R-001, high otherwise. Missing MFA on activation is stated in the
  detail, not scored, because Conditional Access may still require it.

## Consequences

- Approvers are stored but not yet analysed. A later change can run them
  through the Four Eyes forged-key checks, as for MAA approver groups.
- PIM for Groups (eligible group membership) is not read. A principal that
  is eligible for a group that holds a role is not reported.
- Tenants without Entra ID P2 or the permission see no change.
