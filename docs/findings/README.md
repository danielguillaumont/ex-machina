# Findings

Every finding has a stable ID and a page here. Severities and titles live in
[`catalogs/findings.yaml`](../../catalogs/findings.yaml). The rules behind the
Reach findings are in [ADR-006](../adr/006-reach-findings.md) and
[`docs/methodology.md`](../methodology.md). Every title, severity and
example detail text is in [`docs/findings-wording.md`](../findings-wording.md),
generated from the code for review.

## Reach (who can destroy how many devices)

| ID | Severity | Finding |
|---|---|---|
| [EXM-R-001](EXM-R-001.md) | critical | Principal can wipe / retire / delete >= threshold % of fleet with no MAA protection |
| [EXM-R-002](EXM-R-002.md) | high | App-only identity holds a destructive capability (no human sign-in needed) |
| [EXM-R-003](EXM-R-003.md) | high | Self-grant escalation: can give itself a destructive capability |
| [EXM-R-004](EXM-R-004.md) | high | Personal devices fall inside a destructive blast radius |
| [EXM-R-005](EXM-R-005.md) | high | Standing (non-PIM) Global Admin / Intune Admin assignments |
| [EXM-R-006](EXM-R-006.md) | medium | Intune role assignment scoped to all devices or all users |
| [EXM-R-007](EXM-R-007.md) | medium | Agent-like identity holds a destructive capability (experimental, labelled) |
| [EXM-R-008](EXM-R-008.md) | medium | Ex Machina's own token holds write permissions |
| [EXM-R-009](EXM-R-009.md) | high | Admin who can wipe devices can sign in without MFA to some apps |
| [EXM-R-010](EXM-R-010.md) | high | Can run code on a Tier 0 admin's device |
| [EXM-R-011](EXM-R-011.md) | high | Outside workload (such as a GitHub Actions workflow) can get a token for an app that can wipe devices |
| [EXM-R-012](EXM-R-012.md) | high | Eligible admin can activate a role that wipes devices with no approval |
| [EXM-R-013](EXM-R-013.md) | medium | Account that has not signed in for 90 days holds standing power to wipe devices |
| [EXM-R-014](EXM-R-014.md) | high | Can read Windows LAPS passwords or BitLocker recovery keys |
| [EXM-R-015](EXM-R-015.md) | medium | Company-owned Windows devices that can be wiped have no Autopilot registration |

## Four Eyes (can the MAA second key be forged)

Every Four Eyes finding is **modelled**: it follows from the documented
permission model, not from a lab test. The rules are in
[ADR-008](../adr/008-four-eyes-model.md).

| ID | Severity | Finding |
|---|---|---|
| [EXM-F-001](EXM-F-001.md) | high | No MAA policy covers device wipe / retire / delete |
| [EXM-F-002](EXM-F-002.md) | high | No MAA policy covers scripts |
| [EXM-F-003](EXM-F-003.md) | high | No MAA policy covers apps |
| [EXM-F-004](EXM-F-004.md) | high | No MAA policy covers Intune RBAC role changes |
| [EXM-F-005](EXM-F-005.md) | medium | No MAA policy protects MAA policy changes themselves |
| [EXM-F-006](EXM-F-006.md) | high | MAA policy has exclusions (list each excluded object and what it bypasses) |
| [EXM-F-007](EXM-F-007.md) | high | Script approval gap: some script channels are not proven to be covered |
| [EXM-F-010](EXM-F-010.md) | high | A principal outside the approver group can add members to it: group owner, Groups Admin or User Admin (when the group is not role-assignable), or an app with `GroupMember.ReadWrite.All` / `Group.ReadWrite.All` |
| [EXM-F-011](EXM-F-011.md) | medium | Approver group is not role-assignable (`isAssignableToRole = false`), so a wider set of roles can change its membership |
| [EXM-F-012](EXM-F-012.md) | critical | A principal can create a new account and make it an approver (for example Global Admin or User Administrator plus a membership path). This is the "attacker brings their own second key" path |
| [EXM-F-013](EXM-F-013.md) | medium | A principal is PIM-eligible for a role that grants approver membership or MAA policy management |
| [EXM-F-014](EXM-F-014.md) | high | Approvers without phishing-resistant MFA registered (when `auth_methods` is available) |
| [EXM-F-015](EXM-F-015.md) | medium | Approver group has fewer than 2 enabled human members (operational and safety risk) |
| [EXM-F-016](EXM-F-016.md) | critical | A destructive principal and its forgery path both exist: the combined finding "this identity can wipe N devices and can also supply its own approval" |
| [EXM-F-017](EXM-F-017.md) | critical | Approver takeover: a principal can reset an approver's credentials |
| [EXM-F-018](EXM-F-018.md) | medium | Rubber-stamp approver: approves Multi Admin Approval requests within minutes or with no real justification |
| [EXM-F-019](EXM-F-019.md) | medium | One approver made most of the tenant's Multi Admin Approval approvals |
| [EXM-F-020](EXM-F-020.md) | medium | Two approvers approve each other's Multi Admin Approval requests |

## Status values

- **derived:** computed from the snapshot by documented rules. Some rules are
  modelled, and the page says which ones (see `docs/verify-list.md`).
- **modelled:** Four Eyes findings in Session 1. They describe what the
  permission model allows, not something tested in a lab.

No finding is marked "proven" in Session 1. Only Session 2 lab evidence can
do that.
