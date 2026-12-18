# EXM-R-012: Eligible admin can activate a role that wipes devices with no approval

| | |
|---|---|
| Severity | high |
| Varies | critical when the same principal has EXM-R-001 |
| Status | derived from Reach and the role's PIM policy |
| Since | Unreleased |
| ATT&CK | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) Valid Accounts: Cloud Accounts |

## What it is

A principal is eligible, through PIM, for an Entra role that can wipe,
retire, delete or run scripts on devices, and the role's PIM policy lets
it activate the role with no approval. One finding is reported per
principal and role. The detail says what activation does require: MFA,
a justification, a ticket number or an authentication context, and for
how long.

## Why it matters

PIM approval is a second key, like Multi Admin Approval. Without it, an
eligible admin is a standing admin with one more click. Anyone who signs in
as that admin can activate the role and use it at once. When the policy
does not ask for MFA on activation either, only Conditional Access stands
between a stolen password and the role.

## How it is derived

- The principal holds the capability through a PIM-eligible Entra role
  assignment, directly or through a group (Reach, no escalation).
- Capabilities it can already use without activation are left out:
  approval would not stop them.
- The optional `pim_policies` collector reads
  `GET /policies/roleManagementPolicyAssignments?$filter=scopeId eq '/' and scopeType eq 'DirectoryRole'&$expand=policy($expand=rules)`
  with `RoleManagementPolicy.Read.Directory`. The rule
  `Approval_EndUser_Assignment` has `isApprovalRequired: false`.
- No policies read means no finding.

In `bluebook-small`, ava is eligible for Intune Administrator. The role
activates with a justification only, for up to 10 hours, so the finding is
critical. kyoko holds the same role standing and is not reported.

## How to fix it

- Require approval to activate Global Administrator, Intune Administrator
  and any custom role with device actions. Name approvers who are not
  themselves eligible for the role, and keep the group small and
  role-assignable.
- Require MFA, or better an authentication context with phishing-resistant
  methods, on activation.
- Shorten the maximum activation, for example to 2 hours.
- Require Multi Admin Approval for wipe, retire, delete and scripts, so an
  activated admin still needs a second admin for each action
  ([EXM-F-001](EXM-F-001.md), [EXM-F-002](EXM-F-002.md)).

## References

- Microsoft Graph, List roleManagementPolicyAssignments (v1.0): <https://learn.microsoft.com/graph/api/policyroot-list-rolemanagementpolicyassignments?view=graph-rest-1.0>
- Microsoft Graph, Update rules in PIM (rule IDs and approval settings): <https://learn.microsoft.com/graph/how-to-pim-update-rules>
- Microsoft Graph, approvalSettings resource: <https://learn.microsoft.com/graph/api/resources/approvalsettings?view=graph-rest-1.0>
