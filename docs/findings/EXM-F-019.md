# EXM-F-019: One approver made most of the tenant's Multi Admin Approval approvals

| | |
|---|---|
| Severity | medium |
| Status | modelled |
| Since | Unreleased |
| ATT&CK | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) Valid Accounts: Cloud Accounts |

## What it is

The tenant's Multi Admin Approval (MAA) history has at least 10 approvals,
and one approver made 80% or more of them.

## Why it matters

An approver group can list several people, and EXM-F-015 checks that it
does. In practice, one person often does all the approving. An attacker
then needs only that one account to get the second key for almost every
request, and the approval looks routine because it always comes from
them.

## How it is derived

- Source: the same history as EXM-F-018 (`maa_requests` collector,
  `GET /beta/deviceManagement/operationApprovalRequests`).
- An approval is a request with status `approved` or `completed` and an
  approver. The approver's share is their approvals over all approvals.
- The thresholds (10 approvals, 80%) are set in ADR-033.
- The finding names the approver. Pair it with EXM-F-014 (no
  phishing-resistant MFA) and EXM-F-017 (who can reset that approver's
  credentials) to see how hard that one account is to take over.

## How to fix it

1. Spread approvals across the approver group, for example by rota.
2. Protect the main approver's account first: phishing-resistant MFA, a
   role-assignable approver group, and no one outside it who can reset
   their credentials.

## References

- Microsoft Learn, "List operationApprovalRequests" (beta), read 2026-12-22: <https://learn.microsoft.com/graph/api/intune-rbac-operationapprovalrequest-list?view=graph-rest-beta>
- Microsoft Learn, "Use Multi Admin Approval in Intune", read 2026-12-01: <https://learn.microsoft.com/intune/fundamentals/role-based-access-control/multi-admin-approval>
