# EXM-F-018: Rubber-stamp approver: approves Multi Admin Approval requests within minutes or with no real justification

| | |
|---|---|
| Severity | medium |
| Status | modelled |
| Since | Unreleased |
| ATT&CK | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) Valid Accounts: Cloud Accounts |

## What it is

An approver's own Multi Admin Approval (MAA) history shows they do not
check requests. They approved at least 5 requests, and either:

- the median time from request to decision was under 2 minutes, or
- 80% or more of their approvals had a blank justification or a
  justification they had already used.

## Why it matters

MAA exists so that one stolen or misused admin account cannot wipe the
fleet alone. That only works if the second administrator looks at the
request. An approver who clicks "approve" in seconds, or types "ok" every
time, gives the same answer to an attacker's request. Ex Machina reports
whether MAA is configured (EXM-F-001 to EXM-F-017). This finding reports
whether it is used as intended.

## How it is derived

- Source: `GET /beta/deviceManagement/operationApprovalRequests`
  (`DeviceManagementRBAC.Read.All`), collected by the optional
  `maa_requests` collector.
- Decision time is `lastModifiedDateTime` minus `requestDateTime`, for
  requests whose status is `approved` or `rejected`. For `completed`
  requests, `lastModifiedDateTime` moves to when the operation ran, so
  those requests count as approvals but not toward the median.
- Justification text is never stored. The snapshot keeps its length and a
  short hash of the normalized text (lower case, spaces collapsed), so
  reused boilerplate can be spotted without keeping what people wrote.
- The thresholds (5 approvals, 2 minutes, 80%) are set in ADR-033. They are
  conservative on purpose: one fast click is not a pattern.
- How long Intune keeps requests is not documented (V-035). The report
  states the date range it saw.
- Status is modelled: a fast approval is a sign that nobody checked, not
  proof. Some teams approve quickly because the requester called first.

## How to fix it

1. Agree on what an approver checks before approving: a ticket, a call-back
   to the requester, the device and its owner.
2. Require that in the approval justification, and review the history
   monthly. The "Approval history" table in the HTML report shows each
   approver's median time and boilerplate count.
3. If one approver is consistently fast, ask why. A shared desk where the
   requester and approver sit together is still a single decision.

## References

- Microsoft Learn, "List operationApprovalRequests" (beta), read 2026-12-22: <https://learn.microsoft.com/graph/api/intune-rbac-operationapprovalrequest-list?view=graph-rest-beta>
- Microsoft Learn, "operationApprovalRequest resource type" (beta), read 2026-12-22: <https://learn.microsoft.com/graph/api/resources/intune-rbac-operationapprovalrequest?view=graph-rest-beta>
- Microsoft Learn, "Use Multi Admin Approval in Intune", read 2026-12-01: <https://learn.microsoft.com/intune/fundamentals/role-based-access-control/multi-admin-approval>
