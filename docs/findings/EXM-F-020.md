# EXM-F-020: Two approvers approve each other's Multi Admin Approval requests

| | |
|---|---|
| Severity | medium |
| Status | modelled |
| Since | Unreleased |
| ATT&CK | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) Valid Accounts: Cloud Accounts |

## What it is

In the tenant's Multi Admin Approval (MAA) history, two people each
approved at least 3 of the other's requests.

## Why it matters

MAA stops one person from approving their own request. It does not stop
two people from approving each other's. When the same two people trade
approvals, the second key becomes a habit between them rather than a
check. An attacker who controls both accounts, or one of the two people
working with the other, can request and approve a wipe with nobody else
involved. The approvals also look routine, because the two always
approve each other.

## How it is derived

- Source: the same history as EXM-F-018 (`maa_requests` collector,
  `GET /beta/deviceManagement/operationApprovalRequests`).
- For each approved or completed request with a requestor and an
  approver, count how often each approver approved each requestor.
- A pair is two people who each approved the other at least 3 times
  (ADR-035). Rejections do not count.
- One finding per pair. The principal is the one whose name sorts first;
  the target is the other.

## How to fix it

1. Route approvals so that people who request often are not approved by
   the same person each time, for example by rota.
2. Review the pair's past requests together: were the wipes, retires
   and scripts expected?
3. Protect both accounts as approvers: phishing-resistant MFA and no one
   outside the approver group who can reset their credentials (EXM-F-014,
   EXM-F-017).

## References

- Microsoft Learn, "List operationApprovalRequests" (beta), read 2026-12-22: <https://learn.microsoft.com/graph/api/intune-rbac-operationapprovalrequest-list?view=graph-rest-beta>
- Microsoft Learn, "Use Multi Admin Approval in Intune", read 2026-12-01: <https://learn.microsoft.com/intune/fundamentals/role-based-access-control/multi-admin-approval>
