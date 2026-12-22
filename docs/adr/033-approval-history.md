# ADR-033: Approval history (EXM-F-018, EXM-F-019)

Status: accepted, 2026-12-22

## Context

Every Four Eyes finding so far reads configuration: which actions a Multi
Admin Approval (MAA) policy covers, who is in the approver groups, who can
change them. None says whether the approvers check anything. Intune keeps
the request history and exposes it read-only at
`GET /beta/deviceManagement/operationApprovalRequests`, with the same
permission the `maa` collector already needs.

## Decisions

1. **Optional collector.** `maa_requests` is optional, like `sign_ins`. A
   tenant that never used MAA returns an empty list, and a failure is
   recorded as skipped. Snapshot schema 7 adds `maa_approval_requests`.
2. **No justification text.** The snapshot stores each approval
   justification's length and the first 16 hex digits of the SHA-256 of
   its normalized text. That is enough to find blank and reused text, and
   keeps what people wrote out of the snapshot.
3. **Decision time only where it is the decision.** `lastModifiedDateTime`
   changes when the status changes. For `approved` and `rejected` it is the
   decision; for `completed` it is when the operation ran. Only the first
   two count toward the median.
4. **Thresholds.** EXM-F-018: at least 5 approvals, and a median decision
   time under 120 seconds or 80% or more boilerplate. EXM-F-019: at least
   10 approvals in the tenant, and one approver with 80% or more. These are
   judgement calls, chosen to flag patterns rather than single events.
   They live as constants in `internal/findings/approvals.go`.
5. **Medium, modelled.** Both findings show behaviour that makes the second
   key weaker, not a path that defeats it. They are medium, and their
   status is modelled until a lab drill (Session 2, Caleb) tests an
   approver with a convincing fake request.

## Consequences

- The HTML and Markdown reports gain an "Approval history" table, and the
  JSON report an optional `approvals` section (schema v1 stays compatible).
- Retention of the history is not documented (V-035), so the report shows
  the date range it saw.
