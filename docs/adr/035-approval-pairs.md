# ADR-035: Approvers who approve each other (EXM-F-020)

Status: accepted, 2026-12-22

## Context

ADR-033 added two findings from the Multi Admin Approval (MAA) request
history: approvers who approve too fast or with boilerplate (EXM-F-018),
and one approver who carries most approvals (EXM-F-019). Neither catches
two people who take turns: A approves B's wipes and B approves A's. MAA
blocks self-approval, but a standing pair gets close to it.

## Decisions

1. **A pair is mutual and repeated.** Each person approved at least 3 of
   the other's requests. One approval each way can happen by chance in a
   small team; three each way is a habit. The threshold is a constant,
   `pairMinApprovals`, in `internal/findings/approvals.go`.
2. **Approvals only.** `approved` and `completed` count; rejections and
   open requests do not. A request with no requestor or no approver is
   skipped.
3. **One finding per pair.** The principal is the person whose name sorts
   first and the target is the other, so the finding ID is stable across
   runs.
4. **Medium, modelled**, for the same reason as ADR-033: it is behaviour
   that weakens the second key, not a path that defeats it. A Session 2
   lab drill is what could upgrade it.

## Consequences

- No new collector or snapshot field: the `maa_requests` history already
  has requestor and approver IDs.
- A team of two approvers who split the work evenly will raise this
  finding. That is intended: the second key then depends on two accounts
  only, and the fix (a rota with a third approver) is the same.
