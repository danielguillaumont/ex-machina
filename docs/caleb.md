# Caleb: approver analytics (Session 2, offline)

> **Status: proposed (BUILD_PLAN.md §2.8, M13).** Every threshold below is a
> first guess, not a measurement. Choosing them is the repo owner's decision.
> Until then, every result says `"status": "proposed"`.

Multi Admin Approval is only as strong as the person who clicks "Approve".
Caleb reads a history of MAA requests and decisions and asks whether the
approvers act like a brake.

## Findings

| ID | Title | Severity |
|---|---|---|
| EXM-C-001 | Approver decides most requests too fast to have read them | high |
| EXM-C-002 | Approver approves requests with weak justifications | medium |
| EXM-C-003 | Approver approves outside work hours | medium |
| EXM-C-004 | One requester accounts for most of an approver's approvals | medium |
| EXM-C-005 | Approver has never rejected a request | low |
| EXM-C-006 | Many requests to a policy expire with no decision | low |

`TestDocsListEveryFinding` keeps this table in step with
`catalogs/caleb/caleb.yaml`.

## Thresholds (proposed)

All of them live in `catalogs/caleb/caleb.yaml`, each with the reason it was
picked.

| Setting | Value | Meaning |
|---|---|---|
| `min_decisions` | 5 | Approvers with fewer decisions are not judged. C-001 and C-004 are shares of approvals, so they need this many approvals |
| `timezone`, `work_hours` | UTC, 07:00 to 19:00 | Outside these hours is off-hours. The start is inside; the end is outside. An end before the start is an overnight shift |
| `weekend` | Saturday, Sunday | These days are off-hours all day. The day is the calendar day of the decision, so with an overnight shift, the hours after midnight on Friday night fall on Saturday and count as off-hours |
| `justification.min_length` | 20 | Shorter text is weak |
| `justification.ticket_pattern` | `\b[A-Z]{2,}-?[0-9]{3,}\b` | Text with no ticket ID is weak. Set your own format. The default is loose: it also accepts `ISO27001` and `SHA256`, and refuses `inc0012345` and `INC 0012345` |
| `justification.repeat_count` | 3 | Text used on 3 or more requests is weak |
| EXM-C-001 | 2 minutes, half | At least half of the approvals are decided within 2 minutes of the request |
| EXM-C-002 | 3 | Three or more approvals with weak text |
| EXM-C-003 | 3 | Three or more approvals off-hours |
| EXM-C-004 | 60% | One requester accounts for at least 60% of an approver's approvals |
| EXM-C-005 | 10 | Ten or more decisions, none of them a rejection |
| EXM-C-006 | 4 requests, 25% | At least a quarter of a policy's requests expired, out of 4 or more |

Only approvals count toward C-001 to C-004. A rejection is never "too fast".

## Input

One JSON object per line:

```json
{"id":"w-01","policy":"Wipe needs approval","action":"deviceWipe","requester":"hal@example.test",
 "created":"2026-11-23T09:00:00Z","justification":"Lost laptop, ticket INC0031001",
 "decision":"approved","approver":"ana@example.test","decided":"2026-11-23T09:00:45Z"}
```

- `decision` is `approved`, `rejected`, `expired` or `canceled`.
- Approved and rejected records need an approver. The other two must not have one.
- A record where the approver is the requester is refused. Intune does not allow self-approval, so such a record is corrupt or did not come from Intune.
- IDs, policies, requesters and approvers with leading or trailing space, control characters or invisible characters (such as a zero-width space) are refused. They would let one person count as two, or slip past the self-approval check. Names are also refused unless they are in Unicode NFC form, so an accent cannot be written two ways. Names and request IDs compare without regard to case.

The Graph resource that holds MAA request history, and how long it keeps it,
are not verified yet (verify list V2-005). Until they are, records come from
a file.

## Fixtures and the gate

`fixtures/caleb/<name>/` holds `approvals.jsonl` and `answer-key.yaml`. The
gate is `go test ./internal/caleb` and `exmachina caleb verify`. It fails on
any missed or unexpected finding.

| Fixture | What happens | Findings |
|---|---|---|
| `rubber-stamp` | Ana approves every wipe Hal asks for, in 45 seconds, four times at 22:30. Ben is careful. Carl is fast but has only 3 decisions. Two of four script requests expire | Ana: C-001 to C-005. Scripts policy: C-006 |
| `healthy` | Near misses for every threshold | none |

## Commands

```bash
exmachina caleb verify [--dir fixtures/caleb]
exmachina caleb analyze --approvals approvals.jsonl [--format text|json]
```

Both are offline.

## Not yet

- A read-only collector for MAA request history (after V2-005).
- The drill: a convincing fake request in the lab (M20, `exmachina-lab`).
