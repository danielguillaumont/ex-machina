# ADR-014: Snapshot diff

- Status: accepted
- Date: 2026-12-01
- Milestone: M7

## Context

`exmachina diff old.exm.db new.exm.db` shows the blast-radius and findings
delta between two snapshots (BUILD_PLAN §1.12). The GitHub Action will run
it weekly against the previous snapshot (§1.16). It needs stable matching,
output a person can read, and output a machine can read.

## Decision

1. **Findings are matched by fingerprint.** We use the SARIF fingerprint:
   finding ID, principal ID (or name), capability, role and target
   (ADR-012). Code scanning then agrees with `diff` on what is new.
   - A finding in both snapshots is **changed** when its severity, device
     count or personal count changed.
   - Wording changes in the detail are ignored, so renaming a group does
     not show up as a change.
2. **Principals are matched by object ID** on the doomsday list. A principal
   is **added**, **removed**, or **changed** when its devices, personal
   devices, brake or second key changed. A score change alone is not
   reported: weights can change between versions, and the score follows
   the fields above anyway.
3. **Four Eyes coverage:** a capability is listed when its status changed
   (covered, unproven, none).
4. **Same threshold.** Both snapshots are analyzed with the same EXM-R-001
   threshold. Otherwise findings would appear and vanish only because of
   the threshold. The CLI re-analyzes the old snapshot when needed.
5. **Same tenant.** `diff` refuses two snapshots with different tenant IDs.
6. **JSON** follows a strict, versioned schema, `schemas/diff.v1.json`.
   Finding objects reuse `report.v1.json`.
7. **Exit codes match `report`.** With `--fail-on <severity>`, exit 1 means
   a *new* finding is at or above that severity. Exit 3 means either
   snapshot is partial. Exit 3 wins.

## Alternatives considered

| Option | Why not |
|---|---|
| Match findings on the whole object | Every wording or count change would show as resolved plus new. |
| Diff the raw snapshots (rows) | Too noisy (sign-ins, device names). The question is how the blast radius moved. |
| Compare stored analyses without re-analysis | Different thresholds or tool versions would produce false deltas. |

## Consequences

- A finding whose principal is deleted and re-created with a new object ID
  shows as resolved plus new. That is correct: it is a different principal.
- The diff JSON grows a new version when the report finding schema breaks.
