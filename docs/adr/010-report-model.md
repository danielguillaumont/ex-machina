# ADR-010: Report model

- Status: accepted
- Date: 2026-12-01

## Context

M6 adds reports in five formats (BUILD_PLAN §1.13). They must agree with
each other and with the stored analysis. They also need things findings
alone do not carry: a ranked doomsday list, a Four Eyes coverage matrix and
the collection status. Several choices have trade-offs.

## Decision

1. **One report model.** `internal/report.Report` wraps the stored
   `findings.Analysis` and the snapshot metadata. Every format renders that
   one value, so they cannot disagree.
2. **The analysis carries the overview.** `Analysis` gains `doomsday`,
   `coverage` and `collection`. They are computed with the findings from
   the same Reach and Four Eyes results. These fields are additive, so
   `AnalysisVersion` stays 1.
3. **Doomsday list.** One row per principal that can reach at least one
   device with any capability, by any path.
   - The score is the principal's highest path score over every
     capability, so the row shows the worst thing it can do.
   - Devices is the union of devices it can reach with any capability.
   - Rows sort by score, then devices, then name.
   - The terminal shows the top 10 (BUILD_PLAN §1.13). JSON and HTML show
     every row.
   - `brake` describes the top path: `none`, `maa`, or `forgeable` when
     the principal can forge approval for a covering policy.
   - `secondKey` is `forge` (EXM-F-012 path) or `add` (EXM-F-010 path).
4. **Report order.** EXM-F-016 comes first (the user's M5 decision), then
   findings by severity, then by ID. The stored analysis keeps its own
   order, so answer keys and diffs stay stable.
5. **Stored analysis reuse.** `report` reuses the stored analysis only
   when this build wrote it for the sealed content hash, and when
   `--threshold` is not set to a different value. Otherwise it analyzes
   again, offline, and stores the result. A report never shows findings
   from older code.
6. **`--fail-on` defaults to `none`.** Running a report locally should not
   fail. CI and the Action set `--fail-on` themselves. Experimental findings
   do not count unless `--fail-on-experimental` is set (added 2026-12-01,
   M8): a labelled, unsettled finding should not break a build on its own.
7. **Exit precedence.** A partial collection exits 3, even when findings
   would exit 1. An incomplete report must not look like a complete one.
8. **Colour.** Only on a terminal, and never with `--no-color` or
   `NO_COLOR` set (<https://no-color.org>).

## Consequences

- Report goldens change whenever finding wording or scoring changes. That
  is intended: wording is reviewed through those diffs and
  `docs/findings-wording.md`.
- `report` may write to the snapshot's analysis table. The collected data
  and its content hash never change (ADR-007).
