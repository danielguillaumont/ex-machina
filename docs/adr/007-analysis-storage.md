# ADR-007: Analysis results live beside the snapshot, outside its hash

- Status: accepted
- Date: 2026-12-01

## Context

`exmachina analyze` must "store findings" (BUILD_PLAN.md §1.12) so that
`report`, `diff` and the GitHub Action can read them without analyzing
again. The snapshot's content hash (ADR-003) identifies the collected
tenant state, and the M3 gate depends on it being stable. Findings depend
on the tool version and on flags such as `--threshold`, so they change when
the tenant has not.

## Decision

- Findings are stored as one JSON document (`findings.Analysis`, versioned
  by `AnalysisVersion`) in a key/value table `analysis` in the same
  `.exm.db` file.
- The table is not part of `store.Snapshot`, so it is not in the content
  hash and does not change `SchemaVersion`. It is created on first write, so
  snapshots collected before this change can be analyzed too.
- The document records the snapshot hash it was computed from, the tool
  version, the time and the threshold.
- `analyze` refuses a snapshot that is not sealed, or whose data no longer
  matches its sealed hash. Analysis never reads data that changed after
  collection.
- Analyzing again replaces the stored document.

## Consequences

- One file per tenant run is still the unit you keep, share and diff.
- A report can check that its findings belong to the snapshot it reads, by
  comparing hashes.
- Findings are JSON, not tables, so they cannot be queried with SQL. Reports
  read them through Go types. If SQL access becomes useful, add tables in a
  new ADR.
