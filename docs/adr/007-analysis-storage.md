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

### Amendment (2026-12-02)

An independent review found that the stored analysis was reused without
any check that it or the data still matched. Editing `$.findings` in the
`analysis` row hid findings from `report --fail-on`. Editing collected
data after analysis showed up in `export` but not in `report`. Now:

- Writing an analysis also records its SHA-256 in `meta`
  (`analysis_sha256:<key>`). A stored analysis that does not match is not
  reused: the snapshot is analyzed again.
- Before reusing a stored analysis, `report`, `diff` and `export` check the
  collected data against the sealed content hash, as `analyze` does, and
  refuse a snapshot that changed after collection.
- Only release builds reuse a stored analysis. Every development build
  reports version `dev`, and a build of a checkout with uncommitted
  changes is marked `+dirty`, so their analyses may come from other code.
  A build without ldflags takes its version from the Go build info
  (`go install …@v1.2.3` reports 1.2.3).

Both hashes are unkeyed. They catch edits, stale data and partial
collections. They do not stop someone who can write the file and
recomputes both; a snapshot is only as trustworthy as the place it is
kept (threat model, T10). The `meta` table (tenant ID, source) is not in
the content hash, for the same reason: hashing it would add no protection
against such a person.

## Consequences

- One file per tenant run is still the unit you keep, share and diff.
- A report can check that its findings belong to the snapshot it reads, by
  comparing hashes.
- Findings are JSON, not tables, so they cannot be queried with SQL. Reports
  read them through Go types. If SQL access becomes useful, add tables in a
  new ADR.
