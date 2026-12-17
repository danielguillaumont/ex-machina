# ADR-027: Detections are generated from the snapshot and tested against a model

- Status: accepted
- Date: 2026-12-17

## Context

Ex Machina knows which identities can wipe devices, which apps skip MAA and
who the approvers are. Generic SIEM rules do not, so they watch every event
with hourly thresholds. Session 2's Watch module plans live monitoring; the
rules themselves can be written offline now.

There is no offline KQL engine we can run in CI, and the Intune audit
`Properties` JSON is not documented on Learn.

## Decision

- A rule is data (`detect.Rule`): table, operations, watched actor and
  target IDs, an optional threshold per 5-minute bin. KQL is rendered from
  it.
- `Rule.Match` evaluates the same data on normalized events, and
  `Rule.Samples` builds a fire log and a quiet log of near misses. CI checks
  every rule on every fixture.
- The same samples are rendered as KQL over an inline `datatable`, so the
  real query can be checked in a workspace without real data.
- KQL only for now. Sigma has no standard log source for Intune audit logs;
  it can follow once the field names are verified.
- Unverified field and operation names are marked `TODO(verify)` and listed
  as V-031.

## Consequences

- The rules are only as current as the snapshot. The docs say to regenerate
  after each one.
- A bug that is in both the model and the KQL renderer would pass CI. The
  test files close that gap once run in a workspace (M24 lab run).
- Rules never write to a tenant and the command sends nothing.
