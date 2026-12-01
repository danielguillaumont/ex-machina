# ADR-004: BlueBook fixtures are generated from a spec

- Status: accepted
- Date: 2026-12-01

## Context

Every collector, capability and finding needs fixture data (CLAUDE.md rule 4).
A tenant with 300 devices produces thousands of lines of Graph JSON. Writing
that by hand is slow and error-prone. Keeping the answer key honest is harder
still, because the counts in the key must match the JSON exactly.

## Decision

### One spec, two outputs

Each fixture is a short hand-written spec, `fixtures/<name>/tenant.yaml`. It
uses ranges (`BB-{0001..0300}`) and keys instead of GUIDs. The `bluebook`
package resolves it into concrete objects and renders two outputs:

1. **Graph replay JSON** in `fixtures/<name>/graph/`. Collectors read it
   through the real client and the replay transport (ADR-002). Pages are
   split at the spec's `page_size`, so paging is exercised.
2. **A snapshot**, loaded directly into `store.Snapshot` records without
   any JSON.

The two paths share no parsing code. From M3 on, a test collects the replay
JSON and checks its snapshot hash matches the direct load. A mismatch means a
collector bug or a generator bug, and either is worth knowing.

### Generated files are committed

`exmachina fixtures generate` writes the JSON. The output is committed so
reviewers can read what collectors see and so tests need no generation step.
A drift test fails when the committed files differ from what the spec
produces.

### Deterministic synthetic IDs

IDs are `sha256("bluebook/<fixture>/<kind>/<key>")` shaped as version-5
GUIDs. They are stable across runs and across machines, and they cannot
collide with a real tenant by accident. Built-in Entra roles use their
documented template IDs, because analysis keys on those.

### Answer keys are written by hand

`answer-key.yaml` is worked out from the spec by a person, with the
arithmetic in comments. It is never produced by Ex Machina. `must_find` is
exhaustive: any extra finding fails `fixtures verify`. A test checks that
every principal and role an answer key names exists in the spec, and that the
fleet totals match.

### Strict parsing

Specs and answer keys reject unknown keys, unknown references, duplicate
keys, group nesting cycles, Entra roles assigned to non-role-assignable
groups, and app permissions the Microsoft Graph app in the spec doesn't
publish.

## Consequences

- Adding a scenario means editing a short YAML file and regenerating.
- The generator encodes our understanding of Graph response shapes. Where
  that is unverified, the item is in `docs/verify-list.md` (V-003 to V-010).
  Real recorded responses (M11) are the check against it.
- The generator can model only what the spec format supports. New fields are
  added as later milestones need them (agents in M8, MAA scenarios in M5).
