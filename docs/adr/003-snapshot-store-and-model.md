# ADR-003: Snapshot store and graph model

- Status: accepted
- Date: 2026-12-01

## Context

Collection is online and slow; analysis must be offline, repeatable and
diffable. The M3 gate requires that collecting the same replay fixture twice
gives an identical snapshot hash.

## Decision

### The `Snapshot` struct is the schema

`internal/store.Snapshot` has one slice field per table. Each record type is a
flat struct whose `db` tags name the columns, with `,pk` on primary-key
columns. Tables, `CREATE TABLE` statements, inserts and loads are all derived
from these structs by one reflective mapper. Fields are limited to `string`,
`bool`, `int` and `[]string` (stored as JSON text). Adding a column means
adding a field and bumping `SchemaVersion`; there is no second, hand-written
schema to drift.

### Content hash, not file hash

SQLite file bytes depend on page allocation and insert order. The snapshot
hash is instead the SHA-256 of a canonical dump: every table in schema order,
rows sorted by primary key, values in column order, with nil and empty slices
treated alike. Metadata (collection time, tool version) is excluded, so the
same tenant state always gives the same hash. `Seal` stores the hash in the
`meta` table, and reports print it.

### File safety

`Create` makes the file with `O_EXCL` and `0600` before SQLite opens it, so a
snapshot is never overwritten and is private from the first byte. The journal
is kept in memory so no side file with default permissions is written. Paths
must end in `.exm.db`, which `.gitignore` blocks.

### Graph model

`internal/model.Build` turns a snapshot into a directed multigraph:

- Directory objects keep their object IDs as node IDs. Other nodes use a
  dotted prefix (`entrarole.`, `intunerole.`, `scopetag.`, `maa.`,
  `tenant.`). IDs never contain colons, which BloodHound OpenGraph rejects.
- A node has a primary kind and optional extra kinds (for example a `Group`
  that is also an `ApproverGroup`, or a service principal declared as an
  agent). This maps directly to OpenGraph's multi-kind nodes.
- Devices are not nodes. At 100,000+ devices they would swamp the graph and
  the BloodHound export. They are resolved into `DeviceSet` nodes with counts
  by the reach engine.
- Edge properties are a typed struct, not a `map[string]any`, so analysis code
  is checked by the compiler.
- `Build` never fails on dangling references (for example a member that was
  not collected because of a permission gap). It records a sorted warning and
  carries on; reports list the warnings.

## Alternatives considered

| Option | Why not |
|---|---|
| Hand-written `schema.sql` plus `sqlc` | Two sources of truth for 22 small tables, and a code generator in the build. |
| One JSON blob per Graph response in SQLite | Keeps raw data, but every analysis would re-parse Graph shapes. Normalized rows make collectors the only code that knows Graph JSON. |
| Hash the `.exm.db` file | Not stable across runs or SQLite versions. |
| Devices as graph nodes | Too large; counts are what findings need. |

## Consequences

- Collectors (M3) must normalize Graph JSON into these records. Raw responses
  are not kept; replay fixtures serve that purpose in tests.
- The hash covers collector status rows, so a run where a collector failed
  never matches a complete run.
