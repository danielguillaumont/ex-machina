# ADR-001: Go, SQLite snapshots and YAML capability catalogs

- Status: accepted
- Date: 2026-12-01

## Context

Ex Machina collects Entra and Intune configuration, models it as a graph, and
derives who can destroy devices. It must:

- ship as one binary that admins can run on Windows, macOS and Linux, and in a
  GitHub Action,
- handle tenants with 100,000+ managed devices,
- separate collection (online, slow, needs consent) from analysis (offline,
  fast, repeatable),
- let reviewers check every permission-to-capability claim against a source.

## Decision

1. **Go** for the core and CLI, with `cobra` for commands.
2. **SQLite snapshots** via `modernc.org/sqlite` (pure Go, no CGO). One file per
   collection run, named `*.exm.db`.
3. **YAML catalogs** in `catalogs/` hold every mapping from an Entra role, Graph
   app permission, Intune resource action or MAA policy type to a capability.
   Each entry has `source:` and `verified:` fields. Go code reads catalogs; it
   never hard-codes a mapping.
4. **Plain `net/http`** with typed structs for Graph. No Graph SDK.

## Alternatives considered

| Option | Why not |
|---|---|
| PowerShell module | Most Intune admin tooling is PowerShell, but cross-platform distribution, concurrency for 100k devices and a typed graph model are harder. It would also overlap with Maester rather than complement it. |
| Python | Good libraries, but distribution as a single signed binary is harder, and runtime type errors are a risk in a tool whose output people act on. |
| Microsoft Graph Go SDK | Large dependency tree and generated types for thousands of endpoints we never call. Typed structs for the ~15 endpoints we need are easier to review, and make the read-only allowlist simpler to enforce at one choke point. |
| `mattn/go-sqlite3` | Needs CGO, which complicates cross-compilation for releases. `modernc.org/sqlite` is pure Go and fast enough for our write pattern (bulk inserts in transactions). |
| JSON files instead of SQLite | Simple, but no indexed joins for device-to-group resolution at 100k+ devices, and no single file to hash, diff and protect with `0600`. |
| Neo4j or another graph database | Adds a server dependency. Our graphs are small (thousands of principals) and bounded BFS in memory is enough. BloodHound users get graph querying through the OpenGraph export. |
| Mappings in Go code | Harder to review and cite. Catalog entries can be checked one by one by people who don't read Go. |

## Consequences

- Release builds cross-compile with `CGO_ENABLED=0`.
- The race detector needs CGO, so CI runs `go test -race` on Linux where a C
  toolchain is available.
- Catalog changes are data changes. They are reviewed like code and must keep
  the BlueBook answer keys green.
- Snapshots are the unit of exchange: `analyze`, `report`, `export` and `diff`
  all work offline from a `.exm.db` file.
