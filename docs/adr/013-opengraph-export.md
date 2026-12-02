# ADR-013: BloodHound OpenGraph export

- Status: accepted
- Date: 2026-12-01
- Milestone: M7

## Context

BUILD_PLAN §1.13 asks for an OpenGraph export for BloodHound CE. It must use
`EXM_` kinds, validate against the current schema in CI, and come with a
guide that has Cypher queries. The format facts, with sources, are in
`docs/research/opengraph.md` (BloodHound v9.10.1, read 2026-12-01). These
facts shaped the design:

- BloodHound merges `metadata.source_kind` into every node a payload
  references, AzureHound nodes included. Deleting that source later deletes
  them (OpenGraph FAQ).
- A node may have at most 3 kinds after the source kind is added.
- Node IDs may not contain colons. Property values may not be null or
  nested.
- BloodHound may or may not uppercase object IDs, depending on the
  `use_raw_object_id` flag.
- Generic graphs can be queried with Cypher, but Pathfinding does not
  traverse them.

## Decision

1. **Two payloads.** The graph payload is an isolated subgraph with
   `source_kind: ExMachina`. The links payload has no metadata and holds
   only `EXM_SameAs` edges from AzureHound nodes to Ex Machina nodes. This is
   the FAQ's workaround.
2. **IDs.** Every node ID is `EXM.` plus the model ID in uppercase.
   - Directory objects (users, groups, service principals, applications)
     and the tenant node use `EXM.<object ID>`, which is unique across
     tenants. Every other node uses `EXM.<tenant ID>.<model ID>`. Role
     definition IDs, built-in Intune roles and scope tag `0` are the same
     in every tenant, and one BloodHound can hold several tenants. Without
     the tenant, the 3 BlueBook tenants shared 3 nodes. (Changed
     2026-12-01, found in the V-027 lab.)
   - The `EXM.` prefix keeps Ex Machina nodes separate from AzureHound nodes
     with the same object ID. Otherwise kinds would merge into AzureHound
     nodes.
   - Uppercase matches the same way whether or not BloodHound uppercases
     IDs.
   - Links match users, groups and service principals by object ID, and
     applications by `appId`, as AzureHound does.
3. **Kinds.** Each node kind is `EXM_` plus the model kind. A node keeps at
   most 2 of its own kinds. Export fails if a node has more, rather than
   dropping one silently.
4. **Capability edges start at the holder and end at a device set.**
   - The holder is the user, group or service principal that the
     assignment names. An Intune role's devices depend on the assignment's
     scope, not on the role, so edges from role nodes would mix scopes.
   - Equal device sets share one `EXM_DeviceSet` node.
   - Users reach a group's capability through `EXM_MemberOf`, so BloodHound
     shows real paths.
5. **MAA protection is a property of the capability edge.** An edge cannot
   point at another edge, so `ProtectedBy` (BUILD_PLAN §1.7) becomes two
   properties:
   - `maaprotected` holds only if every grant on the edge is covered;
   - `maapolicies` lists the covering policies.
6. **One edge per kind and pair of nodes.** We merge duplicates: lists are
   joined, booleans are OR-ed (`maaprotected` and `pimrequired` are AND-ed)
   and counts keep the maximum. BloodHound keeps only the last edge of a
   kind between two nodes, with that edge's properties (V-027 lab,
   BloodHound CE v9.10.1, 2026-12-01).
7. **Placeholders.** A user that a service principal creates
   (`EXM_NewUser`) and a role a principal assigns itself (`EXM_SelfGrant`)
   become placeholder nodes. Each belongs to the principal that creates it,
   so different principals' escalation paths never join through a shared
   node.
8. **Containment.** The tenant node has an `EXM_Contains` edge to every
   node, so every node has an edge in the isolated payload, as the FAQ asks.
9. **Compatibility.**
   - Edges match by `id` only.
   - `properties` is always an object.
   - Property names are lowercase.
   - Empty lists are left out, never null.

   With these, the payloads stay within what BloodHound v8.0.0 accepts.
10. **Validation.**
    - The tests validate metadata, each node and each edge of every
      fixture's export against BloodHound v9.10.1's schemas. These are
      vendored in `internal/opengraph/testdata/bloodhound` (Apache-2.0).
      This is the same way BloodHound's validator checks them.
    - `opengraph.Check` applies the further ingest rules from BloodHound's
      code, plus ours. The CLI runs it before writing; a failure is a bug.
11. **Derived Four Eyes edges.** These are `EXM_CanApprove` (approver to
    policy), `EXM_CanAddMember` (adders to approver groups) and the new
    `EXM_CanResetCredentials` (EXM-F-017).
12. **Principal summaries.** The doomsday rank and finding IDs are node
    properties (`exm*`), so a query can start from them.

## Alternatives considered

| Option | Why not |
|---|---|
| One payload that links to AZ nodes | Deleting the Ex Machina source would delete AzureHound nodes (FAQ). |
| Reuse AzureHound object IDs for Ex Machina nodes | Kinds would merge into AZ nodes. That risks going past 3 kinds and has the same deletion problem. |
| Capability edges from role nodes | Mixes the scopes of different assignments of the same role. |
| One summary edge per principal and capability | Hides the path, which is what BloodHound is for. The summary is kept as node properties instead. |
| An extension definition schema (structured graph) | Makes Pathfinding work, but needs BloodHound v9.0.0+ and an upload through the API. Left for a later session. |

## Consequences

- Users upload two files, in order (docs/bloodhound.md).
- The export, links and queries were checked in BloodHound CE v9.10.1 on
  2026-12-01 (V-027, resolved). Links to objects that AzureHound has not
  uploaded create sourceless stub nodes. They merge when the AzureHound
  data arrives and can be removed with "Sourceless data"
  (docs/bloodhound.md).
- Moving to a newer BloodHound means re-vendoring the schemas (see the
  README in testdata/bloodhound).
