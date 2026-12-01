# Ex Machina in BloodHound (OpenGraph)

`exmachina export opengraph` writes the Ex Machina graph as BloodHound
OpenGraph JSON. You can then query who can destroy devices next to your
AzureHound data. The design is in [ADR-013](adr/013-opengraph-export.md).
The format research, with sources, is in
[research/opengraph.md](research/opengraph.md).

**Status:** both files validate against the BloodHound v9.10.1 schemas.
They also pass the ingest rules we found in BloodHound's code
(`go test ./internal/opengraph`). They have not yet been uploaded to a live
BloodHound, so the upload steps and queries below are untested (V-027).

## Requirements

- BloodHound CE **v8.0.0 or later**, with the PostgreSQL graph backend.
  Set `"graph_driver": "pg"` in `bloodhound.config.json`. OpenGraph arrived
  in v8.0.0 (SpecterOps, 2025-07-29). The Neo4j backend has limits for
  OpenGraph data.
- AzureHound data is optional. It is needed only for the `az-links` file.

## Export

```bash
exmachina export opengraph tenant.exm.db --out exmachina.opengraph.json
```

The command reads the snapshot offline. It writes two files:

| File | Contents |
|---|---|
| `exmachina.opengraph.json` | The Ex Machina graph. `metadata.source_kind` is `ExMachina`. Every node has an `EXM_` kind and an ID that starts with `EXM.`. |
| `exmachina.opengraph.az-links.json` | `EXM_SameAs` edges from AzureHound nodes to Ex Machina nodes. It has no metadata. Use `--az-links <path>` to rename it or `--no-az-links` to skip it. |

The files are split because of how BloodHound tags data sources. It tags
every node a payload references with the payload's source kind, including
AzureHound nodes. Deleting the source would then delete those AzureHound
nodes too. The BloodHound OpenGraph FAQ suggests two payloads. That way,
deleting the `ExMachina` source removes only Ex Machina nodes.

## Upload

1. Upload your AzureHound data, if you use it.
2. Upload `exmachina.opengraph.json` (Quick Upload or File Ingest).
3. Upload `exmachina.opengraph.az-links.json`.

To remove the data, delete the `ExMachina` source under Administration,
Database Management.

The graph is a generic OpenGraph graph. BloodHound's Pathfinding view does
not traverse it. Use Cypher, as below.

## Node kinds

| Kind | What | Main properties |
|---|---|---|
| `EXM_User` | Entra user | `entraid`, `userprincipalname`, `enabled`, `usertype` |
| `EXM_Group` | Entra group (second kind `EXM_ApproverGroup` when an MAA policy names it) | `entraid`, `isassignabletorole`, `dynamic` |
| `EXM_ServicePrincipal`, `EXM_ManagedIdentity`, `EXM_AgentIdentity` | Service principals. Agent identities are experimental. | `entraid`, `appid`, `enabled`, `serviceprincipaltype` |
| `EXM_Application` | App registration | `entraid`, `appid` |
| `EXM_EntraRole`, `EXM_IntuneRole` | Role definitions | `templateid`, `builtin` |
| `EXM_ScopeTag` | Intune scope tag | `builtin` |
| `EXM_MAAPolicy` | Multi Admin Approval access policy | `policytype` |
| `EXM_DeviceSet` | The devices a capability reaches. Equal sets share one node. | `devices`, `personal`, `alldevices` |
| `EXM_NewUser` | Placeholder: a user that a service principal can create and sign in as. There is one per creator. | `placeholder` |
| `EXM_SelfGrant` | Placeholder: a role or permission a principal can assign to itself. There is one per principal and grant type. | `placeholder` |
| `EXM_Tenant` | The tenant. It has an `EXM_Contains` edge to every other node. | |

Every node has `name` (uppercase) and `displayname`. Users and service
principals that can reach a device also have:

- `exmscore`: the doomsday score, 0 to 100.
- `exmdevices` and `exmpersonal`: devices reached by any capability.
- `exmbrake`: `none`, `maa` or `forgeable`.
- `exmsecondkey`: `forge` or `add`, when set.
- `exmfindings`: the IDs of their findings.

## Edge kinds

| Kind | From → to | Properties |
|---|---|---|
| `EXM_MemberOf` | principal → group (transitive) | `direct` |
| `EXM_OwnerOf` | principal → group, app or service principal | |
| `EXM_HasEntraRole`, `EXM_EligibleForEntraRole` | principal → Entra role | `directoryscopes`, `assignmentids` |
| `EXM_HasIntuneRole` | group → Intune role | `scopetypes`, `scopegroups`, `scopetags` |
| `EXM_HasAppPermission` | service principal → resource (Microsoft Graph) | `permissions` |
| `EXM_CanWipe`, `EXM_CanRetire`, `EXM_CanDelete`, `EXM_CanRunScript`, `EXM_CanDeployApp`, `EXM_CanChangeRBAC` | holder → `EXM_DeviceSet` | see below |
| `EXM_CanBecome` | principal → service principal, user or `EXM_NewUser` | `via` |
| `EXM_CanAddMember` | principal → group | `via` |
| `EXM_CanGrant` | principal → `EXM_SelfGrant` | `via` |
| `EXM_CanApprove` | approver → MAA policy | `enabled`, `via` (approver group) |
| `EXM_CanResetCredentials` | principal → approver (EXM-F-017) | `methods`, `pimrequired`, `via` |
| `EXM_Contains` | tenant → every node | |
| `EXM_SameAs` | AzureHound node → Ex Machina node (links file) | |

Capability edges start at the **holder**: the user, group or service
principal that the role assignment or app permission names. A user reaches a
group's capability through `EXM_MemberOf`. Intune roles apply only to the
user members of a group. Capability edges carry these properties:

- `devices`, `personal`: devices reached.
- `via`: the role or permission names.
- `origins`: `entra_role`, `intune_role` or `app_permission`.
- `standing`: usable without PIM activation.
- `pimrequired`: every grant needs PIM activation.
- `maaprotected`: true only if every grant on the edge is covered by an MAA
  policy.
- `maapolicies`: the policies that cover at least one of them.
- `channels`: the script channels, on `EXM_CanRunScript` only.

Edges of one kind between the same two nodes are merged. Lists are joined,
and the largest count is kept.

## Queries

These are written for BloodHound's Cypher on PostgreSQL. Name the edge kinds
in variable-length patterns, and keep the bounds explicit. They have not
been run against a live BloodHound yet (V-027).

Shortest path from any user to wiping more than 1,000 devices:

```cypher
MATCH p = shortestPath((u:EXM_User)-[:EXM_MemberOf|EXM_CanAddMember|EXM_CanBecome|EXM_CanResetCredentials|EXM_CanWipe*1..6]->(d:EXM_DeviceSet))
WHERE d.devices > 1000
RETURN p
```

Destructive capabilities with no MAA brake:

```cypher
MATCH p = (h)-[r:EXM_CanWipe|EXM_CanRetire|EXM_CanDelete]->(d:EXM_DeviceSet)
WHERE r.maaprotected = false
RETURN p
```

Who can take over an approver of a wipe policy (EXM-F-017):

```cypher
MATCH p = (a)-[:EXM_CanResetCredentials]->(u:EXM_User)-[:EXM_CanApprove]->(m:EXM_MAAPolicy)
WHERE m.policytype = 'deviceWipe'
RETURN p
```

Who can add members to an approver group (EXM-F-010, EXM-F-012):

```cypher
MATCH p = (a)-[:EXM_CanAddMember]->(g:EXM_ApproverGroup)
RETURN p
```

Wipe paths that reach personal devices:

```cypher
MATCH p = (h)-[:EXM_CanWipe]->(d:EXM_DeviceSet)
WHERE d.personal > 0
RETURN p
```

From AzureHound users to Ex Machina wipe paths (needs the links file):

```cypher
MATCH p = (a:AZUser)-[:EXM_SameAs]->(:EXM_User)-[:EXM_MemberOf*0..1]->(h)-[:EXM_CanWipe]->(d:EXM_DeviceSet)
RETURN p
```

Principals with the combined forged-key finding (EXM-F-016):

```cypher
MATCH (n)
WHERE 'EXM-F-016' IN n.exmfindings
RETURN n
```

## Icons

BloodHound draws unknown kinds with a default icon. You can set icons per
kind through `POST /api/v2/custom-nodes`
(<https://bloodhound.specterops.io/opengraph/custom-icons>). Ex Machina
does not call BloodHound's API.
