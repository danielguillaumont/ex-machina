# Ex Machina in BloodHound (OpenGraph)

`exmachina export opengraph` writes the Ex Machina graph as BloodHound
OpenGraph JSON. You can then query who can destroy devices next to your
AzureHound data. The design is in [ADR-013](adr/013-opengraph-export.md).
The format research, with sources, is in
[research/opengraph.md](research/opengraph.md).

**Status:** tested in BloodHound CE v9.10.1 with PostgreSQL on
2026-12-01. All 3 BlueBook exports and their links files ingest with no
errors, and every query below runs (V-027). The AzureHound side of that test
used synthetic `AZUser` objects in AzureHound's format, not a real
AzureHound collection. In CI, both files are checked against the vendored
v9.10.1 schemas and BloodHound's ingest rules (`go test ./internal/opengraph`).

## Requirements

- BloodHound CE **v8.0.0 or later**, with the PostgreSQL graph backend.
  OpenGraph arrived in v8.0.0 (SpecterOps, 2025-07-29). The Neo4j backend
  has limits for OpenGraph data.
  - With the official docker compose (`examples/docker-compose` in the
    BloodHound repository), set `GRAPH_DRIVER=pg` in `.env`. That file
    defaults to `neo4j`.
  - Otherwise set `"graph_driver": "pg"` in `bloodhound.config.json`.
- AzureHound data is optional. It is needed only for the `az-links` file.

## Export

```bash
exmachina export opengraph tenant.exm.db --out exmachina.opengraph.json
```

The command reads the snapshot offline. It writes two files:

| File | Contents |
|---|---|
| `exmachina.opengraph.json` | The Ex Machina graph. `metadata.source_kind` is `ExMachina`. Every node has an `EXM_` kind and an ID that starts with `EXM.`. Users, groups, service principals and applications use `EXM.<object ID>`. Other nodes use `EXM.<tenant ID>.<ID>`, so several tenants can share one BloodHound. |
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

If a link points at an object that is not in your AzureHound data,
BloodHound creates an empty stub node for it. The stub has an object ID and
nothing else. If you upload the AzureHound data later, it merges into the
stub.

To remove the data, go to Administration, Database Management:

- **ExMachina data** removes every Ex Machina node and every `EXM_SameAs`
  link. AzureHound nodes stay.
- **Sourceless data** removes the stubs. It also removes any other node that
  has no source, so check first if other tools upload to the same
  BloodHound.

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
in variable-length patterns, and keep the bounds explicit. Each one was run
in BloodHound CE v9.10.1 on the BlueBook forged-key tenant, with the icons
below. The screenshots show the result.

Shortest path from any user to wiping 100 or more devices. Set the number
to the share of your fleet that matters:

```cypher
MATCH p = shortestPath((u:EXM_User)-[:EXM_MemberOf|EXM_CanAddMember|EXM_CanBecome|EXM_CanResetCredentials|EXM_CanWipe*1..6]->(d:EXM_DeviceSet))
WHERE d.devices >= 100
RETURN p
```

![nathan@forged.bluebook.test holds EXM_CanWipe to all 100 devices](img/bloodhound/01-shortest-path-to-wipe.png)

Destructive capabilities with no MAA brake:

```cypher
MATCH p = (h)-[r:EXM_CanWipe|EXM_CanRetire|EXM_CanDelete]->(d:EXM_DeviceSet)
WHERE r.maaprotected = false
RETURN p
```

![Autopatch, nathan, the Ops-Wipe group and a self-grant placeholder hold wipe, retire or delete with no MAA brake](img/bloodhound/02-unprotected-destructive.png)

Who can take over an approver of a wipe policy (EXM-F-017):

```cypher
MATCH p = (a)-[:EXM_CanResetCredentials]->(u:EXM_User)-[:EXM_CanApprove]->(m:EXM_MAAPolicy)
WHERE m.policytype = 'deviceWipe'
RETURN p
```

![Five users can reset the credentials of ben or ana, who approve the Wipe needs approval policy](img/bloodhound/03-approver-takeover.png)

Who can add members to an approver group (EXM-F-010, EXM-F-012):

```cypher
MATCH p = (a)-[:EXM_CanAddMember]->(g:EXM_ApproverGroup)
RETURN p
```

![Users and the Group Sync app can add members to the MAA-Approvers and App-Approvers groups](img/bloodhound/04-approver-group-members.png)

Wipe paths that reach personal devices:

```cypher
MATCH p = (h)-[:EXM_CanWipe]->(d:EXM_DeviceSet)
WHERE d.personal > 0
RETURN p
```

![Autopatch and nathan can wipe the device set that includes personal devices](img/bloodhound/05-wipe-personal-devices.png)

From AzureHound users to Ex Machina wipe paths (needs the links file):

```cypher
MATCH p = (a:AZUser)-[:EXM_SameAs]->(:EXM_User)-[:EXM_MemberOf*0..1]->(h)-[:EXM_CanWipe]->(d:EXM_DeviceSet)
RETURN p
```

![AzureHound users nathan and hal linked to their Ex Machina wipe paths, hal through the Ops-Wipe group](img/bloodhound/06-azurehound-to-wipe.png)

Principals with the combined forged-key finding (EXM-F-016):

```cypher
MATCH (n)
WHERE 'EXM-F-016' IN n.exmfindings
RETURN n
```

![A results table with nathan and hal](img/bloodhound/07-forged-key-principals.png)

## Icons

BloodHound draws Ex Machina kinds with a question mark until you give them
icons. [`bloodhound-icons.json`](bloodhound-icons.json) has one Font Awesome
icon per `EXM_` kind, in the format of BloodHound's custom-nodes API
(<https://bloodhound.specterops.io/opengraph/custom-icons>).

BloodHound creates a default entry for each kind at ingest. After that,
`POST /api/v2/custom-nodes` refuses the kind with 409 "duplicate kind name",
and you update it with `PUT /api/v2/custom-nodes/<kind>`. This loop does
either, one kind at a time. It needs `curl`, `jq` and a BloodHound API
token:

```bash
BH=http://127.0.0.1:8080 TOKEN=<your BloodHound token>
jq -c '.custom_types | to_entries[]' docs/bloodhound-icons.json | while read -r e; do
  kind=$(jq -r .key <<<"$e")
  code=$(curl -s -o /dev/null -w '%{http_code}' -X PUT "$BH/api/v2/custom-nodes/$kind" \
    -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
    -d "$(jq -c '{config: .value}' <<<"$e")")
  if [ "$code" = 404 ]; then
    code=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BH/api/v2/custom-nodes" \
      -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
      -d "$(jq -c '{custom_types: {(.key): .value}}' <<<"$e")")
  fi
  echo "$kind $code"
done
```

Each line should end in 200 (updated) or 201 (created). Ex Machina itself
never calls BloodHound's API.

## How this was tested (V-027)

On 2026-12-01, with BloodHound CE v9.10.1 (`specterops/bloodhound:9.10.1`)
from the official docker compose with `GRAPH_DRIVER=pg`:

1. Exported the 3 BlueBook fixtures. For each one, uploaded the graph, a
   synthetic AzureHound file of its users, and the links file. Every file
   ingested with no errors.
2. Ran every query on this page. All 7 return results.
3. Checked that no node ID is shared between tenants. Before the fix, the
   Global Administrator role, the Groups Administrator role and scope tag
   `0` were each one node shared by 2 or 3 tenants.
4. Uploaded two edges of one kind between the same nodes. BloodHound kept
   only the second, with its properties. That is why the export merges
   edges first.
5. Repeated the upload with `use_raw_object_id` off. Links matched the same
   way, because both sides use uppercase object IDs.
6. Uploaded links before the AzureHound data, then deleted the `ExMachina`
   source, then the sourceless data. The results are under Upload.
7. Ran the icon loop above against kinds that existed (200) and one that
   did not (201).
