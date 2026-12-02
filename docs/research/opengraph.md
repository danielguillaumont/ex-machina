# BloodHound CE OpenGraph: research notes for the Ex Machina exporter

Researched 2026-12-01. Sources were fetched live from bloodhound.specterops.io (Markdown versions of the pages, `<page>.md`) and from github.com/SpecterOps/BloodHound and github.com/SpecterOps/AzureHound.

Legend:
- **DOC**: stated in the official docs (URL given).
- **CODE**: read from BloodHound or AzureHound source (URL given). Behaviour is real at that commit, but it is not a documented contract.
- **UNVERIFIED**: not confirmed. Treat as `// TODO(verify)`.

Pinned BloodHound source: tag `v9.10.1` (latest stable on 2026-12-01; `v9.11.0-rc2` was published the same day). The four schema files have identical blob SHAs in `v9.10.1`, `v9.11.0-rc2` and `main` (commit `90cd8fe765793ef951cc98ed02d2e2609df19ed8`).

---

## 0. Things that will bite the exporter (TL;DR)

1. **Validate against the GitHub schemas, not the docs copies.** The repo node and edge schemas add a `tag_` prefix ban (any case) that the docs-page copies lack. The docs say the CE repo is the source of truth. (CODE: `packages/go/chow/payload/jsonschema/*.json`)
2. **Kinds per node: 1 to 3, counting `metadata.source_kind`.** The JSON schema allows `minItems: 0`. Ingest then rejects 0 kinds, and also more than 3 kinds *after* merging in `source_kind` (deduplicated). So with `source_kind: "EXM"`, a node can carry at most 2 other kinds unless one of them is `EXM`. (CODE: `cmd/api/src/services/graphify/ingestnodes.go` `validateNodeKinds` + `MergeNodeKinds`)
3. **Never put `objectid` in `properties`.** The schema forbids it, because the top-level `id` becomes `objectid`. (DOC + CODE)
4. **No colons (`:`) in node IDs.** Search and Pathfinding break. (DOC)
5. **Edge `kind` must match `^[A-Za-z0-9_]+$`** and must not start with `tag_`/`tag` in any case. Node kinds must not start with `tag_` either. Either violation rejects the **whole upload**. (DOC + CODE)
6. **Property values:** string, number, boolean, or a homogeneous array of one of those. No nested objects, no arrays of objects, **no `null` values**. The `properties` map itself may be `null` or absent. (DOC + CODE schema)
7. **Object ID case.** BloodHound uppercases node `id`s and edge endpoint `value`s at ingest unless the `use_raw_object_id` feature flag is on. A migration turns that flag on for **new installs only** from v9.10.0. Current AzureHound uppercases Entra object IDs in its own output. **Emit Entra/AZ references as uppercase GUIDs.** That matches in both modes. (CODE; see section 6.4)
8. **Hybrid linking to AZ nodes plus `metadata.source_kind` is dangerous.** `source_kind` is stamped onto *every* node the payload references, including AZUser/AZGroup endpoints. Deleting the EXM source later then deletes those AZ nodes. The official workaround is two payloads (see section 6.4). (DOC: OpenGraph FAQ)
9. **Generic graphs are not traversable in the UI's Pathfinding.** Cypher works, including `shortestPath`. Making pathfinding work needs an extension definition schema (BloodHound v9.0.0+). (DOC)
10. **Use a PostgreSQL graph backend.** Full OpenGraph support needs it; Neo4j has functional and performance limitations. (DOC)

---

## 1. Top-level JSON structure

Source (DOC): https://bloodhound.specterops.io/opengraph/schema (same content as https://bloodhound.specterops.io/opengraph/developer/graph-data)

> "At minimum, a data payload must include the following top-level structure:"

```json
{
  "graph": {
    "nodes": [],
    "edges": []
  }
}
```

With optional metadata (DOC: https://bloodhound.specterops.io/opengraph/developer/metadata):

```json
{
  "metadata": {
    "source_kind": "GitHub"
  },
  "graph": {
    "nodes": [],
    "edges": []
  }
}
```

| Field | Required | Notes |
|---|---|---|
| `graph` | yes | Object. The docs say it must contain `nodes` and `edges` arrays. |
| `graph.nodes` | see note | CODE: ingest is valid if at least one of `nodes` or `edges` is present ("graph tag requires child nodes or edges tag"). The docs say both are required. **Recommendation: always emit both, even when empty.** |
| `graph.edges` | see note | Same as above. |
| `metadata` | no | "The `metadata` object is optional for both generic graphs and structured graphs." (DOC) If present, `graph` must be present too (CODE: "no graph tag found to match opengraph metadata tag"). |

Additional top-level rules from the streaming validator (CODE: https://github.com/SpecterOps/BloodHound/blob/v9.10.1/packages/go/chow/payload/validator.go):
- A file must not mix OpenGraph tags (`metadata`/`graph`) with legacy SharpHound/AzureHound tags (`meta`/`data`). Mixing is a critical error.
- Duplicate top-level `graph`/`metadata` tags, or duplicate `nodes`/`edges` inside `graph`, are critical errors.
- Unrecognized top-level tags are skipped, so a `$schema` key is tolerated. The repo `schema.json` also declares an optional `$schema` string.
- The validator **does not** validate the whole document against `schema.json`. It streams the payload and validates `metadata` against `metadata.json`, and each element of `graph.nodes` / `graph.edges` individually against `node.json` / `edge.json`. `schema.go` `LoadSchema` loads only those three. It stops after 15 validation errors (`maxValidationErrors: 15`).
- Encoding: valid UTF-8 JSON (DOC troubleshooting).

## 2. Nodes

Source (DOC): https://bloodhound.specterops.io/opengraph/developer/nodes

- **`id`** `string` *required*.
  - "Every node must have a globally unique `id`... Use the identifier that the source system itself uses... such as a GUID when available."
  - Avoid usernames, emails, hostnames and auto-increment integers.
  - "Do not use colons (`:`) in node `id` values."
- **`kinds`** `array` *required*.
  - "You can include up to three kinds per node. The first value is the primary kind, which controls the node styling in the graph."
  - Every kind works as a Cypher label (`MATCH (n:Okta_User)` or `MATCH (n:Okta_User|Okta_Group)`).
  - Kinds must not overlap with built-in node kinds (https://bloodhound.specterops.io/resources/nodes/overview.md).
  - "Consider using a prefix related to your data source or environment separated by an underscore. For example, `Okta_User`." For structured graphs, a prefix matching the extension `namespace` is *required*.
  - The `tag_` prefix is reserved in any letter case. If any node kind uses it, "BloodHound rejects the entire upload."
  - CODE: the schema says `minItems: 0`, but ingest rejects nodes with 0 kinds or more than 3 kinds after merging `source_kind` (deduplicated). Source: https://github.com/SpecterOps/BloodHound/blob/v9.10.1/cmd/api/src/services/graphify/ingestnodes.go
  - CODE: ingest writes `kinds[0]` (from the payload, before `source_kind` is merged in) to the node property `primarykind`, which drives the icon. Sources: `cmd/api/src/services/graphify/convertors.go` `ConvertGenericNode`; property name from `packages/go/graphschema/common/common.go`. Do not set `primarykind` yourself (inference; not a documented rule).
- **`properties`** `object` (optional; schema type `["object","null"]`).
  - Values must be string, number, boolean, or array of primitives. No nested objects, no arrays of objects, and arrays must be homogeneous.
  - Property names "should be lowercase". Uppercase names are accepted today, but BloodHound "will enforce lowercase property names in a future release". Names are case-sensitive.
  - Avoid spaces and special characters in property names and values.
  - `lastseen` is injected at ingest and overwrites any payload value. `reconcile` is stripped.
  - These string values are uppercased at ingest if present: `name`, `operatingsystem`, `distinguishedname`, `environmentid`. CODE: `name` and `environmentid` are not uppercased when `use_raw_object_id` is on (`ingestnodes.go` `normalizeEinNodeProperties`, `convertors.go`).
  - **Reserved:** `objectid` "**must not** be included in the `properties` object". The top-level `id` maps to `objectid` internally, and a conflicting definition fails ingest.
  - `null` as a property *value* is not allowed by the schema: `additionalProperties` permits only string, number, boolean or array. **Omit keys instead of emitting null.**
  - Empty arrays pass the schema, because all three `items` branches match vacuously. How they are stored is UNVERIFIED.
  - `name` and `displayname` are not reserved. The docs' minimal example uses both, and they are what the UI shows. Recommendation: set `name` (uppercased unless raw IDs are on) and `displayname`.
  - Structured-graph/Enterprise findings properties: `environmentid` (string) and `collected` (boolean). They are not needed for CE generic graphs.

## 3. Edges

Source (DOC): https://bloodhound.specterops.io/opengraph/developer/edges

- **`start`** / **`end`** `object` *required*. Each is an endpoint object:
  - `match_by`: `"id"` (default if omitted), `"property"`, or `"name"`. `name` is **deprecated** and "will be removed in a future release".
  - `value` `string`: required for `id` and `name`, forbidden for `property`.
  - `property_matchers` `array` (minItems 1) of `{key, operator: "equals", value: string|number|boolean}`: required for `property`, forbidden for `id` and `name`.
  - `kind` `string`, optional: "Optional kind filter; the referenced node must have this kind."
  - CODE caveat on `kind`:
    - For `match_by: "property"` or `"name"`, `kind` is a query filter (`endpoint/fetch.go` `newMatchExpr`).
    - For `match_by: "id"`, the edge is written as an upsert, and `kind` is **merged into the endpoint node's kinds** (`ingestrelationships.go` `ingestibleRelationshipsToUpdates` → `MergeNodeKinds(sourceKind, rel.Source.Kind)`).
    - The exact match-versus-create semantics of the `dawgs` upsert are UNVERIFIED.
    - **Recommendation:** for `id` matches, either omit `kind` or set it only to a kind the target already has (for example `AZUser`).
  - "Use identifier matching when possible. Property matching is more flexible, but it is slower."
- **`kind`** `string` *required*.
  - Must match `^[A-Za-z0-9_]+$`. PascalCase is recommended.
  - Must not overlap with built-in edge kinds (https://bloodhound.specterops.io/resources/edges/overview.md).
  - A source prefix with an underscore is recommended (`Okta_ResetPassword`).
  - The `tag_` prefix is reserved and rejects the whole upload. The repo schema adds `not: pattern ^[Tt][Aa][Gg](?:_|$)`.
- **`properties`** `object|null`, optional. Same value rules as node properties. The edge schema has **no** `objectid` ban.
- Post-processed built-in edges (`AdminTo`, `AZAddOwner`, `AZRoleApprover`, `SyncedToEntraUser`, and others) are deleted when supplied directly unless post-processing generates them again. Do not emit built-in edge kinds. (DOC, same page)
- CODE: `lastseen` is set on every ingested relationship (`ingestrelationships.go`).

## 4. metadata

Source (DOC): https://bloodhound.specterops.io/opengraph/developer/metadata

- "The `metadata` object accepts only `source_kind`. Any other fields cause validation errors." The schema sets `additionalProperties: false`.
- `source_kind` `string|null`:
  - "During ingestion, BloodHound appends this value to each node's `kinds` array."
  - It registers a data source. After that, Administration → Database Management can delete that source's data.
  - "Once registered, BloodHound reuses it for subsequent uploads with the same node kinds, even if the payload omits `metadata.source_kind`."
- Once registered, `source_kind` can also be applied to a single node by putting it in that node's `kinds` (DOC: https://bloodhound.specterops.io/opengraph/schema "Data source").
- `GET /api/v2/graphs/source_kinds` lists known source kinds (DOC: https://bloodhound.specterops.io/opengraph/faq).
- The docs give no naming rules for the `source_kind` string. It becomes a node kind, so following the node-kind rules is the safe assumption (UNVERIFIED). Suggested value: `EXM` or `ExMachina`. It must not start with `tag_`.

## 5. Official JSON Schema documents (verbatim)

The docs say the CE repository holds the up-to-date schema. The current location is `packages/go/chow/payload/jsonschema/`. It moved there on 2026-10-08 (commit f449dd2, "feat: add CHOW ingest types and JSON schemas BED-7790 (#3416)").

Earlier locations:
- v7.5.0 until the move: `cmd/api/src/services/upload/jsonschema/{node,edge,metadata}.json`
- v7.4.1: `cmd/api/src/services/ingest/jsonschema/{node,edge}.json` (pre-release generic ingest)

**Pinned raw URLs (v9.10.1):**
- https://raw.githubusercontent.com/SpecterOps/BloodHound/v9.10.1/packages/go/chow/payload/jsonschema/schema.json
- https://raw.githubusercontent.com/SpecterOps/BloodHound/v9.10.1/packages/go/chow/payload/jsonschema/node.json
- https://raw.githubusercontent.com/SpecterOps/BloodHound/v9.10.1/packages/go/chow/payload/jsonschema/edge.json
- https://raw.githubusercontent.com/SpecterOps/BloodHound/v9.10.1/packages/go/chow/payload/jsonschema/metadata.json

Docs download copies (older; they lack the `tag_` checks):
- https://bloodhound.specterops.io/assets/opengraph/opengraph-node.json
- https://bloodhound.specterops.io/assets/opengraph/opengraph-edge.json

Licence: Apache-2.0 (BloodHound repo). Keep the notice when vendoring.

**Validator notes for Go:**
- BloodHound itself validates with `github.com/santhosh-tekuri/jsonschema/v6` (CODE: `packages/go/chow/payload/schema.go`, `validator.go`). It compiles each file with `compiler.AddResource(filename, doc)` and then `compiler.Compile(filename)`.
- The files declare no `$schema`, so santhosh v6 applies its default draft (2020-12). They use `$defs`, `if/then/else` and `const`.
- `schema.json` uses the relative refs `./metadata.json`, `./node.json` and `./edge.json`. To validate whole documents with it, register all four resources under URLs in the same base directory.
- `schema.json` does **not** require `graph` or `nodes`/`edges`, and it allows extra top-level keys. To mirror BloodHound, validate `metadata`, each node and each edge separately, then add the structural checks from section 1 in Go.

### 5.1 schema.json (verbatim, v9.10.1)

```json
{
  "type": "object",
  "description": "Top level object for opengraph payloads. Contains metadata and graph tags.",
  "properties": {
    "$schema": {
      "type": "string",
      "description": "JSON Schema reference"
    },
    "metadata": {
      "$ref": "./metadata.json"
    },
    "graph": {
      "type": "object",
      "properties": {
        "nodes": {
          "type": "array",
          "items": {
            "$ref": "./node.json"
          }
        },
        "edges": {
          "type": "array",
          "items": {
            "$ref": "./edge.json"
          }
        }
      },
      "additionalProperties": false
    }
  }
}
```

### 5.2 node.json (verbatim, v9.10.1)

```json
{
  "title": "Generic Ingest Node",
  "description": "A node used in a generic graph ingestion system. Each node must have a unique identifier (`id`) and at least one kind describing its role or type. Nodes may also include a `properties` object containing custom attributes.",
  "type": "object",
  "$defs": {
    "property_map": {
      "type": ["object", "null"],
      "description": "A key-value map of entity attributes. Values must not be objects. If a value is an array, it must contain only primitive types (e.g., strings, numbers, booleans) and must be homogeneous (all items must be of the same type).",
      "additionalProperties": {
        "anyOf": [
          { "type": "string" },
          { "type": "number" },
          { "type": "boolean" },
          {
            "type": "array",
            "anyOf": [
              { "items": { "type": "string" } },
              { "items": { "type": "number" } },
              { "items": { "type": "boolean" } }
            ]
          }
        ]
      },
      "not": {
        "type": "object",
        "required": ["objectid"]
      }
    }
  },
  "properties": {
    "id": {
      "type": "string"
    },
    "properties": {
      "$ref": "#/$defs/property_map"
    },
    "kinds": {
      "type": ["array"],
      "items": {
        "type": "string",
        "not": {
          "pattern": "^[Tt][Aa][Gg](?:_|$)"
        }
      },
      "minItems": 0,
      "maxItems": 3,
      "description": "An array of kind labels for the node. The first element is treated as the node's primary kind and is used to determine which icon to display in the graph UI. This primary kind is only used for visual representation and has no semantic significance for data processing."
    }
  },
  "required": ["id", "kinds"],
  "examples": [
    {
      "id": "user-1234",
      "kinds": ["Person"]
    },
    {
      "id": "device-5678",
      "properties": {
        "manufacturer": "Brandon Corp",
        "model": "4000x",
        "is_active": true,
        "rating": 43.5
      },
      "kinds": ["Device", "Asset"]
    },
    {
      "id": "location-001",
      "properties": null,
      "kinds": ["Location"]
    }
  ]
}
```

### 5.3 edge.json (verbatim, v9.10.1)

```json
{
  "title": "Generic Ingest Edge",
  "description": "Defines an edge between two nodes in a generic graph ingestion system. Each edge specifies a start and end node using either a unique identifier (id) or a name-based lookup. A kind is required to indicate the relationship type. Optional properties may include custom attributes. You may optionally constrain the start or end node to a specific kind using the kind field inside each reference.",
  "type": "object",
  "$defs": {
    "property_map": {
      "type": ["object", "null"],
      "description": "A key-value map of edge attributes. Values must not be objects. If a value is an array, it must contain only primitive types (e.g., strings, numbers, booleans) and must be homogeneous (all items must be of the same type).",
      "additionalProperties": {
        "anyOf": [
          { "type": "string" },
          { "type": "number" },
          { "type": "boolean" },
          {
            "type": "array",
            "anyOf": [
              { "items": { "type": "string" } },
              { "items": { "type": "number" } },
              { "items": { "type": "boolean" } }
            ]
          }
        ]
      }
    },
    "endpoint": {
      "type": "object",
      "properties": {
        "match_by": {
          "type": "string",
          "enum": ["id", "name", "property"],
          "default": "id",
          "description": "Whether to match the start node by its unique object ID or by a series of property matches. Note that the name value here is deprecated and will be removed in future versions. Users are advised to use the multi-property match strategy moving forward."
        },
        "property_matchers": {
          "type": "array",
          "minItems": 1,
          "items": {
            "type": "object",
            "properties": {
              "key": {
                "type": "string"
              },
              "operator": {
                "type": "string",
                "enum": ["equals"]
              },
              "value": {
                "type": ["string", "number", "boolean"]
              }
            },
            "required": ["key", "operator", "value"]
          }
        },
        "value": {
          "type": "string",
          "description": "The value used for matching — either an object ID or a name, depending on match_by."
        },
        "kind": {
          "type": "string",
          "description": "Optional kind filter; the referenced node must have this kind."
        }
      },
      "if": {
        "allOf": [
          {
            "properties": {
              "match_by": {
                "type": "string",
                "const": "property"
              }
            }
          },
          {
            "not": {
              "properties": {
                "match_by": {
                  "type": "null"
                }
              }
            }
          }
        ]
      },
      "then": {
        "required": ["property_matchers"],
        "not": {
          "required": ["value"]
        }
      },
      "else": {
        "required": ["value"],
        "not": {
          "required": ["property_matchers"]
        }
      }
    }
  },
  "properties": {
    "start": {
      "$ref": "#/$defs/endpoint"
    },
    "end": {
      "$ref": "#/$defs/endpoint"
    },
    "kind": {
      "type": "string",
      "description": "Edge kind name must contain only alphanumeric characters and underscores.",
      "pattern": "^[A-Za-z0-9_]+$",
      "not": {
        "pattern": "^[Tt][Aa][Gg](?:_|$)"
      }
    },
    "properties": {
      "$ref": "#/$defs/property_map"
    }
  },
  "required": ["start", "end", "kind"],
  "examples": [
    {
      "start": {
        "match_by": "id",
        "value": "user-1234"
      },
      "end": {
        "match_by": "id",
        "value": "server-5678"
      },
      "kind": "has_session",
      "properties": {
        "timestamp": "2025-04-16T12:00:00Z",
        "duration_minutes": 45
      }
    },
    {
      "start": {
        "match_by": "property",
        "property_matchers": [
          {
            "key": "prop_1",
            "operator": "equals",
            "value": "value"
          }
        ]
      },
      "end": {
        "match_by": "id",
        "value": "server-5678"
      },
      "kind": "has_session",
      "properties": {
        "timestamp": "2025-04-16T12:00:00Z",
        "duration_minutes": 45
      }
    },
    {
      "start": {
        "match_by": "name",
        "value": "alice",
        "kind": "User"
      },
      "end": {
        "match_by": "name",
        "value": "file-server-1",
        "kind": "Server"
      },
      "kind": "accessed_resource",
      "properties": {
        "via": "SMB",
        "sensitive": true
      }
    },
    {
      "start": {
        "value": "admin-1"
      },
      "end": {
        "value": "domain-controller-9"
      },
      "kind": "admin_to",
      "properties": {
        "reason": "elevated_permissions",
        "confirmed": false
      }
    },
    {
      "start": {
        "match_by": "name",
        "value": "Printer-007"
      },
      "end": {
        "match_by": "id",
        "value": "network-42"
      },
      "kind": "connected_to",
      "properties": null
    }
  ]
}
```

### 5.4 metadata.json (verbatim, v9.10.1)

```json
{
  "title": "Metadata",
  "description": "Optional metadata about the ingest payload",
  "type": "object",
  "properties": {
    "source_kind": {
      "type": ["string", "null"]
    }
  },
  "additionalProperties": false
}
```

### 5.5 Differences in the docs-page copies (for awareness only)

- The docs `node.json`:
  - lacks the `kinds.items.not.pattern ^[Tt][Aa][Gg](?:_|$)` check.
  - uses `property_map.not` = `{"required":["objectid"]}` without `"type":"object"`.
  - has examples that include `environmentid`/`collected`.
- The docs `edge.json` lacks the `kind.not.pattern` tag check and has a slightly different top-level `description`.
- The docs `metadata` schema differs only in whitespace.

## 6. Upload, naming, icons, hybrid linking, Cypher

### 6.1 Upload

- UI File Ingest (DOC: https://bloodhound.specterops.io/opengraph/schema):
  - accepts `.json` files or `.zip` archives;
  - a single upload may mix OpenGraph and SharpHound/AzureHound files;
  - a zip may hold several `.json` payloads;
  - nested zips are not supported, and every file in a zip must be a valid payload.
- API:
  - `POST /api/v2/file-upload/{file_upload_job_id}` uploads a file to a job (DOC: https://bloodhound.specterops.io/reference/collection-uploads/upload-file-to-job). Its `Content-Type` header is required and must be one of `application/json`, `application/zip`, `application/zip-compressed`, `application/x-zip-compressed`. `X-File-Upload-Name` is optional. Returns 202.
  - A job is created first and ended afterwards (DOC: https://bloodhound.specterops.io/reference/collection-uploads/create-file-upload-job and .../end-file-upload-job). I did not fetch the exact create/end path strings: UNVERIFIED.
- Scope note: an API upload writes only to the user's own BloodHound, not to the tenant. Still, treat it as out of scope for Session 1 and document manual upload.

### 6.2 Naming conventions

- Node kinds: `<Prefix>_<Name>`, such as `Okta_User`. No collisions with built-ins, and no `tag_` prefix. (DOC nodes)
- Edge kinds: must match `^[A-Za-z0-9_]+$`. PascalCase recommended, as `<Prefix>_<Name>` such as `Okta_ResetPassword`. No `tag_` prefix. (DOC edges)
- Structured graphs (extension definition schema, v9.0.0+): every `name` must be `<namespace>_<Name>` and "must include more than just the namespace prefix". The `tag` namespace is reserved. (DOC: https://bloodhound.specterops.io/opengraph/developer/graph-definition)
- For Ex Machina, `EXM_<Name>` (for example `EXM_IntuneRole`, `EXM_CanWipe`) satisfies all of these rules.

### 6.3 Custom icons (generic graphs)

DOC: https://bloodhound.specterops.io/opengraph/custom-icons (also at /opengraph/developer/custom-icons). API reference: https://bloodhound.specterops.io/reference/custom-node-management/create-custom-nodes

- `POST /api/v2/custom-nodes` (CE and Enterprise). Example body from the docs:

```json
{
  "custom_types": {
    "person": {
      "icon": {
        "type": "font-awesome",
        "name": "user",
        "color": "#2299FF"
      }
    },
    "device": {
      "icon": {
        "type": "font-awesome",
        "name": "desktop"
      }
    }
  }
}
```

- The keys of `custom_types` are node kind names. Batch input is supported.
- Icons: free, solid Font Awesome only. Use the name without a prefix (`house`, not `fa-house`). Colour is `#RGB` or `#RRGGBB`. An icon that cannot be resolved renders as `(?)`.
- Responses:
  - 201 returns `{"data":[{"id":int,"kindName":string,"config":{...}}]}`.
  - **409 Conflict "duplicate kind name"** means the kind already exists. Update it with `PUT` (https://bloodhound.specterops.io/reference/custom-node-management/update-custom-node; the exact path, likely `/api/v2/custom-nodes/{kind_name}`, is UNVERIFIED).
  - `GET /api/v2/custom-nodes` lists the configurations. DELETE is deprecated and returns 410 Gone.
- Best practices: ship an "Icon Definition Pack" with an upload script that uses placeholder credentials and hardcodes no secrets (https://bloodhound.specterops.io/opengraph/best-practices).
- Structured graphs put `icon`/`color` in `node_kinds` instead.

### 6.4 Linking EXM nodes to AzureHound AZUser / AZGroup / AZServicePrincipal

- **It is supported.** Edges can reference any node by `id`, including AD and AZ nodes.
  - The FAQ discusses "hybrid paths that connect OpenGraph nodes to Active Directory (AD) or Azure (AZ) nodes" (DOC: https://bloodhound.specterops.io/opengraph/faq).
  - The edges page shows an OpenGraph edge that targets an AD SID (the `MemberOfLocalGroup` example).
- **Match target:** use `match_by: "id"` with `value` = the node's `objectid`.
  - AZUser `objectid` is the Entra user object `id`. AZGroup is the group `id`. AZServicePrincipal is the service principal object `id`.
  - AZApp uses `appId`, not the application object id.
  - Source (CODE): https://github.com/SpecterOps/BloodHound/blob/v9.10.1/packages/go/ein/azure.go (`ConvertAzureUser`/`ConvertAzureServicePrincipal` set `ObjectID: data.Id`; the app node sets `ObjectID: data.AppId`).
- **Case:**
  - BloodHound ingest uppercases node `objectid` and id-matched edge endpoint values unless the feature flag `use_raw_object_id` is on (CODE: `graphify/convertors.go` `ConvertGenericNode`, `ingestnodes.go`, `ingestrelationships.go`).
  - The flag was added as false (migration `20260710120000_v9_add_use_raw_object_id_flag_bed_8954.sql`).
  - Migration `20261029152743_v9_use_raw_object_id.sql` is in v9.10.0 but not v9.9.2. It sets the flag to TRUE **only on new installations** (`AND NOT EXISTS (SELECT 1 FROM installations)`).
  - So fresh v9.10.0+ installs keep IDs as ingested (case-sensitive), and upgraded installs keep uppercasing.
  - Current AzureHound uppercases `Id` (and `AppId`, `TenantId`) in its JSON output for User, Group, ServicePrincipal and other models (CODE: https://github.com/SpecterOps/AzureHound/blob/main/models/user.go `MarshalJSON`; commit "Normalize additional identifier casing BED-9100 (#204)", 2026-08-07).
  - ⇒ **Emit AZ references as uppercase GUIDs.** That matches in legacy mode (both sides uppercased) and in raw mode with current AzureHound.
  - Remaining risk: an AzureHound build from before Aug 2026 feeding a fresh v9.10+ install would store lowercase IDs. That is UNVERIFIED in practice.
  - The flag is not mentioned in the release notes I checked (2026-10-26 and 2026-11-16), so this is CODE-only knowledge.
  - Also emit EXM node IDs in one consistent case, ideally uppercase GUIDs, so behaviour is identical in both modes.
- **Source-kind pitfall** (DOC, FAQ "Why do AD/AZ nodes disappear after I delete OpenGraph data?"):
  - `metadata.source_kind` "applies the `source_kind` to all nodes in the payload—whether you define or reference them". Deleting that source then also deletes the referenced AD/AZ nodes.
  - Official workaround (quoted):
    - "First payload (isolated subgraph): Upload only your OpenGraph nodes and edges and set `source_kind` in `metadata`. Ensure that every node has at least one edge within this payload (for example, connect nodes to each other or to a root node and add a containment edge, such as `(:OGRoot)-[:OGContains]->(:YourNode)`). Do not link to AD/AZ objects in this payload."
    - "Second payload (linking AD/AZ nodes): Link the isolated subgraph's nodes to the AD/AZ nodes that connect your subgraph to existing AD/AZ entities." "Do **not** define `source_kind` in the second payload."
  - ⇒ Exporter design: emit `exm-graph.json` (with `source_kind`) and `exm-links-az.json` (no `metadata`). Optionally zip both.
- **Missing targets:** if an id-matched edge references a node that does not exist (for example, AzureHound data not ingested yet), CODE suggests the relationship upsert creates a stub node with only `objectid`, `lastseen` and the merged kinds. LAB (V-027, BloodHound CE v9.10.1, 2026-12-01): confirmed. Each missing target becomes a stub with no kinds and no source kind. A later AzureHound upload merges into the stub by object ID. Deleting the `ExMachina` source leaves stubs; "Sourceless data" (`deleteSourceKinds: [0]`) removes them. Recommendation stands: upload AzureHound data first.

### 6.5 Cypher examples (DOC)

Minimal test after ingesting the docs example (https://bloodhound.specterops.io/opengraph/schema):

```cypher
match p=()-[:Knows]-()
return p
```

Shortest paths (https://bloodhound.specterops.io/analyze-data/explore/cypher-supported):

```cypher
MATCH p = shortestPath((u:User)-[*1..]->(:Domain))
WHERE u.objectid = 'UUID-1234-567890'
RETURN p, length(p)
```

```cypher
MATCH p = allShortestPaths((u:User)-[*1..]->(:Domain))
WHERE u.objectid = 'UUID-1234-567890'
RETURN p
```

From https://bloodhound.specterops.io/analyze-data/explore/cypher-search:

```cypher
MATCH p=shortestPath((n:User)-[*1..]->(m:Group))
WHERE m.name = "DOMAIN ADMINS@INTERNAL.LOCAL"
RETURN p
```

Rules from these pages (DOC):
- "Bind shortest paths with `MATCH p = shortestPath(...)`". Expression forms such as `RETURN length(shortestPath(...))` are unsupported.
- PostgreSQL does not support generic undirected shortest-path searches, or shortest-path minimum bounds greater than 1.
- Unbounded searches are subject to execution budgets. Use explicit bounds such as `*1..3`.
- String matching is case-sensitive.
- Multiple labels: `MATCH (n:Okta_User|Okta_Group)`. Multiple relationship types: `[:A|B*1..2]` (Okta queries page: https://bloodhound.specterops.io/opengraph/extensions/okta/queries).

Illustrative EXM query in the docs' syntax. It does not come from the docs, and the kinds are ours:

```cypher
MATCH p = allShortestPaths((u:AZUser)-[:EXM_MemberOf|EXM_HasIntuneRole|EXM_CanWipe*1..4]->(d:EXM_DeviceScope))
RETURN p
LIMIT 1000
```

Generic graphs and traversal:
- DOC FAQ: "Pathfinding, findings, and analysis require traversable relationship kinds defined in an extension definition schema. Generic graph data does not define traversability and is treated as non-traversable." "All forms of OpenGraph data support Cypher querying in general."
- UNVERIFIED: whether Cypher `shortestPath` with unspecified relationship types (`[*1..]`) traverses generic edges on PostgreSQL. Name the EXM edge kinds explicitly in queries.

## 7. Minimum version

- OpenGraph was introduced in **BloodHound v8.0.0** (CE and Enterprise), released 2025-07-29. Sources:
  - DOC: https://bloodhound.specterops.io/opengraph/overview ("When OpenGraph was introduced in BloodHound v8.0.0 ...")
  - DOC: https://bloodhound.specterops.io/resources/release-notes/v8-0-0
  - Blog, as reported by SpecterOps on 2025-07-29: https://specterops.io/blog/2025/07/29/bloodhound-community-edition-v8-launches-with-opengraph/ and https://specterops.io/blog/2025/07/29/bloodhound-v8-usability-extensibility-and-opengraph/
- Full support needs "BloodHound Community v8.0.0+ (requires changing to a PostgreSQL database)". To switch, set `"graph_driver": "pg"` in `bloodhound.config.json` and re-ingest. (DOC: /opengraph/schema, /opengraph/faq)
- Structured graphs (extension definition schemas, pathfinding) arrived in **v9.0.0** (DOC: /opengraph/overview).
- Features added later; their first release versions are UNVERIFIED:
  - `match_by: "property"` (arbitrary endpoint matching): commit fc0c79c, 2026-03-09, "Support Arbitrary Endpoint Matching for Edge Ingest - BED-7451 (#2422)". **Use `match_by: "id"` only**, for broad compatibility.
  - Optional or `null` `properties` on nodes and edges: commit 37445ab, 2026-03-10 (BED-7451). On older v8.x, always emit a `properties` object.
  - The `tag_` prefix ban in the schema is present in v9.10.1. It does not affect `EXM_`.
- **Recommended stated minimum for Ex Machina: BloodHound CE v8.0.0+ on PostgreSQL**, with v9.10.x as the test target. Always emit `properties` as an object and use only `match_by: "id"`, so payloads also work on early v8.

## 8. Minimal valid example payload (verbatim from docs)

Source: https://bloodhound.specterops.io/opengraph/schema. The download at https://bloodhound.specterops.io/assets/opengraph/opengraph-minimal.json also has an extra `"property": "a"`/`"b"` key on each node.

```json
{
  "graph": {
    "nodes": [
      {
        "id": "123",
        "kinds": ["Person"],
        "properties": {
          "displayname": "bob",
          "name": "BOB"
        }
      },
      {
        "id": "234",
        "kinds": ["Person"],
        "properties": {
          "displayname": "alice",
          "name": "ALICE"
        }
      }
    ],
    "edges": [
      {
        "kind": "Knows",
        "start": {
          "value": "123",
          "match_by": "id"
        },
        "end": {
          "value": "234",
          "match_by": "id"
        }
      }
    ]
  }
}
```

## 9. Other sources consulted

- Best practices: https://bloodhound.specterops.io/opengraph/best-practices. A submission should include a collector and docs. Optional extras: API upload, a Cypher "starter pack" in Custom Query JSON format, Privilege Zone rules, an icon pack, and an Arrows.app diagram.
- Graph definition (structured graphs): https://bloodhound.specterops.io/opengraph/developer/graph-definition
- Docs indexes: https://bloodhound.specterops.io/llms.txt, https://bloodhound.specterops.io/_llms/blood-hound/open-graph.txt, https://bloodhound.specterops.io/_llms/api-reference.txt
- BloodHound code, all at tag v9.10.1 / main 90cd8fe:
  - `packages/go/chow/payload/{schema.go,validator.go}`
  - `cmd/api/src/services/graphify/{ingest.go,convertors.go,ingestnodes.go,ingestrelationships.go,endpoint/*.go}`
  - `cmd/api/src/model/appcfg/flag.go`
  - the migrations listed in section 6.4
