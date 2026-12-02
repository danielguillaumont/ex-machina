# Ex Machina — Build Plan

> **When your defense turns on you.**
> Ex Machina shows who can turn your device-management plane into a weapon and whether the
> second approval can be forged. Later Sessions add how fast you can take it back and how fast you can rebuild.

This plan has two layers:

1. **Session 1 (v1.0), in full detail.** This is what we build now: read-only, with no lab writes.
2. **Sessions 2 to 5, as an outline.** Each one gets its own detailed plan when the previous Session ships.

Background docs (the source of truth for intent):
- Flagship design: https://claude.ai/artifact/FYGvuQz3qgE58XZ3njwNLa
- Market research & final evolution: https://claude.ai/artifact/3ax9JhwtkehVdE85Gpwz7U

---

## 0. Product summary

| | |
|---|---|
| **Problem** | One compromised identity with Intune power can wipe, script or deploy to every device. The reported March 2026 Stryker attack is the reference case. Multi Admin Approval (MAA) is the native brake, but it trusts the approver group, and an attacker who can supply the second approver holds both keys. |
| **Session 1 answer** | `exmachina stryker-test` is a single read-only command. It prints a ranked **doomsday list**: every principal that can destroy devices, how many, by which path, and every way the MAA second key can be forged. |
| **Users** | Intune and Entra admins, detection engineers, purple teams, auditors |
| **Positioning** | Extends BloodHound (OpenGraph export) and verifies native controls. It doesn't replace Maester, IntuneAccess or MAA. |
| **Stack** | Go (core and CLI), SQLite snapshots, Go `html/template` reports, TypeScript + React + D3 site, GitHub Actions |

### The five Sessions (versions)

| Version | Session | Theme | Headline module(s) | Showcase |
|---|---|---|---|---|
| **v1.0** | Session 1 | **Know** | Reach (Blast Radius Engine), Four Eyes (approval-defeat analysis) | One command prints your doomsday list and forged-key paths |
| v2.0 | Session 2 | Trap | Hedwig canaries, Watch detections, Caleb approver analytics, Range v1 | Live demo: a forged approval trips a canary |
| v3.0 | Session 3 | Stop | Wuxi pre-armed brakes, Latency Lab, Replay | Research post: "How fast can you stop a wipe?" |
| v4.0 | Session 4 | Recover | Phoenix: snapshots, drift, rebuild drills | Wipe, then rebuild against the clock |
| v5.0 | Session 5 | Beyond Intune | SCCM, Jamf and Kandji collectors, MCP server, posture over time | One graph across every console that can wipe a fleet |

---

## 1. Session 1 (v1.0): Know

### 1.1 Goals

1. **Reach:** for every principal (user, group, service principal, managed identity, AI or agent identity), compute the **destructive capabilities** it holds or can obtain. Count the devices each one reaches, and split them into corporate and personal.
2. **Four Eyes:** model MAA as an attack surface. Report per-action coverage and every **second-key forgery path**.
3. **Outputs that travel:** terminal summary, JSON, Markdown, a self-contained HTML report, SARIF, and a BloodHound **OpenGraph** export.
4. **Proof:** the synthetic BlueBook tenants have answer keys, and CI fails if any planted path is missed or any false path is reported.
5. **Distribution:** a GitHub Action, a release binary, and a project site with an interactive BlueBook explorer.

### 1.2 Non-goals for Session 1

- No writes to any tenant, ever. There are no probes, canaries or kill moves; those are Sessions 2 and 3.
- No live log streaming (Session 2).
- No generic Intune hardening checks; Maester and TrustedSec already cover them.
- No platforms beyond Entra and Intune (Session 5). Defender Live Response and Azure Arc are **modelled as capabilities** only if collection is cheap. Otherwise they are listed as known gaps.

### 1.3 Safety: read-only by construction

- The HTTP layer (`internal/graphhttp`) has an **allowlist**. It permits `GET`, and `POST` only to `/$batch` with every inner request a `GET`. Any other method or path returns an error before anything goes on the wire. Unit tests prove it.
- **Token self-audit:** on startup, decode the token (`scp` and `roles` claims). Warn loudly when Ex Machina's own identity holds any write permission, and record it as finding `EXM-R-008`. The tool audits itself.
- No secrets on disk. Auth uses device code, Azure CLI, or certificate-based client credentials (no client secrets in the docs).
- Snapshots contain tenant data. They are written with `0600` permissions, and every snapshot file name ends in `.exm.db`. `.gitignore` blocks `*.exm.db`.

### 1.4 Architecture

```
               +------------------+
  Graph API -->|  collect         |--> snapshot.exm.db (SQLite, raw + normalized)
  (read-only)  +------------------+
                        |
                        v
               +------------------+     +-------------------+
               |  model (graph)   |---->|  reach engine     |--> capabilities, paths, counts
               +------------------+     +-------------------+
                        |                         |
                        v                         v
               +------------------+     +-------------------+
               |  four eyes       |---->|  findings + score |
               +------------------+     +-------------------+
                                                  |
             +---------+----------+---------+-----+------+-----------+
             v         v          v         v            v           v
          terminal    JSON    Markdown    HTML        SARIF     OpenGraph
```

### 1.5 Repo layout

```
ex-machina/
  cmd/exmachina/               main + cobra commands
  internal/auth/               azidentity credential chain, token claim decoding
  internal/graphhttp/          read-only HTTP client, paging, retry/backoff, $batch, record/replay
  internal/collect/            one collector per source (entra, pim, apps, groups, intune, devices, maa)
  internal/store/              SQLite schema, migrations, snapshot read/write
  internal/model/              typed graph: nodes, edges, kinds
  internal/catalog/            loads catalogs/*.yaml (permissions -> capabilities)
  internal/reach/              capability derivation, path search, device counting
  internal/foureyes/           MAA coverage + approval-defeat analysis
  internal/findings/           finding types, IDs, severity scoring
  internal/report/             terminal, json, markdown, html, sarif
  internal/opengraph/          BloodHound OpenGraph export
  catalogs/
    entra_roles.yaml           Entra role -> capabilities / grant powers
    graph_app_permissions.yaml Graph app permission -> capabilities / grant powers
    intune_actions.yaml        Intune resourceActions -> capabilities
    maa_profile_types.yaml     MAA policy types -> protected capability
  fixtures/
    bluebook-small/            recorded-style Graph JSON + answer-key.yaml
    bluebook-scoped/
    bluebook-forged-key/
    bluebook-agents/
  site/                        Vite + React + TS + D3 (GitHub Pages)
  docs/
    threat-model.md
    methodology.md             how capabilities and paths are derived
    findings/                  one page per finding ID
    adr/                       architecture decision records
  action.yml                   GitHub Action
  .github/workflows/           ci.yml, release.yml, pages.yml
  BUILD_PLAN.md  CLAUDE.md  README.md  SECURITY.md  CHANGELOG.md  LICENSE (MIT)
```

### 1.6 Data collection (read-only Graph)

Everything is collected into the snapshot first and analyzed offline. Collectors must page fully (`@odata.nextLink`), honour `Retry-After`, and use `$batch` where it helps.

> **Verify every endpoint and field against current Microsoft Graph docs before coding it.** Mark anything unverified with `// TODO(verify):`. Intune RBAC, scope tags and MAA live mostly in the **beta** endpoint, so pin and document which version each collector uses.

| Collector | Source (Graph) | What we need |
|---|---|---|
| `users` | `/users` | id, UPN, displayName, accountEnabled, userType, onPremisesSyncEnabled |
| `groups` | `/groups`, `/groups/{id}/transitiveMembers`, `/groups/{id}/owners` | membership (transitive), owners, `isAssignableToRole`, dynamic membership rule |
| `entra_roles` | `/roleManagement/directory/roleDefinitions`, `roleAssignments`, `roleEligibilitySchedules` (PIM) | active vs eligible assignments, directory scope |
| `apps` | `/applications`, `/servicePrincipals`, owners of both, `/servicePrincipals/{id}/appRoleAssignments` | app-only Graph permissions, owners (owner = can add a credential = can become the app), credentials metadata (not values) |
| `oauth_grants` | `/oauth2PermissionGrants` | delegated grants (informational in Session 1) |
| `intune_rbac` | `/deviceManagement/roleDefinitions`, `/deviceManagement/roleAssignments` (beta for scope tags / scope members) | allowed resource actions, members, scope groups, scope tags |
| `scope_tags` | `/deviceManagement/roleScopeTags` (beta) | tag id/name, assignments |
| `devices` | `/deviceManagement/managedDevices` (select minimal fields) | id, OS, `managedDeviceOwnerType` (company/personal), `roleScopeTagIds`, enrollment type, Entra device id |
| `device_groups` | device group membership for scope-group resolution | which devices sit in which groups |
| `maa` | MAA access policies + approver groups (beta; Maester's `Test-MtOperationApprovalPolicies` is a reference for the endpoint) | policy type, protected resources, approver group(s), exclusions |
| `auth_methods` *(optional)* | `/reports/authenticationMethods/userRegistrationDetails` | phishing-resistant MFA for approvers (needs AuditLog.Read.All; skip gracefully) |

**Minimum read permissions:** document the exact list in `docs/permissions.md`. Prefer the narrowest set. For example `Directory.Read.All`, `RoleManagement.Read.Directory`, `Application.Read.All`, `DeviceManagementRBAC.Read.All`, `DeviceManagementManagedDevices.Read.All`, `DeviceManagementConfiguration.Read.All`, and optionally `AuditLog.Read.All`. Verify each one is needed.

**Scale:** the device collector must handle 100k+ devices. Stream to SQLite with `$select` and no per-device calls. Resolve scope groups by group membership, not by looking up each device.

### 1.7 Graph model

**Node kinds:** `User`, `Group`, `ServicePrincipal`, `Application`, `ManagedIdentity`, `AgentIdentity` (experimental, see 1.8), `EntraRole`, `IntuneRole`, `ScopeTag`, `DeviceSet`, `MAAPolicy`, `ApproverGroup`, `Tenant`.

**Edge kinds:**

| Edge | Meaning |
|---|---|
| `MemberOf` | transitive group membership |
| `OwnerOf` | owns group / app / service principal |
| `HasEntraRole` / `EligibleForEntraRole` | active vs PIM-eligible |
| `HasIntuneRole` | Intune role assignment (with scope groups + scope tags as edge properties) |
| `HasAppPermission` | app-only Graph permission |
| `CanBecome` | derived: owner can add a credential to the app, or hold its identity |
| `CanGrant` | derived: can give a capability to itself or others (RBAC write, role management, app role assignment) |
| `CanAddMember` | derived: can change membership of a group (owner, Groups Administrator, User Administrator for non-role-assignable groups, `GroupMember.ReadWrite.All`) |
| `CanWipe`, `CanRetire`, `CanDelete`, `CanRunScript`, `CanDeployApp`, `CanChangeRBAC` | derived destructive capabilities, with property `devices` (count) and `personal` (count) |
| `ProtectedBy` | capability edge is covered by an MAA policy |
| `CanApprove` | member of an approver group |

### 1.8 Catalogs (data, not code)

Capabilities come from YAML catalogs so they can be reviewed, cited and extended without code changes. Every entry needs a `source:` URL and a `verified:` date.

```yaml
# catalogs/graph_app_permissions.yaml (shape example — verify names and meanings)
- permission: DeviceManagementManagedDevices.PrivilegedOperations.All
  grants_capabilities: [wipe, retire]
  scope: tenant
  source: https://learn.microsoft.com/graph/permissions-reference
  verified: null   # fill in when checked
- permission: DeviceManagementRBAC.ReadWrite.All
  grants_powers: [grant_intune_role]
  source: ...
```

- **Graph app permissions:** resolve permission **IDs to names at runtime** from the Microsoft Graph service principal's `appRoles`. Never hard-code GUIDs.
- **Intune role definitions:** map `allowedResourceActions` to capabilities. Build the mapping by reading the built-in role definitions from a real or recorded tenant, and store the mapping with sources.
- **Entra roles:** at minimum Global Administrator, Intune Administrator, Privileged Role Administrator, Privileged Authentication Administrator, Application Administrator, Cloud Application Administrator, Groups Administrator and User Administrator. Record each one's capabilities and grant powers, with sources.
- **AgentIdentity (experimental):** classify service principals as agent-like from documented signals only (for example, a documented Entra Agent ID object type, if exposed). Optionally add a user-supplied allowlist file `agents.yaml`. Never guess from names alone without labelling the result `heuristic`.

### 1.9 Reach engine

1. **Derive capability edges.** Combine Entra roles, Intune roles (with scope groups ∩ scope tags), and app permissions into `Can*` edges carrying device counts.
2. **Device counting.** For an Intune role assignment, reachable devices = devices in the assignment's scope groups (transitive) ∩ devices whose `roleScopeTagIds` match the assignment's scope tags. Use the documented semantics, and write the exact rule in `docs/methodology.md` with sources. Tenant-wide roles (Global Admin, Intune Admin, app-only PrivilegedOperations) reach all devices.
3. **Path search.** Run a bounded BFS from every principal over `MemberOf`, `OwnerOf`/`CanBecome`, `EligibleFor*`, `CanGrant` and `CanAddMember` edges to any `Can*` capability. The default max depth is 4. Keep the **shortest path per (principal, capability)**, plus up to 3 alternatives.
4. **Path annotations:** `steps`, `requiresPIMActivation`, `requiresHumanSignIn` (false for app-only), `standing` (true if no PIM), `protectedBy` (MAA policy ids, or none).
5. **Personal devices:** every count is split into `company` and `personal`. Personal devices in a destructive blast radius are reported as a separate risk (`EXM-R-004`).

**Scoring.** The score is deterministic and documented, with no ML. It ranges 0 to 100:

```
score = 100 * clamp(
          0.45 * log10(1 + devices) / log10(1 + fleet)        # blast share
        + 0.15 * (personal > 0 ? 1 : 0)                       # privacy/legal
        + 0.15 * (protectedBy == none ? 1 : 0)                # no brake
        + 0.10 * (standing ? 1 : 0)                           # no PIM
        + 0.10 * (requiresHumanSignIn ? 0 : 1)                # app-only
        + 0.05 * (1 / steps)                                  # closeness
        , 0, 1)
```

Weights live in `catalogs/scoring.yaml` and are explained in `docs/methodology.md`.

### 1.10 Four Eyes: approval-defeat analysis

Coverage first, then defeat paths. Each check gets a stable ID, a docs page, a test fixture and a severity.

**Coverage**

| ID | Check |
|---|---|
| EXM-F-001 | No MAA policy covers device wipe / retire / delete |
| EXM-F-002 | No MAA policy covers scripts |
| EXM-F-003 | No MAA policy covers apps |
| EXM-F-004 | No MAA policy covers Intune RBAC role changes |
| EXM-F-005 | No MAA policy protects MAA policy changes themselves |
| EXM-F-006 | MAA policy has exclusions (list each excluded object and what it bypasses) |

**Second-key forgery paths**

| ID | Check |
|---|---|
| EXM-F-010 | A principal outside the approver group can **add members** to it: group owner, Groups Admin or User Admin (when the group is not role-assignable), or an app with `GroupMember.ReadWrite.All` / `Group.ReadWrite.All` |
| EXM-F-011 | Approver group is **not role-assignable** (`isAssignableToRole = false`), so a wider set of roles can change its membership |
| EXM-F-012 | A principal can **create a new account and make it an approver** (for example Global Admin or User Administrator plus a membership path). This is the "attacker brings their own second key" path |
| EXM-F-013 | A principal is **PIM-eligible** for a role that grants approver membership or MAA policy management |
| EXM-F-014 | Approvers **without phishing-resistant MFA** registered (when `auth_methods` is available) |
| EXM-F-015 | Approver group has **fewer than 2 enabled human members** (operational and safety risk) |
| EXM-F-016 | A **destructive principal and its forgery path both exist**: the combined finding "this identity can wipe N devices and can also supply its own approval" (top of the report) |

Mark each check's docs page with `status: modelled`. Session 2's lab probes will upgrade them to `status: proven` or `status: disproven` with evidence. Never claim proven in Session 1.

### 1.11 Reach findings

| ID | Finding |
|---|---|
| EXM-R-001 | Principal can wipe / retire / delete ≥ threshold % of fleet with no MAA protection |
| EXM-R-002 | App-only identity holds a destructive capability (no human sign-in needed) |
| EXM-R-003 | Two-hop escalation: principal can grant itself a destructive capability (RBAC write, role management, app ownership) |
| EXM-R-004 | Personal devices fall inside a destructive blast radius |
| EXM-R-005 | Standing (non-PIM) Global Admin / Intune Admin assignments |
| EXM-R-006 | Intune role assignment scoped to all devices or all users |
| EXM-R-007 | Agent-like identity holds a destructive capability (experimental, labelled) |
| EXM-R-008 | Ex Machina's own token holds write permissions |

### 1.12 CLI

```
exmachina auth check                       # who am I, which permissions, warn on write perms
exmachina collect --out tenant.exm.db      # read-only collection
exmachina analyze tenant.exm.db            # build graph, run reach + four eyes, store findings
exmachina report tenant.exm.db --format terminal|json|md|html|sarif [--out path]
exmachina export opengraph tenant.exm.db --out exmachina.opengraph.json
exmachina diff old.exm.db new.exm.db       # blast radius and findings delta
exmachina stryker-test                     # collect + analyze + terminal + html, one shot
exmachina fixtures verify [name|--all]     # run BlueBook answer keys
exmachina version
```

Global flags: `--tenant`, `--auth devicecode|azcli|cert|github-oidc`, `--threshold`, `--no-color`, `--log-level`. Beta endpoints are always used where Intune needs them; every report lists the Graph API version of each collector (owner decision, 2026-12-01: `--beta-ok` removed).

Exit codes: `0` no findings at or above `--fail-on` severity, `1` findings at or above it, `2` usage or auth error, `3` partial collection (some collectors failed; the report says which).

### 1.13 Outputs

- **Terminal:** a doomsday list (top 10 by score) and a forged-key summary, printed in colour. It ends with "Read-only. No changes were made to your tenant."
- **HTML:** one self-contained file (no CDN), embedded with `go:embed`. It has a doomsday table, per-principal path cards, a Four Eyes coverage matrix, personal-device exposure, a methodology link and a snapshot hash.
- **JSON:** a stable, versioned schema (`schemas/report.v1.json`) validated in CI.
- **SARIF 2.1.0:** so findings appear in GitHub code scanning when run from the Action.
- **OpenGraph:** custom node and edge kinds (prefix `EXM_`) for BloodHound CE. **Check the current OpenGraph schema docs** and validate the output against it in CI. Include a `docs/bloodhound.md` with sample Cypher queries, for example "shortest path from any user to EXM_CanWipe with devices > 1000".

### 1.14 BlueBook fixtures (answer keys)

Synthetic tenants named after Nathan's company in the film. Each one is a folder of Graph-shaped JSON plus `answer-key.yaml`.

| Fixture | What is planted |
|---|---|
| `bluebook-small` | about 50 users, 300 devices, standing Intune Admin, help-desk custom role with wipe, owner of an app holding PrivilegedOperations, 20 personal devices |
| `bluebook-scoped` | scope tags and scope groups that make counts non-trivial (an overlapping tag/group intersection, an empty intersection, and an all-devices assignment) |
| `bluebook-forged-key` | MAA on wipe/scripts/apps, but the approver group is not role-assignable and has an owner outside it. Also a Groups Admin, a PIM-eligible User Admin, and an exclusion on one app |
| `bluebook-agents` | an MCP-style automation service principal with Intune write permissions; one agent-like identity (labelled) |

```yaml
# answer-key.yaml (shape)
must_find:
  - id: EXM-R-001
    principal: helpdesk-l2@bluebook.test
    capability: wipe
    devices: 212
    personal: 14
  - id: EXM-F-016
    principal: sp-autopatch
must_not_find:
  - id: EXM-R-001
    principal: kiosk-operator@bluebook.test   # scoped to an empty intersection
```

CI runs `exmachina fixtures verify --all` and fails on any miss, any false positive, or any count mismatch.

**Recorded-mode tests:** `internal/graphhttp` supports `--replay fixtures/<name>` so that collectors run end to end against fixture JSON with no network.

### 1.15 Site (GitHub Pages)

- **Hero:** "When your defense turns on you." plus the one-line positioning and a `stryker-test` terminal recording (asciinema or SVG).
- **BlueBook explorer:** a D3 force graph from the `bluebook-forged-key` report JSON. Click a principal to highlight its path and blast radius, and toggle Four Eyes forgery paths.
- **Four Eyes matrix:** coverage and forgery paths, explained.
- **Methodology, threat model, permissions and BloodHound guide.**
- **Roadmap:** Sessions 1 to 5, with Session 1 marked shipped.
- The site reads the JSON report produced by CI, so the demo always matches the code.

### 1.16 GitHub Action

`action.yml` (composite): downloads the release binary, authenticates with OIDC workload identity federation to Entra (no secrets), runs `exmachina stryker-test --format sarif`, and uploads SARIF and HTML as artifacts. Document a scheduled weekly run with `exmachina diff` against the previous snapshot artifact.

### 1.17 Milestones

Each milestone is one branch and one PR. Don't start the next milestone until the gate is green.

| Milestone | Scope | Gate |
|---|---|---|
| **M0 Scaffold** | Go module, cobra CLI skeleton, lint, CI, LICENSE, SECURITY.md, threat model draft, ADR-001 (Go + SQLite + catalogs) | `go build`, `go test`, `golangci-lint` green in CI |
| **M1 Read-only HTTP** | `graphhttp` with allowlist, paging, retry, `$batch`, record/replay; `auth` with token claim decoding | Tests prove that non-GET calls are refused; replay works offline |
| **M2 Fixtures + model** | `bluebook-small` JSON + answer key; `store` schema; `model` node and edge kinds | Fixture loads into a snapshot; model unit tests |
| **M3 Collectors** | All collectors in 1.6 against replay fixtures; `docs/permissions.md` | `collect --replay` produces an identical snapshot hash twice |
| **M4 Catalogs + Reach** | Catalogs with sources; capability derivation; device counting; path search; scoring; EXM-R-001..008 | `bluebook-small` and `bluebook-scoped` answer keys pass |
| **M5 Four Eyes** | MAA coverage + EXM-F-001..016 | `bluebook-forged-key` answer key passes |
| **M6 Reports** | terminal, JSON (+ schema), Markdown, HTML, SARIF | Golden-file tests; HTML opens offline; SARIF validates |
| **M7 OpenGraph + diff** | OpenGraph export + BloodHound guide; `diff` | Export validates against the schema; diff golden tests |
| **M8 Agents fixture** | `bluebook-agents`, EXM-R-007 labelled experimental | Answer key passes |
| **M9 Action + release** | `action.yml`, goreleaser, signed checksums, SBOM | Release dry-run produces binaries for Linux, macOS and Windows |
| **M10 Site** | React + D3 site, BlueBook explorer, docs pages | Site builds in CI and a preview is uploaded as an artifact; Lighthouse accessibility ≥ 90 (gate changed by the repo owner, 2026-12-01: Pages deploy moved to the v1.0 checklist) |
| **M11 Real-tenant run** | Run against a lab tenant (an M365 Business Premium or E5 trial); fix gaps; record sanitized fixtures from it | Findings match a hand-checked list for the lab tenant (checklist: `docs/m11-lab-run.md`) |
| **v1.0 Release** | CHANGELOG, README polish, demo recording, write-up draft "Who can wipe your fleet, and can they forge the second key?"; every item in [`docs/release-checklist.md`](docs/release-checklist.md) | A stranger can run `stryker-test` from the README alone |

### 1.18 Definition of done (every PR)

- Tests added or updated, `go test ./...` green, race detector clean for concurrent code.
- No network in unit tests (replay only).
- New Graph fields are cited in code comments or catalogs, with `TODO(verify)` where unverified.
- Docs updated: the methodology for any logic change, and a findings page for any new ID.
- CHANGELOG entry under `Unreleased`.

---

## 2. Session 2 (v2.0): Trap

> **Status: proposed. It needs Daniel's review before any write path is built.**
> Drafted 2026-12-02. The offline parts (Watch rules and engine, Caleb
> analytics, Hedwig's read-only watcher and agent parsing) can be built
> first, because they never touch a tenant. Everything that writes waits
> for ADR-019, ADR-020 and ADR-021 to be accepted.

### 2.1 Goals

1. **Trap:** plant canaries that no legitimate admin touches, so that any action on them is a signal. The canaries are a device, a group, a service principal and a PIM-eligible admin. Session 1 shows who *could* wipe; Session 2 shows when someone *starts to*.
2. **Watch:** detection rules over Intune audit, Entra audit, sign-in and Graph activity logs. They are staged along the kill chain, from precursor (an approver added, a secret added to a privileged app) to impact (a wipe issued). Every rule ships with the lab replay that fires it and a benign replay that keeps it quiet.
3. **Caleb:** approver analytics. How fast approvers approve, how often they decline, how good the justifications are, and whether they approve off-hours. Plus a drill: a convincing fake request in the lab.
4. **Four Eyes proven:** lab probes upgrade EXM-F checks from `modelled` to `proven` or `disproven`, with evidence attached.
5. **Showcase:** a forged approval trips a canary, and the alert shows the actor's remaining blast radius from the latest snapshot.

### 2.2 Non-goals

- No writes to any tenant that is not listed in a valid `scope.yaml` (ADR-020), and no writes outside the lab binary (ADR-019).
- No automatic response. Stopping an attack (pre-armed brakes, kill moves) is Session 3. Session 2 alerts only.
- No new collection platforms (Session 5).
- No heuristics on by default. The agent heuristic (2.10) is opt-in and labelled.

### 2.3 Safety: the write boundary

Session 1's guarantee stays as it is: the `exmachina` binary cannot write. Session 2 adds writes only under all of these conditions:

| Control | Where | ADR |
|---|---|---|
| Writes live in a separate binary, `exmachina-lab`. The write client sits in a package only that binary can import, and CI proves `exmachina` does not link it. | `cmd/exmachina-lab/internal/...` | ADR-019 |
| Every write names a target listed in `scope.yaml`: tenant ID, canary object IDs, allowed actions, an expiry date. The token's tenant must match. A request to any other object is refused before it is sent. | write transport | ADR-020 |
| A dry run is the default. Writing needs `--execute`, plus typing the tenant's ID when the run is interactive. | CLI | ADR-021 |
| A lab-size guard: the tenant must have no more managed devices than `scope.yaml` allows (default 25). A tenant that looks like production is refused. | before the first write | ADR-021 |
| Rate limits: one destructive action per run by default, and every write is logged before it is sent. | write transport | ADR-021 |
| An append-only ledger (JSON lines, hash-chained) of every write attempt and its result. | `--ledger` | ADR-021 |
| A `STOP` file next to `scope.yaml` halts every write. | write transport | ADR-021 |

Each ADR ends with review notes from 2026-12-02. They propose stricter rules: no automatic retry of writes, scope checks on request bodies, per-token tenant checks, and a mandatory ledger. Those notes are not accepted yet.

The read-only allowlist tests in `internal/graphhttp` stay. A new test proves
the lab transport refuses out-of-scope writes, as rule 1 requires for any
change near the allowlist.

### 2.4 Architecture and layout

```
cmd/exmachina/                 unchanged: read-only CLI (Session 1 + offline Session 2 commands)
cmd/exmachina-lab/             lab binary: canary setup, probes, drills (writes)
cmd/exmachina-lab/internal/write   the only write client; importable only by exmachina-lab
internal/scope                 scope.yaml loader and checks (read-only; shared)
internal/watch                 detection rule format, engine, KQL and Sigma export
internal/caleb                 approver analytics over approval records
internal/hedwig                canary watcher (reads pending device actions) and agent event parsing
fixtures/watch-*/              synthetic log streams + expected alerts
fixtures/caleb-*/              synthetic approval histories + answer keys
fixtures/hedwig-*/             replayed Graph pages of pending device actions + agent event logs
```

All offline modules read synthetic data first. They follow the same
"fixtures first, answer keys in CI" rule as Session 1.

### 2.5 Range v1 (lab)

- A lab tenant with Intune trial licences, a handful of canary devices (Windows VMs, enrolled), and the BlueBook roles and groups recreated with real objects.
- Bootstrap with Bicep for Azure VMs, or local Hyper-V. A script records the object IDs into `scope.yaml`.
- The lab is torn down and rebuilt from the script. Nothing in it is precious.
- TODO(verify): Intune trial licensing terms and enrollment limits for a lab tenant (V2-001).

### 2.6 Hedwig: canaries

| Canary | What trips it | How it is read |
|---|---|---|
| Canary device | A wipe, retire or delete issued against it | The cloud watcher polls the device's pending and completed remote actions (read-only). The on-device agent sees the action arrive. |
| Canary group | Membership change; a script, app or policy assigned to it | Entra and Intune audit logs (Watch) |
| Honey service principal | A credential added; any sign-in | Entra audit and service principal sign-in logs (Watch) |
| Decoy PIM-eligible admin | An activation request | Entra audit log (Watch) |
| Heartbeat | Silence: the agent or watcher stops reporting | The watcher alarms when the last heartbeat is older than its interval |

- **Cloud watcher (read-only).** It uses the Session 1 Graph client, so it can only `GET`, and reads the canary devices' action state from `managedDevice.deviceActionResults`. That property is documented on v1.0 and beta, with `actionName`, `actionState`, `startDateTime` and `lastUpdatedDateTime` (Microsoft Learn, read 2026-12-02). TODO(verify): the values of `actionName`, which are not documented, whether `$select` works on it, and how soon an issued action appears (V2-002). Until then the watcher alerts on every action on a canary.
- **Windows agent.** It reads the local event logs that show an MDM wipe or reset arriving, and reports to the watcher. It enrolls nothing and changes nothing on the device. Microsoft Learn documents no event for a wipe, reset or unenrollment that succeeds. The only documented wipe event is a failure: event 400 in the `DeviceManagement-Enterprise-Diagnostics-Provider/Admin` channel for `./Vendor/MSFT/RemoteWipe/doWipe` (read 2026-12-02). TODO(verify): success events, from one lab wipe (V2-003).
- Creating the canaries is a write. It lives in `exmachina-lab` behind ADR-019 to ADR-021.

### 2.7 Watch: detections

- **Rule format:** YAML, one file per rule:
  - `id` (`EXM-W-###`) and a title;
  - kill-chain `stage` (precursor, staging, impact);
  - the log `source`, a `match` expression over normalized fields, an optional time `window` with a threshold;
  - `severity`;
  - references (sources, dated);
  - `replays`: the fixture streams that must fire it, and those that must stay quiet.
- **Engine:** Go, over a normalized event model (time, actor, action, target, result, source). Each log source has an adapter that maps its records into this model. The engine is deterministic and offline, the same in tests and in production.
- **Harness:** every rule must fire on each of its "fires" replays and stay quiet on every "benign" replay. CI fails otherwise, and also fails on a rule with no replay.
- **Export:** each rule is translated to KQL (Microsoft Sentinel / Log Analytics) and Sigma. CI checks that the output is well formed and stable (golden files). It does not claim a translation is equivalent until a lab replay proves it.
- TODO(verify): table and field names for Intune audit events, Entra audit logs, sign-in logs and Graph activity logs in Log Analytics, from Microsoft Learn, before any KQL ships (V2-004).

### 2.8 Caleb: approver analytics

- Input: MAA approval records (request, requester, approver, decision, time, justification). They come from the read-only Graph collector, once its endpoints are verified, or from a fixture.
- Metrics per approver and per policy:
  - time to decide;
  - approval rate;
  - self-pattern: the same pair of requester and approver over and over;
  - off-hours decisions, in a configurable time zone;
  - justification quality: empty, very short, repeated text, or no ticket reference.
- Findings, `EXM-C-###`, use the same severity scheme and docs-page rule as Session 1.
- **Drill** (lab only, `exmachina-lab`): file a convincing fake request on a canary and measure who approves it, and how fast.
- TODO(verify): the Graph resource for MAA approval requests and its history retention (V2-005).

### 2.9 Four Eyes proven

Each lab probe runs on the range under ADR-019 to ADR-021. A probe has:
- a hypothesis (for example V-021: "one approval from either of two policies is enough");
- the steps it runs;
- the expected and observed results;
- the raw evidence: request IDs and timestamps.

A probe's result changes a check's `status` from `modelled` to `proven` or
`disproven`, in its docs page and in `docs/verify-list.md`, through a PR
that carries the evidence.

### 2.10 Agent heuristic (opt-in)

As decided on 2026-12-01: a `--agents-heuristic` mode for EXM-R-007 that
also flags agents built before Entra Agent ID, from name and app signals.
It is off by default. Every finding it raises says "heuristic" in its
details, and the signals are listed in the catalog with their rationale.

### 2.11 Milestones

| # | Milestone | Writes? | Gate |
|---|---|---|---|
| M12 | Watch offline: rule format, engine, harness, KQL and Sigma export | No | Every rule fires on its replays and is quiet on benign ones; exports match their golden files |
| M13 | Caleb offline: approval model, metrics, findings, fixtures with answer keys | No | Answer keys pass in CI |
| M14 | Hedwig read-only: cloud watcher over replayed pending actions; Windows event parsing | No | Replays fire, benign data stays quiet, the heartbeat alarms on silence |
| M15 | ADR-019 to ADR-021 accepted; `exmachina-lab` skeleton with scope enforcement, dry run, ledger; **no real write calls yet** | Guarded stub | Every refusal test listed in ADR-021 (10 today, more if its review notes are accepted) |
| M16 | Range v1 bootstrap; `scope.yaml` from the lab | Lab only | The lab is rebuilt from scratch by the script |
| M17 | Hedwig canaries created in the lab; live watcher and agent | Lab only | A manual wipe on a canary raises an alert within the measured time |
| M18 | Watch on live lab logs; Maestro and Graphpython as test attackers | Lab only | Each rule fires on a recorded lab attack |
| M19 | Four Eyes probes | Lab only | Every probed check has evidence and a status change, or a documented reason why not |
| M20 | Caleb drill; v2.0 showcase | Lab only | The demo runs end to end on video |

M12 to M14 are offline and can start now. M15 and later wait for the ADRs.

### 2.12 Definition of done (adds to 1.18)

- Every write path has a refusal test for each control in 2.3.
- Every detection rule has a replay that fires it and a benign replay.
- No `proven` without evidence in the PR.

### 2.13 Open questions for the repo owner

1. Separate binary (recommended in ADR-019) or a build tag?
2. Lab-size guard default: 25 managed devices?
3. Should `scope.yaml` be signed (for example with cosign) or is a reviewed file enough?
4. Watch delivery: a long-running service, or scheduled runs over exported logs first?
5. Approval data for Caleb: which Graph resource, and how much history does it keep? (verify)

---

## 3. Session 3 (v3.0): Stop (outline)

- **Wuxi:** pre-armed brakes are emergency Conditional Access policies staged in report-only mode and flipped on in one move. Kill moves cover users, service principals, role and PIM assignments, and approver-group membership. Guardrails: two signals or a human, break-glass protection, dry-run, rate limits, a signed ledger. It records when Defender attack disruption acts first.
- **Latency Lab:** for each kill move, measure delegated versus app-only tokens and CAE-capable versus not, timing how long until the next Intune destructive call fails. Repeated runs, raw data published.
- **Replay:** a fleet-wipe simulator fed only by measured inputs, plus scenario timelines on the site.
- **Showcase:** research post and talk, "How fast can you stop a wipe? I measured it."

## 4. Session 4 (v4.0): Recover (outline)

- **Phoenix:** signed snapshots of Intune configuration with drift tracking; checks that devices can rebuild themselves (Autopilot registration, user-driven profiles, Windows Backup for Organizations); a timed rebuild drill on canaries scoring **time to working device**.
- **Range v2:** an open, reproducible lab, Atomic-style scenario definitions, and a public dataset.
- **Showcase:** wipe, then rebuild against the clock, on video.

## 5. Session 5 (v5.0): Beyond Intune (outline)

- Collectors and labs for Configuration Manager (SCCM), Jamf, Kandji and remote-management tools (for example NinjaOne). Each new platform needs its own collector, lab and tests before it is claimed.
- **Ex Machina MCP server:** read-only, so Claude or Copilot can ask "who can wipe my fleet?" Reach audits the MCP server's own identity.
- Posture over time: trends from scheduled `diff` runs.
- **Showcase:** one graph across every console that can wipe a fleet.

---

## 6. Risks

| Risk | Mitigation |
|---|---|
| Graph beta endpoints change | Pin versions per collector, use replay fixtures, and a nightly real-tenant smoke run once a lab exists |
| Capability mapping is wrong | Catalogs carry sources and verified dates; fixture answer keys; M11 hand-checked lab run |
| Microsoft ships more native protection | Ex Machina verifies native controls rather than replacing them; findings reference the native fix |
| Scope creep | Session gates; non-goals list; one milestone per PR |
| Stryker facts are contested | Docs say "as reported" and cite several sources; the product argument rests on lab evidence |
| Misuse as recon tooling | Session 1 is read-only and needs privileged read consent in the tenant being analyzed; SECURITY.md states authorized use only |
