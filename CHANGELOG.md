# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Each major version
is a Session (see `BUILD_PLAN.md`).

## [Unreleased]

### Changed

- Every report lists the Microsoft Graph API version each collector used: a "Graph API versions" line in the terminal, Markdown and HTML headers, and `snapshot.apiVersions` in the JSON report and diff (an optional field added to both v1 schemas). A collector can no longer call an endpoint of another API version, so the list is exact.
- The Action input `allow-public-repository` is now `allow-public-repo` (default `false`). docs/github-action.md explains why: anyone signed in to GitHub can download a public repository's artifacts.

- EXM-R-007 wording, approved by the repo owner (2026-12-01).
  - Every detail starts with "(Experimental) ".
  - The MAA sentence uses the capability's verb, never a fixed "wipe": "This is covered by MAA policy "X": a second admin must approve each <verb>.", "No second approver is needed, because MAA policy "X" lists it as an exclusion." or "No Multi Admin Approval policy covers <verb>."
  - Answer keys can pin a finding's exact `detail`. The `bluebook-agents` key pins all three MAA forms and all three agent sources. A new documented agent, BlueBook Patch Agent, gives the covered form a real example.
- Percentages in finding details and the HTML report print without decimals when whole ("100%") and with one decimal otherwise ("37.5%"). Before, details always had one decimal and the HTML report rounded to whole numbers.
- BUILD_PLAN.md: an opt-in "heuristic" agent mode moves to the Session 2 backlog. v1.0 classifies agents only from documented markers or `agents.yaml`.
- `--fail-on` no longer counts experimental findings (EXM-R-007) in `report`, `stryker-test` and `diff`. Add `--fail-on-experimental` to count them. A note on stderr says how many were skipped.
- OpenGraph node IDs for roles, scope tags, device sets and placeholders now include the tenant ID (`EXM.<tenant>.<ID>`). Before, two tenants in one BloodHound shared the Global Administrator role, the Groups Administrator role and scope tag `0`. Users, groups, service principals, applications and the tenant keep `EXM.<object ID>`.
- docs/bloodhound.md, query 1: the filter is now 100 or more devices, not more than 1,000, so it returns results on the BlueBook fixtures.
- EXM-R-001 for an app that every covering MAA policy excludes now reads: "Excluded from approval: <app> can wipe <N> devices (<P> personal) with no second approver, because MAA policy "<name>" lists it as an exclusion." This wording was approved by the repo owner.
  - The verb follows the capability (wipe, retire, delete, run scripts on, deploy apps to).
  - docs/findings-wording.md always shows an example of this form.

### Removed

- `--beta-ok`. It was never read: collection always used beta where Intune needs it. Reports now show which collectors used beta instead (owner decision, 2026-12-01).

### Added

- Session 2 plan (proposed, needs the repo owner's review): BUILD_PLAN.md §2 in full, ADR-019 (writes only in a separate `exmachina-lab` binary), ADR-020 (`scope.yaml`: every write names a listed target), ADR-021 (dry run by default, lab-size guard, rate limits, hash-chained ledger, stop file), and `V2-` items in the verify list.
- Watch rule format (Session 2, offline; proposed).
  - A YAML detection rule format with strict validation (`catalogs/watch/rules`).
  - Six rules, EXM-W-001 to EXM-W-006, from precursor to impact.
  - An action vocabulary with sourced raw operation names (`catalogs/watch/vocabulary.yaml`). The Entra names are verified against Microsoft Learn; the Intune names stay TODO(verify), V2-007.
  - A strict normalized event reader.
  - Research notes in `docs/research/watch-log-schemas.md`.
- Watch engine (Session 2, offline; proposed).
  - Runs rules over normalized events and is deterministic: it sorts by time and never reads the clock.
  - Sliding-window thresholds include both ends. The events behind an alert are used up.
  - Matching is case-insensitive, as in KQL and Sigma.
  - Params files hold tenant lists, such as approver groups and canaries.
  - Fuzz targets cover the event and params parsers.
  - Review fix (2026-12-02): a params list that is empty, null, padded or holds an invisible character is refused. An empty `canary_devices` list had silently turned off EXM-W-006 (wipe on a canary). List names may not start with `exm_`, the prefix of the columns the KQL export adds.
- Watch harness and CLI (Session 2, offline; proposed). See `docs/watch.md`.
  - `exmachina watch test` checks that every rule fires on its replays, stays quiet on the others, and matches each replay's answer key. It fails on any `benign-` replay that raises an alert. It runs in CI.
  - `exmachina watch run` runs the rules on a file of events, with text or JSON output.
  - Three synthetic replays in `fixtures/watch`, each with an answer key.
- Watch KQL export (Session 2, offline; proposed). `exmachina watch export --format kql`.
  - The log mapping with a source per column is in `catalogs/watch/logs.yaml`.
  - The generator checks its own output, and CI compares it with a golden file.
  - Unknown names become `TODO_VERIFY_` tokens, so incomplete queries fail instead of over-matching.
- Watch Sigma export (Session 2, offline; proposed). `exmachina watch export --format sigma`.
  - It writes Sigma 2 rules in one multi-document stream with stable UUIDv5 IDs.
  - Threshold rules become `event_count` correlations, per Sigma correlation spec v2.1.0.
  - Intune rules are listed but not exported, because the Sigma taxonomy has no Intune service.
  - A rule that needs an unverified field or raw name is listed but not exported. In Sigma a `TODO_VERIFY_` field is still valid and would silently match nothing, or everything under `not`. Today that holds back W-001 to W-003, so the export lists every rule and contains none until those names are verified.
  - Values escape Sigma's wildcards (`*`, `?`, `\`) so they match literally, as in the engine.
  - Output is self-checked and compared with a golden file in CI.
  - Review fix (2026-12-02): a field's Sigma name is used only when it equals the field's verified Log Analytics column; any other field withholds the rule.
- Caleb approver analytics (Session 2, offline; **thresholds proposed**). See `docs/caleb.md`.
  - Per-approver statistics: decisions, approval rate, median time to decide, fast, weak-justification and off-hours approvals.
  - Six findings, EXM-C-001 to EXM-C-006, with thresholds as data in `catalogs/caleb/caleb.yaml`.
  - Two fixtures with answer keys, checked by `go test ./internal/caleb`.
  - Boundary tests pin every threshold at its edge. A record whose names have surrounding space or invisible characters is refused. Weekend days and overnight shifts are configurable.
  - Review fix (2026-12-02): request IDs that differ only in case count as duplicates, and names not in Unicode NFC form are refused, so a decomposed accent cannot split one approver in two or slip past the self-approval check.
- `exmachina caleb verify` checks each Caleb fixture against its answer key, and runs in CI. `exmachina caleb analyze --approvals FILE [--format text|json]` prints per-approver statistics and findings. Both are offline. Tenant strings are made safe for the terminal.
- Hedwig replay scenarios and CLI (Session 2, offline; proposed). Three scenarios: a wipe that fires, a quiet run and a silent watcher. Each has its expected alerts. The recorded Graph bodies go through the live parser. New commands: `exmachina hedwig verify` (a CI step) and `hedwig run`. Docs: `docs/hedwig.md`.
- Hedwig agent parser (Session 2, offline; proposed). It parses Windows event XML exports strictly: a stream of `<Event>` (optionally in one `<Events>`), no top-level DTD, and at most 64 KiB per event, enforced while reading. It searches named and unnamed `<Data>` and `<UserData>`, and deduplicates overlapping exports by record ID. `catalogs/hedwig/events.yaml` maps events to EXM-H-004. The only documented wipe event today is the failure event 400 for `./Vendor/MSFT/RemoteWipe/doWipe`. Fuzz tests cover the event and device parsers. Sources are in `docs/research/hedwig-sources.md`.
  Review fixes (2026-12-02): a `<Data>` name used twice no longer overwrites the first value, and duplicate events are keyed by computer, channel, event ID, record ID and time, so a record ID reused after a log clear, or on another computer, still alerts.
- Hedwig cloud watcher, read-only (Session 2, offline; proposed). `internal/hedwig` reads canary devices with the read-only Graph client (`GET /v1.0/deviceManagement/managedDevices/{id}`) and replays the polls. It raises:
  - EXM-H-001 for any new remote action on a canary. The values of `actionName` are not documented, so every action alerts and quotes the name;
  - EXM-H-002 when a canary's device record is deleted;
  - EXM-H-003 when a canary has no successful read within the heartbeat.

  Finished actions from before watching began are history. Unknown action states count as live.

  Review fixes (2026-12-02): a malformed action entry (no name, no start, a time that does not parse) no longer makes the whole read fail, which had hidden a real wipe next to it; it is kept and alerts. An action first seen as history that later shows up live again now alerts. An empty canary list, and two canaries with the same name, are refused.
- `collect --record <dir>` (M11 preparation). It writes every Graph response to a new directory in the replay format, plus the token self-audit (claims only, never the token), so `collect --replay <dir>` repeats a live run offline. The recorder sits under the read-only guard, and a test proves it never sees a refused write. Each recording carries an `UNSANITIZED.txt` marker, and `TestNoUnsanitizedRecording` fails if one ever appears in the repository.
- docs/m11-lab-run.md: the M11 checklist. It covers the lab tenant, the hand-checked list, the run, the verify-list items a read-only run can settle, and turning the recording into a sanitized fixture.
- Site pages (M10 part 3 of 3), each scoring 1.00 for accessibility in light and dark mode:
  - **Four Eyes** (`#/four-eyes`): MAA coverage for each destructive capability, with a text status; a forgery matrix showing who can add members, create an approver or take over an approver, and who can approve their own destructive action; and approver-group hygiene findings. All are marked as modelled.
  - **Docs** (`#/docs`): methodology, threat model, permissions, the BloodHound guide and the findings index, rendered from `docs/` at build time. Images are bundled, and links stay on the site or go to GitHub.
  - **Roadmap** (`#/roadmap`): Sessions 1 to 5.
- BlueBook explorer on the site (`#/explorer`, M10 part 2 of 3). It is a D3 graph of every identity in `bluebook-forged-key` that can harm devices or forge the MAA second key. Columns run from approver groups, to identities, to roles and permissions, to the 100 devices. Select an identity from the list or from the graph (mouse or keyboard) to light up its reach paths and, dashed in red, its forgery paths. A toggle hides the Four Eyes layer. The detail panel lists the identity's device reach, paths and findings as text. Colours pass the colour-vision checks in both schemes, and shapes and dashes carry meaning too.
- Project site scaffold in `site/` (M10, part 1 of 3): Vite, React, TypeScript and D3. The home page shows the tagline, headline numbers and the CLI's own `stryker-test` output on `bluebook-forged-key`. That data is generated by the CLI on every build and never committed. A new CI job builds and tests the site, requires a Lighthouse accessibility score of at least 0.90 on every page in light and dark mode, and uploads the built site as the `site-preview` artifact (ADR-017).
- CI secret scan: gitleaks v8.30.1 (checksum checked) over every commit and the working tree. The first full-history scan on 2026-12-01 found 2 hits, both false positives: the Authentication Administrator role template ID in a test. They are listed in `.gitleaksignore` with the reason.
- `release-smoke` workflow (run by hand): checks a published release's assets, then runs the Action's download, cosign verify and run on Linux, Windows and macOS. It also checks that `--auth github-oidc` gets a real GitHub OIDC token to Entra. `--auth github-oidc` logs a debug line (no token) on each fetch.
- docs/release-checklist.md: the v1.0 checklist. It covers the history secret scan, the fixture real-data check, making the repo public, the Pages deploy (moved from the M10 gate) and V-023.
- `--auth github-oidc`: sign in from a GitHub Actions job with workload identity federation. It uses `azidentity.ClientAssertionCredential` with a callback that fetches a fresh GitHub OIDC token (audience `api://AzureADTokenExchange`) for every Entra token request, so runs longer than an hour keep working (V-028 resolved). The Action now uses it instead of `azure/login` and the Azure CLI.
- GitHub Action (`action.yml`, M9 part 2 of 2). Guide in docs/github-action.md.
  - Signs in with OIDC workload identity federation (`--auth github-oidc`). No client secret or certificate is stored.
  - Downloads the release for the runner and checks its cosign signature and checksum before running it.
  - Runs `stryker-test`, adds the Markdown report and an optional diff against last week's snapshot to the job summary, and uploads the reports (and, if asked, the snapshot) as artifacts.
  - Exits with exmachina's exit code.
  - Refuses to run in a public repository unless `allow-public-repo: true` is set, because reports describe how to attack the tenant.
  - CI runs the Action on Linux and Windows with the `bluebook-forged-key` fixture. `internal/repocheck` checks OIDC-only sign-in, env-only inputs in scripts, SHA pins and safe defaults.
- docs/verify-list.md: V-028 (does the Azure CLI renew the Graph token after GitHub's OIDC token expires?). V-023 is blocked until the repository is public, because code scanning is not available for a personal private repository.
- Release pipeline (M9, part 1 of 2).
  - `.goreleaser.yaml` builds Linux, macOS and Windows binaries on amd64 and arm64, archives them with the docs, and makes an SPDX SBOM per archive and for the source archive with syft.
  - `checksums.txt` is signed with cosign keyless signing (GitHub OIDC, Sigstore bundle `checksums.txt.sigstore.json`). No signing key exists.
  - `.github/workflows/release.yml` runs on a `v*` tag. It runs the gate again, takes the notes from CHANGELOG.md, creates a draft release, verifies the signature and checksums the way users will, then publishes.
  - CI runs a release dry run on every pull request and runs the Linux binary on a fixture.
  - README: install and "Verify a release" (`cosign verify-blob`, then the archive checksum). docs/releasing.md and ADR-015.
- Every third-party GitHub Action is pinned to a full commit SHA. `internal/repocheck` tests the pins, the release targets, keyless signing and the README's verification command.
- EXM-R-007 (experimental): an agent identity can wipe, retire or delete devices.
  - Agents come only from Microsoft Entra Agent ID markers (agent identities and agent users) or a user-supplied `agents.yaml`. Names are never used.
  - The details say which source applies and whether MAA covers the action.
- `collect --agents <file>` and `stryker-test --agents <file>` read `agents.yaml` (format in docs/permissions.md). An entry that matches no collected principal stops the collection.
- Fixture `bluebook-agents`: an MCP-style automation app declared in `agents.yaml`, a Microsoft Entra agent identity, an agent user, and agent-like names that are not agents.
- V-027 resolved: the OpenGraph export was tested in BloodHound CE v9.10.1 (PostgreSQL) with all 3 BlueBook exports.
  - docs/bloodhound.md now has the results, screenshots of all 7 queries, the clean-up steps and how the test was run.
  - `docs/bloodhound-icons.json` gives every `EXM_` kind an icon. The guide has a tested loop that loads it through BloodHound's API.
  - `TestIconsCoverEveryNodeKind` and `TestNoIDsSharedAcrossTenants` keep the icons and IDs right.
- `exmachina diff old.exm.db new.exm.db` (replaces the M0 stub).
  - Formats: `terminal`, `json`, `md`.
  - The old snapshot is analyzed with the new one's threshold.
  - Snapshots from different tenants are refused.
  - `--fail-on` counts new findings only; a partial collection exits 3.
  - Text and Markdown golden tests, and CLI tests on a before and after pair: forged-key without and with the Autopatch exclusion.
  - Every command in BUILD_PLAN §1.12 is now implemented, so the not-implemented stub helper is removed.

  M7 diff, part 2 of 2.
- Snapshot diff model (`report.Compare`) and JSON (`schemas/diff.v1.json`, ADR-014). It covers:
  - fleet and blast-radius totals;
  - principals added, removed or changed (devices, brake, second key);
  - findings that are new, resolved or changed, matched by the SARIF fingerprint;
  - Four Eyes coverage status changes.

  A golden test diffs `bluebook-forged-key` against a "next week" version with four planted changes. M7 diff, part 1 of 2.
- `exmachina export opengraph <snapshot>` writes `exmachina.opengraph.json` (the `ExMachina` source) and `exmachina.opengraph.az-links.json` (links to AzureHound nodes).
  - Flags: `--out`, `--az-links`, `--no-az-links`. The command refuses to write over a snapshot.
  - It runs `opengraph.Check` on both payloads before writing.
  - docs/bloodhound.md covers upload order, kinds, properties and Cypher queries.
  - V-027 asks for a live BloodHound check. M7 OpenGraph, part 3 of 3.
- `opengraph.Export` builds the BloodHound OpenGraph payloads (ADR-013). It writes an isolated `ExMachina` graph with `EXM_` kinds and `EXM.` IDs, plus a links payload of `EXM_SameAs` edges from AzureHound nodes.
  - Capability edges run from the assignment holder to `EXM_DeviceSet` nodes. They carry `devices`, `personal`, `maaprotected` and `maapolicies`.
  - It also emits escalation edges, with per-principal `EXM_NewUser` and `EXM_SelfGrant` placeholders, and the Four Eyes edges `EXM_CanApprove`, `EXM_CanAddMember` and `EXM_CanResetCredentials`.
  - Principal nodes carry doomsday properties.
  - Tests validate every fixture's export against BloodHound's schemas and `Check`. A golden file covers `bluebook-forged-key`.
  - Reach now exposes grants per holder and MAA protection per origin. M7 OpenGraph, part 2 of 3.
- `internal/opengraph`: BloodHound OpenGraph payload types and `Check`. `Check` applies BloodHound's ingest rules: 1 to 3 kinds with the source kind, no colons in IDs, no `objectid`, no null or nested properties, and ID-only edge matching. It also enforces Ex Machina's own rules: `EXM_` kinds and uppercase `EXM.` IDs. BloodHound v9.10.1's node, edge and metadata schemas are vendored for tests (Apache-2.0, with SHA-256 sums). M7 OpenGraph, part 1 of 3.
- EXM-F-017 "Approver takeover" (critical, modelled): a principal that can
  reset an enabled approver's password or authentication methods, by
  Entra role or Graph app permission. Rules are in the new catalog
  `catalogs/credential_reset.yaml`, from Learn's "Who can reset passwords"
  table. It uses the weakest readings where behaviour is undocumented
  (V-024, V-025, V-026). `bluebook-forged-key` gains pia (Helpdesk
  Administrator), and ben becomes an Authentication Administrator.
- `--format html`: one self-contained page (template, CSS and data
  inside, no scripts or external loads) with the forged-key callout,
  doomsday table, per-principal path cards, Four Eyes coverage matrix,
  personal-device exposure, all findings, collection status, methodology
  link and snapshot hash. It has light and dark themes, keyboard-friendly
  `<details>` cards and table captions. `stryker-test` writes
  `exmachina-report.html` by default.
- `--format md`: the full report as Markdown (forged-key findings, whole
  doomsday list, coverage matrix, every finding grouped by ID with its top
  path and a link to its docs page).
- `--format sarif`: SARIF 2.1.0 for GitHub code scanning. It has one rule
  per finding ID, with `security-severity` inside GitHub's band for each
  severity, stable fingerprints, and failed collectors as notifications
  (ADR-012). It validates against the official OASIS schema. How GitHub
  shows results that are not in a file is to be checked in M9 (V-023).
- `--format json` for `report` and `stryker-test`. It validates against
  the strict, versioned schema `schemas/report.v1.json` (draft 2020-12).
  Tests validate every fixture's golden JSON with
  `santhosh-tekuri/jsonschema/v6`, a test-only dependency (ADR-011).
- `exmachina report <snapshot>` (terminal format; `--out`). It reuses the
  stored analysis when this build wrote it, and analyzes again otherwise.
- `exmachina stryker-test`: collect (live or `--replay`), analyze and print
  the terminal report in one read-only command. The snapshot is kept.
- `--fail-on none|critical|high|medium|low` on `report` and
  `stryker-test`: exit 1 on findings at or above it. A partial collection
  exits 3, even when findings would exit 1.
- `internal/report` with the terminal report: forged-key summary
  (EXM-F-016 first), doomsday list (top 10 principals by score, with top
  path, MAA brake and second-key ability), Four Eyes coverage matrix,
  findings by ID, collection status and the read-only footer. Golden
  files for every BlueBook fixture.
- The analysis now stores a doomsday list (every principal that can reach
  a device, by best path score, with its MAA brake and second-key
  ability), a Four Eyes coverage matrix and the failed or skipped
  collectors, for the reports (ADR-010).
- EXM-F-007 "Script approval gap": names the script channels a script
  access policy is not proven to cover.
- `docs/findings-wording.md`: every finding's title, severity and example
  details, generated from the catalog and the fixtures. A test fails when it
  is out of date.
- Four Eyes forgery findings EXM-F-010..016: outside principals that can
  add approvers, approver groups that are not role-assignable, principals
  that can create their own approver, PIM-eligible roles that add approvers
  or manage MAA, approvers without phishing-resistant methods, approver
  groups with fewer than 2 enabled humans, and the combined finding for a
  destructive principal that can forge its own approval.
- Four Eyes forgery model (`internal/foureyes`): approver groups, their
  direct approvers, who can add members (owners and active member-power
  holders, by the Reach rule `reach.MemberPowers`), PIM-eligible holders,
  and principals that can create their own approver. New catalog
  `catalogs/auth_methods.yaml` of phishing-resistant methods (values
  unverified, V-019).
- Four Eyes coverage findings EXM-F-001..006 (`internal/foureyes`): actions
  with no MAA access policy, no policy at all, and apps excluded from a
  policy with what they bypass. All are `status: modelled`. Findings carry
  a `target` (group or policy), and answer keys match on it.
- `bluebook-forged-key` fixture: MAA on wipe, scripts and apps, with
  forgeable approver groups, an excluded app and a PIM-eligible User
  Administrator. Its answer key covers Reach; Four Eyes entries follow with
  their checks. ADR-008 fixes the Four Eyes model.
- MAA exclusions: `collect --maa-exclusions <file>` (and `maa-exclusions.yaml`
  in a replay directory) records apps excluded from access policies, which
  Graph does not expose. Reach no longer counts a policy as protecting an
  app-only path of an app excluded from it. Fixtures can plant exclusions
  with `maa_exclusions:`.
- `exmachina analyze`: checks that the snapshot is sealed and unchanged, runs
  Reach, and stores the findings in an `analysis` table outside the content
  hash (ADR-007). It prints a summary per finding ID.
- `exmachina fixtures verify [name|--all]`: replays each fixture into a
  temporary snapshot, analyzes it and compares it exactly with the answer
  key. CI runs it on every push: the M4 gate.
- Finding pages `docs/findings/EXM-R-001.md` to `EXM-R-008.md` and an index:
  what each finding is, why it matters, how it is derived, how to fix it,
  references and status. A test keeps titles and severities in step with
  `catalogs/findings.yaml`.
- Reach findings EXM-R-001 to -006 and -008 (`internal/findings`) with
  details, scores and named paths, and `AnswerKey.Check` for exact
  answer-key comparison. ADR-006 records the finding rules. EXM-R-005 roles
  are listed in `catalogs/findings.yaml`.
- `bluebook-scoped` now plants EXM-R-008: the scanner app holds
  `PrivilegedOperations.All`.
- Reach escalation paths: breadth-first search from every principal over
  ownership, credential, password-reset, group-membership and self-grant
  hops (depth 4, shortest path plus 3 alternatives). About 1.7 s for a
  synthetic 100k-device tenant. Methodology section 4.
- Reach paths and scoring (`reach.Analyze`): per principal and capability,
  paths with steps, PIM activation, human sign-in, standing and MAA
  protection, scored with the BUILD_PLAN weights. Methodology sections 4
  and 5.
- Reach device counting and grants (`internal/reach`): device bitsets over
  the fleet, scope groups ∩ scope tags per Intune role assignment, primary-user
  and all-devices scopes, untagged devices as Default; grants from Entra
  roles, Intune roles and app permissions via the catalogs, with PIM
  eligibility and direct holdings through transitive membership.
  Methodology sections 2 and 3.
- `bluebook-scoped` fixture (120 devices, 20 personal) and hand-worked answer
  key: overlapping and empty scope tag/group intersections, all-devices
  assignments, nested scope groups, primary-user scope, `allLicensedUsers`,
  untagged devices and a tenant without PIM.
- M4 catalogs (`catalogs/*.yaml`, embedded in the binary) and their loader
  (`internal/catalog`): Microsoft Graph app permissions, Intune role
  permissions, nine Entra built-in roles, MAA policy types, scoring weights
  and finding definitions. Every entry has a source and a `verified` date or
  null; capabilities, powers and severities are checked on load.
- `exmachina collect [--out file.exm.db] [--replay dir]`: collects into a new
  snapshot, records the collecting token's audit, seals the content hash,
  warns on write permissions (EXM-R-008), and exits 3 when collection is
  partial. `--replay` reads a fixture directory with no network.
- `docs/permissions.md`: the five required and two optional read
  permissions, and the least-privileged permission for every endpoint, with a
  test that keeps it in step with the endpoint list.
- Fixture `token-audit.json` now has the same shape as a live token audit.
- M3 collectors (`internal/collect`): users, groups (transitive members,
  owners, direct members of MAA approver groups), service principals and
  apps with owners, Microsoft Graph app permissions, delegated grants, Entra
  roles with PIM, Intune RBAC, scope tags, managed and Entra devices, MAA
  policies, and authentication methods. Required collectors fail as
  `failed` (partial run); optional ones as `skipped` (ADR-005).
- M2 BlueBook generator: renders a fixture spec as paged Graph replay JSON
  and loads it directly into a snapshot (the oracle for M3 collectors).
- `exmachina fixtures generate [name|--all]`.
- `bluebook-small` fixture (50 users, 300 devices, 20 personal) with a
  hand-worked answer key for EXM-R-001 to EXM-R-005 and its arithmetic.
- Verify-list items V-007 to V-010 for Graph facts the fixtures assume.
- BlueBook fixture spec format and resolver (`internal/bluebook`): ranges,
  keys instead of GUIDs, deterministic synthetic IDs, transitive group
  membership, device scope tags, strict validation; answer-key format with
  exhaustive `must_find` (ADR-004).
- `internal/endpoints`: every Graph call Ex Machina makes, with API version
  and Microsoft Learn source. Collectors and the BlueBook generator share it.
- Verify-list items V-003 to V-006 for endpoint behavior the docs leave open.
- CI check that every tracked text file is UTF-8.
- M2 snapshot store (`internal/store`): SQLite `.exm.db` files created `0600`
  and never overwritten; schema derived from typed record structs; canonical
  content hash independent of row order and collection time (ADR-003).
- M2 graph model (`internal/model`): node and edge kinds from BUILD_PLAN
  §1.7, multi-kind nodes, typed edge properties, and `Build` for base edges
  (membership, ownership, Entra and Intune role assignments, app permissions)
  with warnings for dangling references.
- Agent identities are recognized from documented Entra Agent ID markers or a
  user-supplied declaration, and labeled with their source.
- Research notes with sources in `docs/research/`, and the first sections of
  `docs/methodology.md`.
- M1 read-only Graph client (`internal/graphhttp`): allowlist that refuses
  everything except `GET` and all-`GET` `POST /$batch`, enforced before any
  network I/O; paging over `@odata.nextLink`; retry honoring `Retry-After`
  with capped exponential backoff; JSON batching in chunks of 20 with
  per-request throttling retry; record and replay transports (ADR-002).
- Repository guard test that fails if code outside `internal/graphhttp` sends
  HTTP requests directly.
- `internal/auth`: device code, Azure CLI and certificate credentials (no
  client secrets), token caching, and token self-audit with deny-by-default
  read/write classification of permissions.
- `exmachina auth check [--json]`: shows the identity and its permissions,
  flags write permissions (EXM-R-008) and exits 1 when any are present.
- Global flags `--client-id` and `--cert`; certificate password is read from
  `EXMACHINA_CERT_PASSWORD`, never from a flag.
- M0 scaffold: Go module `github.com/danielguillaumont/ex-machina`, `exmachina`
  CLI skeleton with every Session 1 command and global flag, exit codes,
  golangci-lint configuration and CI (build, race tests, lint, Windows tests).
- `LICENSE` (MIT), `SECURITY.md`, threat model draft, ADR-001 (Go, SQLite
  snapshots, YAML catalogs), verify list.

### Changed

- `run_script` is split by channel: `run_platform_script` (Windows),
  `run_remediation` and `run_shell_script` (macOS), per ADR-009. The MAA
  Scripts policy protects Windows platform scripts only. The other
  channels get no protection credit until the lab proves coverage
  (V-022). `PrivilegedOperations.All` also grants `run_remediation`
  (on-demand Remediation). EXM-F-002 now fires only when there is no
  script policy at all.
- EXM-R-003 is renamed "Self-grant escalation: can give itself a
  destructive capability". Its detail gives the fewest hops on any path
  (paths go up to 4), and paths carry a `hops` count.
- Severities: EXM-F-004 and EXM-F-014 are now high.
- EXM-F-016 is raised when the principal can forge the approver group of
  any covering policy, not every one: the weaker protection, because
  Microsoft does not document it (V-021). ADR-008 decision 14 makes "assume
  the weaker protection when unverified" the general rule.

### Fixed

- Output files (independent review, 2026-12-02):
  - `report`, `diff` and `export` could overwrite a snapshot named in another letter case (`--out SNAP.EXM.DB` on Windows or macOS) or with a trailing dot. They now refuse any snapshot name in any case, and any existing SQLite file under any name.
  - `export` compares `--out` and `--az-links` as paths, not as strings.
  - Reports and exports are written 0600, like snapshots, through a temporary file that is renamed into place. A failed render no longer leaves half a file.
  - `exmachina-report.*` and `exmachina-diff.*` are git-ignored.
  - A snapshot path containing `#`, `?` or `%` is refused. SQLite reads these specially in its `file:` URI, so the data went to a different file (`a#.exm.db` wrote to `a`).
  - `collect` and `stryker-test` check that `--out` does not exist, and that `--report-dir` exists, before signing in or creating the recording directory, not after the collection.
- Tenant names could inject into terminal output, CI logs and Markdown (independent review, 2026-12-02). Anyone who can name a group, user or app controls these strings.
  - The terminal report and diff, and warnings on stderr, now print newlines as spaces, and control characters (ANSI and OSC escapes) and Unicode bidi controls as U+FFFD. The report's own colors are kept, and the JSON, HTML and SARIF reports keep the data as it is.
  - Markdown escapes the backslash, so `\<img>` can no longer turn back into live HTML in a job summary.
  - The GitHub Action stops workflow commands (`::stop-commands::` with a random token) while exmachina runs, so a name such as `::error::…` in the log is not an annotation.
- Reach: a principal's protection and standing access were taken from one "best" grant (independent review, 2026-12-02). Two consequences:
  - An app excluded from an MAA policy that also held an Entra role the policy covers was counted as protected, which hid its EXM-R-001. Protection is now the policies that cover every grant on a path.
  - A principal with a standing role over a few devices and an eligible role over the whole fleet got one "standing" path over the whole fleet. Paths are now split by what the grants need (standing, PIM-activated, eligible), and each path reports only what its grants reach.

  An app permission granted through escalation now keeps the granting app's exclusions. `bluebook-forged-key`'s Autopatch also holds Intune Administrator to keep this covered.
- EXM-F-017 got roles held through a group wrong whenever that group was not an MAA approver group (independent review, 2026-12-02). A snapshot stores direct members only for approver groups, so the group itself was reported as the actor and its members were never named. Approvers who held a role through such a group also lost the protection it gives them. Takeover analysis now reads transitive membership, which is the same as direct membership for role-assignable groups. `bluebook-forged-key` gains Helpdesk-Team (Helpdesk Administrator, held as a group) to keep this covered.
- Read-only guard hardening (independent review, 2026-12-02):
  - A `$batch` is now sent as the guard's own re-encoding of what it checked, not the caller's bytes. JSON parsers differ on duplicate keys and key case (`"method":"POST","METHOD":"GET"`). No caller could build such a body, but the guard no longer depends on that.
  - A GET with a body of unknown length (sent chunked) is refused.
  - A `Host` override that is not the Graph host is refused.
- GitHub releases had empty release notes (v1.0.0-rc.1 and rc.2). `changelog.disable: true` in `.goreleaser.yaml` skipped goreleaser's changelog step, which is also the step that reads `--release-notes`. The setting is gone. The release workflow now refuses to publish a draft whose notes lack the CHANGELOG section, and `TestGoreleaserConfig` fails if the setting returns. The notes of rc.1 and rc.2 were filled in by hand.
- The Action's checksum check failed on macOS runners (found by the v1.0.0-rc.1 smoke test). macOS 15 ships a BSD `sha256sum` without `--check`, so the run stopped before running anything; it never passed a bad file. The Action now compares the hashes itself (`shasum -a 256` on macOS). The README gives a separate macOS command, and `release-smoke` runs the README's steps as written on Linux and macOS.
- `CHANGELOG.md` is UTF-8 again (one Latin-1 byte had slipped in).

## [1.0.0-rc.2] - 2026-12-02

Second pre-release, to test the release pipeline and the GitHub Action again.
It supersedes 1.0.0-rc.1. Since rc.1:

- **Fixed:** the Action's checksum check failed on macOS runners, because
  macOS 15's `sha256sum` has no `--check`. The run stopped safely, before
  running anything. The Action now compares the hashes itself.
- **Added:** `collect --record`, the project site in `site/`, the CI secret
  scan, and the `release-smoke` workflow.

It contains everything listed under Unreleased above as of this tag. Not for
production use.

## [1.0.0-rc.1] - 2026-12-01

Pre-release to test the release pipeline end to end: build, SBOMs, keyless
signing, the draft-verify-publish workflow, and the GitHub Action's download
and verify path. It contains everything listed under Unreleased above as of
this tag. Not for production use.
