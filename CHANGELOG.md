# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Each major version
is a Session (see `BUILD_PLAN.md`).

## [Unreleased]

### Added

- `docs/case-study-live-run.md`: the first real-tenant run, the two bugs it found, the fix, and what is still untested live.
- Case study: the approved-policy case was not tested live; it points to the synthetic tenant that covers it.

### Changed

- README: a "Tested on" note under the status line, and limitations updated for the lab results (Intune permission strings seen in a real tenant; Conditional Access is collected for EXM-F-017's detail). The v2.0 roadmap row no longer lists detections and approver analytics, which shipped in v1.x.

## [1.3.1] - 2026-12-22

### Fixed

- A tenant with no managed devices no longer hides risk. EXM-R-002 now reports an app-only identity that holds a destructive capability even when it reaches 0 devices today, and the Multi Admin Approval findings (EXM-F-001, EXM-F-002) count every principal that holds the capability instead of reporting "0 principals". EXM-R-006 and EXM-R-014 say "every device enrolled later" instead of "0 devices". Found by the first live lab run (ADR-038), and confirmed fixed by a second run against the same tenant (docs/m11-lab-run.md).
- Live-tenant evidence for the verify list: V-004 (Entra role assignments list without `$filter`), V-005 (per-definition Intune assignments carry the scope fields) and V-009 (Default scope tag ID `"0"`) are resolved. The 13 Intune `allowedResourceActions` strings in `catalogs/intune_actions.yaml` were all seen in a lab tenant's built-in role definitions and carry `verified: 2026-12-22`, except the inferred PowerShell scripts rule (V-008 narrowed).
- `collect` prints a header over its table and calls the numbers rows, since they include related records.

### Added

- `fixtures/bluebook-empty-fleet`: a sanitized model of the first live lab tenant (0 devices), with an answer key.

## [1.3.0] - 2026-12-22

### Added

- `exmachina brakes <snapshot> --break-glass <upn|id> [--out dir]`: writes emergency Conditional Access policies, in report-only state, that block every user and app with a path to wiping, retiring or deleting devices. Break-glass accounts are required and excluded from every brake. Identities Conditional Access cannot cover (managed identities, apps from other tenants, agent identities) are listed with what to do instead. Ex Machina only writes the files; it never creates a policy. See docs/brakes.md and ADR-037.
- EXM-R-015: company-owned Windows devices that some identity can wipe but that have no Windows Autopilot registration, so after a wipe each needs a hands-on rebuild. New optional `autopilot` collector (`GET /deviceManagement/windowsAutopilotDeviceIdentities`, `DeviceManagementServiceConfig.Read.All`). Derived only when the tenant has Autopilot registrations. Snapshot schema 8 (reads 1 to 7). ADR-036.
- EXM-F-020: two approvers who each approved at least 3 of the other's Multi Admin Approval requests. MAA blocks self-approval, but a standing pair holds both keys for each other. Uses the existing `maa_requests` history; no new permission. ADR-035.

## [1.2.0] - 2026-12-22

### Added

- `exmachina tripwires <snapshot>`: ranks the groups, roles, apps and users that paths to wiping, retiring or deleting devices pass through, by identities caught and devices at stake, and names the detection rule that alerts on each (or "none yet"). Text, Markdown or JSON; a plan only. Two new detection rules from verified Entra audit activity names: EXM-D-007 (`Add member to group` on groups on a path) and EXM-D-008 (`Add member to role`, `Add eligible member to role`, `Add scoped member to role` on Entra roles on a path). ADR-034, V-036.
- `exmachina plan --format html`: "Fix it live", a self-contained page that steps through the fix plan. Pick how many changes to apply and see the measured state after them (unprotected reach, worst identity, critical and high findings) and what each step resolves. Radio buttons and CSS only: no scripts, nothing loaded from elsewhere, light and dark mode, keyboard navigation.
- Site: "Open your own report" on the explorer and Four Eyes pages. Pick an `exmachina report --format json` file and the pages draw your tenant instead of BlueBook. The file is read in the browser (64 MB limit) and never uploaded; the page says so, and "Back to the BlueBook demo" returns to the synthetic data.
- Approval history: is the second key a rubber stamp? New optional `maa_requests` collector reads the Multi Admin Approval request history (`GET /beta/deviceManagement/operationApprovalRequests`, `DeviceManagementRBAC.Read.All`, already required) into snapshot schema 7. Justification text is never stored, only its length and a short hash. EXM-F-018 (medium): an approver with 5 or more approvals whose median time to decide is under 2 minutes, or whose approvals are 80% blank or reused text. EXM-F-019 (medium): one approver made 80% or more of 10 or more approvals. The HTML and Markdown reports gain an "Approval history" table per approver, and the JSON report an optional `approvals` section (schema v1 stays compatible). ADR-033, V-035.

## [1.1.0] - 2026-12-18

### Added

- Coverage gate in CI: `scripts/coverage-gate.sh` fails the build when total statement coverage drops below 90% or a core package drops below its floor in `scripts/coverage-floors.txt` (set about 1.5 points under the 2026-12-18 values: total 91.4%, `internal/graphhttp` 92.7%, `internal/reach` 98.0%, `internal/foureyes` 98.6%). The table goes to the job summary.
- `exmachina fixtures evaluate`: scores each finding against the BlueBook answer keys (planted cases found, extra findings, traps reported, pinned values matched) and writes `docs/evaluation.md`, with tables by fixture and by finding and a list of findings with no or one planted case. A test fails when the committed page is stale. Today: 177 of 177 planted findings, 0 extra, 0 of 70 traps, 118 of 118 pinned values.
- EXM-R-014: a user or app can read Windows LAPS passwords or BitLocker recovery keys stored in Entra ID. Reading them is a directory action, so Intune RBAC scope and Multi Admin Approval do not apply. Sources: built-in roles (`catalogs/device_secrets.yaml`, from each role's permission table), custom roles that hold `microsoft.directory/deviceLocalCredentials/password/read` or `microsoft.directory/bitlockerKeys/key/read`, and `DeviceLocalCredential.Read.All` / `BitlockerKey.Read.All`. High for standing LAPS access, medium for BitLocker only or after PIM activation. Global Administrators are left out (EXM-R-005). The `entra_roles` collector now stores custom role permissions (snapshot schema 6). ADR-032, V-034.
- MITRE ATT&CK mapping (ATT&CK v20.1, ADR-031, docs/attack.md). Each finding lists the Enterprise techniques an attacker could use because of it (`catalogs/attack.yaml`, `attack:` in `findings.yaml`). The mapping shows as SARIF rule tags (`mitre-attack/T1485`), an optional `attack` section in the JSON report (schema v1 stays compatible), links in the HTML report and a row on each finding page. `exmachina export attack-navigator <snapshot>` writes an ATT&CK Navigator layer (format 4.5) scored by the most severe finding per technique.
- `exmachina trend <snapshot>...`: headline numbers for two or more snapshots of one tenant in collection order (devices, principals with reach, widest reach, EXM-R-001 and EXM-F-016 counts, findings by severity), as terminal with sparklines, JSON (`schemas/trend.v1.json`) or Markdown. `--fail-on-rise <severity>` exits 1 when the newest snapshot has more findings at or above that severity than the oldest. Snapshots from another tenant are refused.
- HTML report: an "Attack graph" section draws the best path of the top 8 doomsday identities as inline SVG, from the identity through groups, roles and permissions to the device action. It needs no scripts, works in light and dark mode, and each identity links to its path card. The kill chain's first step now also lists EXM-R-011, EXM-R-012 and EXM-R-013.
- EXM-R-013: an enabled user with standing wipe, retire, delete or script reach who has not signed in for 90 days or more (or never, counting from creation). New optional `sign_ins` collector (`AuditLog.Read.All`, Entra ID P1 or P2) and snapshot schema 5. Idle days are computed at collection; replays measure from the fixture's `as-of.txt`, so fixture hashes do not change from day to day. ADR-030.
- EXM-R-012: a PIM-eligible admin can activate an Entra role that wipes, retires, deletes or runs scripts on devices with no approval. The detail says what activation does need (MFA, justification, ticket, authentication context) and for how long. Capabilities already usable without activation are left out. New optional `pim_policies` collector (`RoleManagementPolicy.Read.Directory`) and snapshot schema 4. ADR-029, V-033.
- EXM-R-011: an app that can wipe, retire, delete or run scripts on devices trusts tokens from an outside workload through a federated identity credential. Each GitHub Actions credential is graded: `pull_request` subjects, branch or tag subjects without an environment, name-based subjects (subject recycling) and matching expressions are weak. Critical when the app also has EXM-R-001, medium when every gate is narrow. New optional `federated_credentials` collector (`Application.Read.All`, no new permission) and snapshot schema 3. ADR-028, V-032.
- HTML report: a "Kill chain" section for the top doomsday identity. Four steps (get in, reach the fleet, get past the second key, stop it), each marked open or held, with the findings that show it. It reads only the analysis.
- `bluebook-stryker`: the publicly reported Stryker wiper case (11 Mar 2026) at 1:100 scale, with an answer key and labelled assumptions. `docs/stryker-replay.md` walks the attack step by step: the findings that flag it, the three MAA policies the fix planner proposes, and the bulk-wipe detection, which a replay of the reported tempo fires in the first 5 minutes with under 3% of the fleet gone.
- `exmachina detections <snapshot>`: six KQL rules tailored to the tenant (EXM-D-001 to EXM-D-006). They watch bulk wipe, retire or delete by identities that can reach devices (5 devices in 5 minutes by default, `--bulk`), any such action by an MAA-excluded app, approver group membership changes, approver password or security info resets, Conditional Access policy changes, and new credentials on apps that can wipe devices. Each rule ships with a fire log and a quiet log of near misses, as KQL over an inline `datatable`, and CI checks both against a model of the rule. IntuneAuditLogs field names are not documented on Learn (V-031). ADR-027, docs/detections.md.
- EXM-R-010: an identity that can run scripts on, or deploy apps to, the primary device of a Global, Intune, Privileged Role or Privileged Authentication Administrator. Code there can take the admin's session, the chain Mandiant reported on 6 Nov 2024. Scripts count only on platforms they run on (platform scripts and Remediations on Windows, shell scripts on macOS). Identities that already hold one of those roles are left out. `bluebook-small` gains admin workstations and a packaging app with `DeviceManagementConfiguration.ReadWrite.All`.
- Fix planner engine (`internal/plan`, ADR-025). It chooses changes greedily, one at a time: add an MAA policy, remove an MAA exclusion, an app permission or an Intune role assignment, or make a standing role PIM-eligible. It proves each step by re-running the full analysis on a changed copy of the snapshot. It never imports the Graph client. The command that uses it comes in the next change.
- Fix planner engine (`internal/plan`, ADR-025). It chooses changes greedily, one at a time: add an MAA policy, remove an MAA exclusion, an app permission or an Intune role assignment, or make a standing role PIM-eligible. It proves each step by re-running the full analysis on a changed copy of the snapshot. It never imports the Graph client.
- `exmachina plan`: a fix planner (ADR-025, docs/fix-planner.md). It proposes the fewest changes it can find that remove unprotected destructive reach: add an MAA policy, remove an MAA exclusion, an app permission or an Intune role assignment, or make a standing role PIM-eligible. It proves each step by re-running the full analysis. `--changes` measures a hand-written change list (what-if). It is offline and read-only.
- README, "How this was built": how the AI-assisted process works and how its output is checked.
- EXM-R-009: a user who can wipe, retire, delete or run scripts on devices, and no enabled Conditional Access policy requires MFA for them on every app. The detail lists each policy that applies but leaves a gap (report-only, excluded apps, locations, a non-MFA alternative). Critical when the same user has EXM-R-001, high otherwise. Reported only when Conditional Access was collected (ADR-026). `bluebook-forged-key` gains a policy that leaves out one app, like the Company Portal gap Bureau Veritas reported.
- README "Limitations": no live-tenant run yet, unpublished Intune action strings (V-008), modelled scoping (V-011, V-012), worst-case approver takeover without Conditional Access (V-025), modelled Four Eyes, user-supplied MAA exclusions (V-017).
- README badges: CI, release, Go Reference, OpenSSF Scorecard, licence.
- `CONTRIBUTING.md`, and issue forms for wrong results and documentation corrections.
- OpenSSF Scorecard workflow (`.github/workflows/scorecard.yml`), weekly and on every push to main.
- Catalog check (V-008). Every analysis counts the tenant's Intune role definitions that use each action string in `catalogs/intune_actions.yaml`. If built-in role definitions exist but none uses a wipe, retire or delete string, the run warns and exits 3, instead of under-reporting reach through Intune roles. The JSON report has the result under `catalogCheck` (optional, so `report.v1.json` stays compatible). See docs/methodology.md, "Catalog check".
- Accepted risks (`--accepted-risks` on `report` and `stryker-test`, `accepted-risks` Action input). Each entry names a finding and principal (or `*`), a reason, an owner and an expiry at most a year away. Matching findings move to an "Accepted risks" section in every format and do not count towards `--fail-on`. SARIF keeps them as results with an external, accepted suppression. Expired or unused entries give warnings, and unknown fields are refused. The stored analysis is unchanged (ADR-022, docs/accepted-risks.md). JSON report: optional `accepted` (schema v1 stays compatible).
- Metamorphic tests, which need no answer key. Reach: shuffling the collected lists changes nothing; a principal that holds nothing changes nobody else; adding a role, app permission, owner or membership never lowers reach or lengthens a shortest path, and removing one never raises reach (60 random changes per fixture per relation, with a check that enough of them had an effect). Findings: an added MAA policy of any type never adds EXM-R-001 or raises a score.
- Scoring sensitivity test: ±20% random changes to the weights, 200 runs per fixture. The top 3 never change, and the largest lead overturned is 3.0 points. docs/methodology.md, "Sensitivity".
- `exmachina mcp <snapshot>`: a read-only Model Context Protocol server over stdio, so an assistant can query a snapshot's findings. Tools: `summary`, `list_findings`, `who_can`, `principal`, all annotated read-only and closed-world. It answers from the snapshot only; a test fails if `internal/mcpserver` links the Graph client, credentials or collectors. Its instructions tell the client that tenant names are data, not instructions. Uses the official Go SDK v1.9.1 (ADR-023, docs/mcp.md).
- Optional `conditional_access` collector (ADR-024). It reads Conditional Access policies with `Policy.Read.All` and keeps the parts that decide whether a policy requires MFA. Any other condition is kept by name. The analysis that uses it comes in the next change.
- Conditional Access context for approver takeover (EXM-F-017, ADR-024). Each password-only takeover names the enabled policies that require MFA for the approvers on every sign-in, and how many of them have a method registered. Severity is unchanged until a lab test. New verify items V-029 and V-030.
- `bluebook-forged-key` has one Conditional Access policy that counts and three decoys that do not (report-only, location-based, MFA or compliant device).

### Changed

- Conditional Access coverage moved to `internal/condaccess`, shared by EXM-F-017 and EXM-R-009.
- Snapshot schema version 2 adds the `conditional_access_policies` table. Version 1 snapshots, including those from v1.0.0, still open and verify.

### Fixed

- README status line: names v1.0.0, not the release candidate.
- BUILD_PLAN.md: removed two links to private pages that visitors cannot open.
- Release workflow: the provenance check now names and counts every file it verifies, and fails if the count differs from `checksums.txt`. `gh attestation verify` prints nothing on success without a terminal, so the v1.0.0 log could not show which files were checked. All 14 files of v1.0.0 verify (checked by hand, 2026-12-03).
- README, "Check build provenance": says what `gh attestation verify` prints, instead of a success message it shows only in a terminal.

### Changed

- docs/release-checklist.md: v1.0.0 release records (release workflow, release-smoke, README clean-room run on v1.0.0).
- docs/release-checklist.md, V-023: the third SARIF upload (a later commit, no new alerts), and the dismissal of all 41 fixture alerts as "used in tests" so the public repository shows no open code scanning alerts.

## [1.0.0] - 2026-12-03

First stable release of Session 1 (Know). Ex Machina is read-only: it never
writes to a tenant. It shows who can wipe, retire or delete devices or run code
on them through Intune and Entra, how many devices each identity can reach, and
every modelled way the Multi Admin Approval second key can be forged. Four Eyes
results are modelled, not proven.

Validated on synthetic BlueBook tenants; live-tenant validation is planned for v1.1.

Supersedes 1.0.0-rc.2. Everything since 1.0.0-rc.1:

### Added

- Fuzz tests (Go native fuzzing) for every parser of untrusted input:
  - the read-only guard's `$batch` check (whatever it allows reaches Graph as GET only);
  - Graph pages, `$batch` responses and error bodies;
  - replay files;
  - each catalog file;
  - `tenant.yaml` and `answer-key.yaml`;
  - `agents.yaml` and the MAA exclusions file;
  - a whole collection with one Graph response replaced.

  `scripts/fuzz.sh` runs them all; CI runs each for 10 seconds.
  - The targets check properties, not only that nothing panics: an accepted request is a GET or a checked `$batch` with no method-override header, nested batch or more than 20 requests; batch responses keep request order; every collector is reported, and a failed one carries its error; loaded scoring weights are in [0,1] and sum to 1. A new target fuzzes the outer method, URL and headers.
  - `scripts/fuzz.sh` stops if a package does not build, instead of skipping its targets.
- Scale test.
  - `exmachina fixtures large --out <dir>` generates a synthetic tenant of 100,000 devices and 20,000 users (`--users`, `--devices-per-user` and `--regions` change the size). It is never committed.
  - `scripts/scale.sh` measures wall time and peak memory for collect, analyze and report.
  - Against main, it also compares the JSON reports (without run-specific fields) and warns if the answers changed. The large tenant includes an assignment scoped to a user group, so the primary-user path is measured too.
  - A failed final sync of a new snapshot (ADR-018) now fails `collect` and `stryker-test` before any success is printed.
  - A new CI job compares each pull request with its base on the same runner. It warns, without failing, when a stage is more than 1.5 times slower or uses 1.3 times the memory.
  - Results are in docs/performance.md.
- Tests for behaviour that had none. Coverage is now 90.5% of statements, from 89.8%. CI writes coverage per package to the job summary.
  - Reach: a power held both standing and PIM-eligible is used through the standing grant, whatever order Graph lists them in. Mutation-checked: no earlier test failed when this rule was removed.
  - Reach: service principal kinds, direct holders, principal lookup.
  - Four Eyes: approver flags (disabled, agent user, no registration details), the per-approver warnings, and how an adder's route is described.
  - graphhttp:
    - cancellation during a retry wait;
    - `$batch` envelope failures;
    - `IsStatus` through wrapping;
    - a recorded 404 replays as the same 404;
    - a failed recording write is an error.
  - Reports: every listed `--format` renders, and the diff's change lines.
- `docs/blog/who-can-wipe-your-fleet.md`: a draft blog post for the repo owner to review. It is not published or linked from the site.
- Site hardening (security review, 2026-12-02): the Docs renderer shows raw HTML as text and turns any link scheme other than https: and mailto: into a dead link; a Content-Security-Policy allows only the site's own scripts, styles and data; a page that fails to render shows a message and keeps the navigation; report.json is checked for its top-level shape; finding links are made only for real finding IDs; the graph layout no longer spreads large arrays into Math.max.
- Site pages.
  - `#/how-it-works`: a pipeline diagram (Graph, collect, snapshot, analyze, report) with a text alternative and one section per step.
  - `#/compare`: a sourced comparison with Maester, IntuneAccess, BloodHound CE + AzureHound and native Intune MAA (`site/src/compare.ts`, read 2026-12-02).
  - The site's accessibility gate is now a Lighthouse score of 100 on every page, in light and dark mode (it was 0.90). All 12 pages score 100.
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
- README: one install block per platform that downloads a release, verifies its signature and checksum, unpacks it and runs `stryker-test --replay` on a synthetic fixture from the same release. The steps were already there for verifying; downloading, unpacking and running were not.
- `readme-check` workflow (run by hand for a release): runs those README blocks, as written, on fresh Linux, macOS and Windows runners (`scripts/readme_check.py`). A repository test keeps the lines it depends on in place.
- `pages` workflow: builds the site and deploys it to GitHub Pages on every push to main.
- Release: GitHub artifact attestations. The release workflow attests SLSA build provenance for every file in `checksums.txt` (`actions/attest-build-provenance` v4.2.2) and runs `gh attestation verify` on each one before it publishes. The README shows how to check it; release-smoke checks it on Linux and macOS.
- `code-scanning-check` workflow (run by hand, V-023): uploads the Action's SARIF for the synthetic forged-key fixture to this repository's code scanning.
- Site: the roadmap marks Session 1 as shipped, and the home page and roadmap say what v1.0 was validated on.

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
- Performance at 100,000 devices (docs/performance.md):
  - `collect` is 37% faster. A new snapshot is synced once, when it is closed, instead of after every 1,000 records.
  - `analyze` peak memory is down 62%, from 765 MB to 292 MB. Devices per user are stored as index lists, not fleet-sized bitsets, and Intune scopes are built in place.
- README rewritten.
  - A one-line hook, a quick start, and a table of every finding ID.
  - A sourced comparison with Maester, IntuneAccess, BloodHound CE/AzureHound and native Intune MAA (read 2026-12-02).
  - A safety section and the roadmap.
  - The demo image (`docs/img/stryker-test.svg`) is rendered from the golden report by `TestDemoSVG`, which fails when the image is stale. `TestReadmeListsEveryFinding` keeps the finding table in step with the catalog.
- Unit tests are now kept off the network two ways. Every package with tests has a `TestMain` that replaces `http.DefaultTransport` with one that refuses every dial and fails the run (`internal/nonet`; a test proves it catches a request, and `internal/repocheck` checks every test package has the guard). On Linux, CI runs `go test` in a network namespace with only loopback up (`scripts/offline-test.sh`).
- A repository test keeps macOS runners to release workflows (a `v*` tag or a manual run), never pull requests or branch pushes.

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
- M11 (real lab tenant run) is accepted as open for v1.0 and moves to v1.1 (BUILD_PLAN.md §1.18, docs/m11-lab-run.md). The README, the site and these notes say so.
- docs/release-checklist.md records the v1.0 checks: the gitleaks scan, the fixture GUID check, the code scanning check (V-023), and the README clean-room run.

### Removed

- Two unused Reach accessors, `Grants.MemberOf` and `Fleet.Device`.
- `--beta-ok`. It was never read: collection always used beta where Intune needs it. Reports now show which collectors used beta instead (owner decision, 2026-12-01).

### Fixed

- Stored analysis reuse (independent review, 2026-12-02):
  - `report`, `diff` and `export` reused the analysis stored in a snapshot without checking it. Editing its findings made `report --fail-on` pass, and data edited after collection went unnoticed. A stored analysis now carries a SHA-256 and is analyzed again if it does not match. The collected data is checked against its seal before any reuse.
  - Development builds (version `dev`, or `+dirty`) no longer reuse a stored analysis. A build without ldflags reports the module version from the Go build info.
  - A database error while reading the stored analysis's hash is now reported as itself, not as an edited analysis. A missing hash still counts as edited.
  - ADR-007 has an amendment, and the threat model gains T10.
- Fixture specs: a `{a..b}` range ending at the largest integer never finished expanding (the loop counter overflowed), and a huge one exhausted memory. Ranges are now limited to 1,000,000 values. Found while writing the fuzz tests. A review then showed the cap still allowed `{MaxInt-1..MaxInt}`; the loop now counts values instead of comparing with the end. A whole spec may expand to at most 2,000,000 names, checked before anything is expanded, so many large ranges cannot exhaust memory either.
- Scoring catalog: a NaN weight was accepted, because every comparison with NaN is false. It is now refused.
- Terminal output stays within its 100 columns. The "Graph" API-version line and Four Eyes coverage details now wrap. `TestTerminalFitsWidth` checks the report and the diff on every fixture.
- Site roadmap: Session 1's status said `v1.0.0-rc.1`; it now says `v1.0.0-rc.2`.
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
- Graph client (independent review, 2026-12-02):
  - Local failures were retried up to 7 times with backoff, resending the request each time: a token error, a response over 64 MiB, a recording that could not be written. Now only network and server failures are retried.
  - Requests had no timeout, so a stalled connection could hang `collect`. A response must start within 2 minutes, and a request ends after 5 minutes and is then retried.
  - Follow-up review: a request missing from a replay recording is no longer retried. A response over 64 MiB is no longer written to the recording before the client refuses it. Because token errors are not retried any more, the GitHub OIDC token request (`--auth github-oidc`) now retries a network error, a 429 or a 5xx itself, at most 3 attempts; a 403 still fails at once.
  - Egress review: `graphhttp.LiveTransport` now returns the read-only guard itself, so even code that uses it directly cannot send a write. Sign-in is pinned to the public cloud, so `AZURE_AUTHORITY_HOST` in the environment can no longer send the certificate or OIDC assertion to another host. The GitHub OIDC token request no longer follows redirects.
- Release workflow (independent review, 2026-12-02):
  - The gate ran `go test` in the job that holds `id-token: write`, so any test or dependency could mint the signing token. The gate is now its own job with read-only permissions, and the signing job needs it.
  - The release build used `setup-go`'s cache, which other workflows on main write (the site job runs `npm ci`). Both release jobs now build with no cache.
- Docs (independent review, 2026-12-02):
  - The weekly workflow in `docs/github-action.md` took the last completed run of any branch as its baseline. If that run had failed before uploading a snapshot, the "fail on new findings" step was skipped, and the job still passed. It now uses the last successful run on the default branch, and fails if that run's snapshot cannot be downloaded.
  - Follow-up review: requiring a successful run meant one failed comparison made every later run compare against an older baseline, and once that expired (30 days) the download failed every week. The baseline is now the newest unexpired snapshot from a default-branch run of this repository, whatever the run's result; an expired baseline is treated like the first run. The doc explains how a new finding, an expired baseline and a partial collection behave.
  - README: the Windows verification steps are now a PowerShell block, checked against v1.0.0-rc.2 in Windows PowerShell 5.1. The old note said to run the bash steps "the same way".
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

It contains the 1.0.0 entries above that were merged before this tag. Not for
production use.

## [1.0.0-rc.1] - 2026-12-01

Pre-release to test the release pipeline end to end: build, SBOMs, keyless
signing, the draft-verify-publish workflow, and the GitHub Action's download
and verify path. It contains the 1.0.0 entries above that were merged before
this tag. Not for production use.
