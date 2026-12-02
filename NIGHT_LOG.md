# Night log

Overnight autonomous run, started 2026-12-02. The newest entries are at the
bottom of "Log". The summary is kept current.

## Summary

1. **CI is blocked by GitHub billing since 06:52 UTC.** Every job fails before it starts, with "The job was not started because recent account payments have failed or your spending limit needs to be increased". So nothing has merged since #57. Every later PR passed the full gate locally and waits open for CI (see "Needs Daniel").
2. A1 done: **v1.0.0-rc.2** is a published pre-release, and the Action runs on ubuntu, windows and both macOS architectures. Every earlier release had empty notes; #52 fixed the cause.
3. B2 done: an independent review in 4 parts found 9 issues worth fixing. #54, #55, #56, #57 and #58 are merged. #59, #60, #61 and #62 are open, gated locally, and waiting for CI.
4. B3 done: 11 fuzz targets cover every parser of untrusted input. They found one hang: a fixture range ending at the largest integer looped forever. Fixed in #63 (open).
5. B4 done (#65): a generated 100,000-device tenant, measured per stage, and two hotspots fixed. `collect` is 37% faster (an fsync per commit), and `analyze` peak memory fell from 765 MB to 292 MB (a fleet-sized bitset per user). A new CI job compares every PR with main and warns on a regression.
6. B5 done (#66): new tests for behaviour that had none, raising coverage from 89.8% to 90.5%. One of them catches a mutation in PIM origin ranking that no earlier test caught. CI now writes coverage per package to the job summary.
7. C done:
   - #67 README overhaul: a reproducible demo SVG, a finding table kept in step with the catalog by a test, and a sourced comparison;
   - #68 blog draft, not published;
   - #69 site "How it works" and "Compare" pages. Every page scores Lighthouse accessibility 100, and the gate now requires it.

   Please review the comparison wording before merging.
8. One rule slip, already undone: merging #51 with `--delete-branch` deleted `night-rc2`. I restored it and stopped using that flag.

## Needs Daniel

- **GitHub Actions billing.** Fix the payment or spending limit (Settings → Billing and plans). Then land the queue, oldest first: #59, #60, #61, #62, #63, #65, #66, #67, #68, #69, then later PRs. #64 is this log.
  - Each PR conflicts on CHANGELOG.md once the one before it merges. Keep both sides; the entries are independent.
  - Re-run CI on each PR, then squash-merge.
  - Every PR passed the full gate on my machine: build, vet, gofmt, tidy, golangci-lint, `go test ./...` and `fixtures verify --all`. CI's `-race`, the Action replay, the release dry run, the site and the secret scan have not run on them yet.
- **Four Eyes ignores escalation for MAA adders and forgers** (review finding, design gap). The Four Eyes checks look at who can approve, add approvers or forge a second key directly. They do not follow a path where someone first gains such a role, for example a Groups Administrator who adds themselves to the approver group. Reach already models this kind of escalation. Should Four Eyes reuse it? That changes counts and wording, so I left it for you.
- **Catalog: an app-only route into role-assignable groups.** `RoleManagement.ReadWrite.Directory` combined with `GroupMember.ReadWrite.All` may let an app add members to a role-assignable group. The catalog cannot express "needs both" (`all_of`), and I could not confirm the semantics on Microsoft Learn tonight. Not changed; worth a verify-list entry.
- **Disabled principals are handled inconsistently.** Some findings skip disabled users and service principals, and some count them. Pick one rule (my suggestion: report them, marked "disabled", never count them toward device reach). This is a methodology decision.
- **Per-object 404 in collectors.** An object deleted between a list call and its per-object call (members, owners) fails the whole collector. It could be skipped and noted instead. That changes `collector_runs` semantics, so I left it.
- **The release-smoke `github-oidc` check calls Entra.** It sends a GitHub OIDC token to `login.microsoftonline.com/common` for a made-up app ID, and Entra answers `AADSTS70025`. No tenant and no Graph are involved, but it is a call to Microsoft's sign-in service. It ran twice tonight as part of A1 ("confirm the Action works end to end"). I will not run it again tonight. Keep it, or make it opt-in?
- **Merged branches piled up on GitHub.** I no longer delete branches after merging. Delete them when you like, or turn on "Automatically delete head branches" in the repo settings.

## Ideas for Daniel

(none yet)

## Log

### A1. v1.0.0-rc.2 (done)

- **#51:** CHANGELOG `## [1.0.0-rc.2]` section; this log. CI green, merged.
- **Tag `v1.0.0-rc.2`:** the release workflow passed (run 46818708796): gate, keyless signing, SBOMs, draft, self-verify, publish. It produced 16 assets and is marked pre-release.
- **release-smoke from the tag itself** (run 46819850854, `--ref v1.0.0-rc.2`, so it tests the Action exactly as pinned): all 5 jobs passed. Each of ubuntu, windows, macOS arm64 and macOS x64 shows cosign "Verified OK", its archive's checksum OK, `exmachina 1.0.0-rc.2`, a successful fixture run, and the OIDC fetch. An earlier run from `main` (46819725247), on the same commit, also passed.
- **Bug found: empty release notes on every release.**
  - `changelog.disable: true` made goreleaser skip its changelog step, and that step is the one that reads `--release-notes` (confirmed in goreleaser v2.20.3's `internal/pipe/changelog/changelog.go`).
  - **#52** (CI green, merged) drops the setting. The workflow now refuses to publish a draft whose notes lack the CHANGELOG section, and `TestGoreleaserConfig` guards the setting (mutation-checked).
- **Release notes edited by hand:** rc.2 now has its CHANGELOG section. rc.1 has its section plus a "Superseded by rc.2" notice explaining the macOS bug. The next tag gets its notes from the workflow.
- **Open:** the `v1.0.0-rc.2` tag predates #52, so its notes were filled in by hand. The automatic path is first used at the next tag.

### B2. Independent review (done; 4 PRs wait for CI)

Four subagents reviewed the code cold, with no access to my notes:
1. graphhttp, auth and collect;
2. reach and Four Eyes;
3. reports and export;
4. the CLI, the Action, the workflows and the store.

I checked each finding against the code before acting on it.

Fixed:

- **#54 (merged): read-only guard.** Three gaps, none of them a write that reached Graph. Each is now refused and has a test:
  - A request whose `Host` header names another server.
  - A GET with a body.
  - A `$batch` whose bytes on the wire could differ from what was checked. The guard now sends its own re-encoding of the checked envelope.
- **#55 (merged): EXM-F-017 missed roles held through groups.** Takeover analysis read direct membership only. It now uses transitive membership, and a role held by a group goes to its members. New BlueBook data: Hana, through Helpdesk-Team.
- **#56 (merged): output injection.** Tenant-controlled names could carry terminal escape codes, bidi overrides, Markdown links or GitHub workflow commands. They are now neutralized in terminal output, Markdown and stderr warnings. The Action stops workflow-command processing around the run, using a random token.
- **#57 (merged): file safety.**
  - `report`, `diff` and `export` had no overwrite check: `--out tenant.exm.db` would destroy the snapshot. They now refuse a snapshot path or any SQLite file, and write through a temp file plus rename.
  - `collect` and `stryker-test` refuse an existing snapshot path up front.
- **#58 (merged): reach paths.** A principal with two grants (for example an MAA-excluded app that also holds an Entra role) was shown only through its best-protected grant. Protection and standing now come from every grant on a path. Forged-key gains 3 findings (41 total).
- **#59 (open): seal consistency.** A stored analysis could be edited after collection and reused by `report`. It is now keyed to the snapshot hash and is reused only by release builds; a mismatch means re-analyze.
- **#60 (open): graphhttp.**
  - Errors that can never succeed (a bad request, a token failure, an oversize body) were retried. They now fail at once.
  - Requests could hang forever. There is now a 5-minute request timeout and a 2-minute header timeout.
- **#61 (open): release workflow.** Tests ran in the same job as keyless signing, with `id-token: write`. They now run in a separate read-only `gate` job, and the signing job needs it and uses no cache.
- **#62 (open): docs and the weekly workflow.**
  - The weekly diff's baseline could come from any branch. It now comes from the default branch, and a failed download fails the job.
  - The README gains a PowerShell verify block, tested on PS 5.1 against the rc.2 assets: "Verified OK", archive OK, and a tampered copy fails.

Rejected:

- **Hash the snapshot's meta table into the seal.** Both hashes are unkeyed. Anyone able to edit the file can recompute them, so this adds no protection. #59 instead closes the real gap: a stale analysis being reused.
- **Escape bare URLs in Markdown reports (GFM autolinks).** A tenant name that looks like a URL becomes a link, but the link text is the visible URL, so nothing is hidden. Low risk; escaping would make reports harder to read.

Left open: see the four review items under "Needs Daniel". Also not confirmed: whether the Action's artifact upload excludes the snapshot on Windows runners. The pattern is tested on Linux only.

### B3. Fuzz tests (done; #63 waits for CI)

- 11 targets, run in CI by a new `fuzz (short)` job (10s each). Run them locally with `scripts/fuzz.sh [time]`:
  - graphhttp: `$batch` guard, paging, `$batch` responses, error bodies, replay files;
  - catalog: each catalog file;
  - bluebook: `tenant.yaml`, `answer-key.yaml`;
  - collect: agents, MAA exclusions, and a whole collection with one Graph response replaced.
- The `$batch` target checks the hard-rule-1 property itself. Whatever bytes the caller sends, if the guard allows them, the body that reaches Graph is the guard's own encoding: GET only, no inner bodies, only checked keys, relative URLs.
- Each target ran for 60s locally: 219k to 729k executions per target, 0 failures.
- One bug found while writing them: `Expand("D-{0..9223372036854775807}")` looped forever, because the counter overflowed, and huge ranges exhausted memory. Ranges are now capped at 1,000,000 values, with a test.
- Gate (local): build, vet, gofmt, tidy, golangci-lint 0 issues, tests pass, fixtures 4/4 PASS, `scripts/fuzz.sh 2s` 11/11.

### B4. Scale test (done; #65 waits for CI)

- `exmachina fixtures large --out <dir>` generates bluebook-large:
  - 20,248 users and 100,000 devices;
  - 153 groups across 50 regions, each with a scope tag and a region-scoped helpdesk wipe role;
  - 35 Entra role assignments, 301 apps and 3 MAA policies.

  It takes 19 s, makes 109 MB of Graph JSON, and is never committed.
- Measured on Windows 11 (i7-11370H), median of 3 runs:

  | Stage | Before | After |
  |---|---|---|
  | collect | 21.2 s, 332 MB | 13.3 s, 340 MB |
  | analyze | 4.5 s, 765 MB | 4.0 s, 292 MB |

  Report takes 0.2–0.4 s, using the stored analysis.
- Hotspot 1: SQLite synced after every 1,000-record transaction, 70% of collect CPU. A new snapshot is now synced once, on close.
- Hotspot 2: each of 20,000 users had a fleet-sized bitset of 12.5 KB, and Intune scoping copied a full set per member user. Users now have index lists, and scopes are built in place.
- Same results: the 321-finding JSON report is byte-identical apart from timestamps and the file name, and the fixtures pass 4/4.
- `scripts/scale.sh` measures each stage. A new CI job, `scale test (100,000 devices)`, builds the PR and its base on the same runner and warns (never fails) past 1.5x time or 1.3x memory. It has never run in CI, because of billing. docs/performance.md has the method and the numbers.

### B5. Coverage (done; #66 waits for CI)

- Coverage before: reach 95.4%, foureyes 96.1%, graphhttp 88.9%, report 93.7%, total 89.8%. After: 98.0%, 98.5%, 91.9%, 95.1%, total 90.5%.
- The tests check behaviour, not lines:
  - PIM origin ranking in escalation. Mutation-checked: removing the rule failed only the new tests.
  - Approver flags and warnings.
  - Cancellation during `$batch` retry waits.
  - Recorded errors replay the same way.
  - A failed recording write is an error.
  - Every listed `--format` renders.
- Removed two unused accessors (`Grants.MemberOf`, `Fleet.Device`).
- The linux CI job now writes a per-package coverage table to the job summary. `shell: bash` keeps `pipefail` on, so `tee` cannot hide a failure.
- Lowest coverage left: `internal/version` at 0% (#59 adds its tests), then `internal/auth` at 77% and `catalog`/`store` at 82%. These are mostly error branches for files that cannot be read.

### C6. README overhaul (done; #67 waits for CI)

- New layout:
  - a hook in the first 5 lines;
  - a demo image;
  - quick start (offline fixture, then your own tenant);
  - a table of all 23 finding IDs;
  - "How it compares";
  - safety;
  - roadmap.
- The demo image, `docs/img/stryker-test.svg`, is a text SVG rendered from the golden forged-key report by `TestDemoSVG`.
  - Regenerate it with `go test ./internal/report -run TestDemoSVG -update`. The test fails if the image goes stale.
  - It uses no external fonts and has a title and description for screen readers.
  - I checked it visually in headless Chrome. The first render collapsed spaces; fixed.
- `TestReadmeListsEveryFinding` keeps the README table in step with `catalogs/findings.yaml` (mutation-checked).
- The comparison comes from a research subagent, and every cell has a source read on 2026-12-02:
  - Maester: MT.1096 checks that at least one MAA policy exists; MT.1103 checks Intune RBAC group protection.
  - IntuneAccess: Intune RBAC per admin; remote actions are "not part of the roadmap".
  - BloodHound: AzureHound collects no Intune data, and `AZExecuteCommand` is defined for Intune Administrator.
  - Microsoft Learn MAA page: quotes on self-approval and on excluded apps.

  I left out claims the research could not confirm, such as BloodHound CE's licence.
- Bug found on the way: the terminal report targets 100 columns, but the "Graph" line was about 164 columns, and some Four Eyes rows ran to 102–106. They now wrap, and `TestTerminalFitsWidth` checks every fixture and the diff.

### C7. Blog draft (done; #68 waits for CI)

- `docs/blog/who-can-wipe-your-fleet.md`, about 1,300 words, marked "Draft, not published". It covers:
  - Stryker;
  - the three routes to the wipe button;
  - four questions to ask about MAA;
  - a worked BlueBook example;
  - what to fix first;
  - limits;
  - how to try it.
- I fact-checked my own first draft and corrected:
  - Nathan's and Hal's "no brake" (it comes from retire having no policy; wipe is covered but forgeable);
  - Hal's scope;
  - three unsourced claims.

  "Notes for review" at the end lists what needs a citation before publishing.

### C8. Site pages (done; #69 waits for CI)

- `#/how-it-works`: a pipeline diagram (inline SVG, light and dark, with an accessible name and description) and one section per step.
- `#/compare`: the same sourced comparison as the README, with an accessible table and the sources listed.
- Lighthouse accessibility is 1.00 on all 12 routes in light and dark (24/24). The gate in `site/scripts/a11y.mjs` is now 1.00 (it was 0.90).
- Also fixed: the site roadmap still said rc.1.
