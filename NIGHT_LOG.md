# Night log

Overnight autonomous run, started 2026-12-02. The newest entries are at the
bottom of "Log". The summary is kept current.

## Handoff (2026-12-02, 18:10 UTC): merging paused for a GitHub outage

Merging stopped at a clean point. GitHub Actions has a major outage ("Incident with Webhooks and Actions", githubstatus.com). From about 17:00 UTC no new workflow runs start, so no PR can get the checks the rulesets require. Nothing else merges today.

**Merged into main** (squash; each only after every check passed on its final commit): #59, #60, #61, #62, #63, #65, #66, #67, #68, #69, #81. Main is at `71fa657` (#81).

**Merged into session-2:** #70, #71, #72. session-2 is at `fd747fe` (#72).

**Still open, in merge order:**
1. **session-2:**
   - **#73**: already prepared. It has session-2 merged in, #72's squash commit absorbed, the local gate green, and it is retargeted to session-2 and pushed (`17767e2`). Its CI never ran, because the push and a close-and-reopen both fell in the outage. Close and reopen it again (or push an empty commit) to start CI.
   - **#74, #75**, in order. Each is still based on the previous stack branch.
   - **#76, #77** (Caleb), then **#78, #79, #80** (Hedwig).
2. **main: #64** (this log), last. It is 11 commits behind main: merge main in first.

**How each stacked PR is updated:**
- Merge the old base branch's final tip.
- Check that the base PR's squash commit has the same tree as that tip, then absorb it with `git merge -s ours <squash>`. This brings in nothing new and drops nothing.
- Merge `origin/session-2`, run the gate, `gh pr edit <n> --base session-2`, push, then wait for every check on that exact commit.
- Squash-merge with `gh pr merge <n> --squash --match-head-commit <sha>`.

GitHub does not retarget a PR when its base merges, because branches are never deleted, so the retarget is done by hand.

**Conflicts to expect (none changes behaviour):**
- CHANGELOG.md: keep both sides.
- `docs/verify-list.md`: keep #70's V2 table and add the new V2 rows.
- Caleb and Hedwig against Watch: a trial merge showed purely additive conflicts. Keep both sides, with a blank line between Go declarations:
  - one more CI step each in `ci.yml`;
  - one more `embed.FS` each in `catalogs/embed.go`;
  - one more command each in `cmd/exmachina/root.go`.

**To resume** (one line, in a new Claude Code session in the repo):

    claude "Resume the merge queue from NIGHT_LOG.md 'Handoff (2026-12-02)': one PR at a time, wait for every check on the exact pushed commit, squash-merge with --match-head-commit, go test -p 2, one gate at a time."

**Repository rules now in place** (rulesets, approved 2026-12-02):
- `protect main` requires 10 checks: build + test (linux, race), build + test (windows), golangci-lint, release dry run, action (replay, ubuntu-latest), action (replay, windows-latest), site (build, test, accessibility, preview), secret scan (full history), fuzz (short), scale test (100,000 devices).
- `protect session-2` requires the first 8.
- Both require the branch to be up to date, and block force pushes and deletion.
- The offline test namespace (#81) runs inside the required "build + test (linux, race)" check. It was checked in the #81 run log: "no network (loopback only)".

**What is left on docs/release-checklist.md:**
- Before going public. The repository is already public, so these became after-the-fact checks:
  - The full-history gitleaks scan runs in CI on every PR and passed on all of today's merges. The checklist also asks for a recorded result: version, date, commit count and findings.
  - Checked locally today: no `*.exm.db`, key, certificate or `.env` file in any of the 239 commits.
  - Every fixture identity uses a `bluebook.test` domain. The only `microsoft.com` hits are Graph paging URLs with generated IDs and one Learn link.
  - Still to tick: the generator check that every fixture GUID is generated, and the boxes themselves.
- After going public:
  - **owner:** enable GitHub Pages (source: GitHub Actions);
  - V-023, the SARIF upload to code scanning twice;
  - optional artifact attestations.
- The release itself:
  - M11 (lab tenant run) is done, or accepted as open;
  - a `## [1.0.0]` CHANGELOG section;
  - the site roadmap marks Session 1 as shipped;
  - the release workflow publishes `v1.0.0`;
  - `release-smoke` passes on every runner;
  - a stranger runs `stryker-test` from the README.

## Summary

1. **CI billing: resolved 2026-12-02** (the repository is now public). The main queue merged after it, apart from this log (#64). The Session 2 queue is paused at #73 by a GitHub Actions outage. See "Handoff" above.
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
8. D done, on the new `session-2` branch. PRs go into `session-2`, never `main`. Everything is offline and marked "proposed":
   - #70: the Session 2 plan, plus ADR-019 to ADR-021 for the write boundary. Writes go only in a separate `exmachina-lab` binary, every write must target an object in `scope.yaml`, runs are dry by default, a lab-size guard applies, and a ledger records every write. The ADRs need your review.
   - #71 to #75 (stacked): Watch. A rule format; 6 rules; an engine; a harness that fires each rule on its attack replay and keeps it quiet on a benign week; and KQL and Sigma export.
   - The Entra operation names are verified on Learn. The Intune names are not documented anywhere official, so they stay TODO(verify).
   - #76 and #77 (stacked): Caleb. Approver analytics with 6 findings (rubber-stamping, weak justifications, off-hours, fixed pairs, never rejects, unanswered queues), fixtures with answer keys, and CLI commands. **The thresholds are proposed and need your decision.**
   - #78 to #80 (stacked): Hedwig, read-only parts. A canary watcher that alerts on any remote action, a deleted canary or its own silence. It polls through the read-only Graph client and is tested on replay. Also a strict parser for Windows event exports and 3 scenarios with expected alerts. Microsoft documents neither the `actionName` values nor any wipe success event, so Hedwig alerts on every action and uses the one documented failure event (400).
9. E13 in progress: fresh-eyes reviews. Round 1 had three independent reviewers read the Session 2 code cold, one each for Hedwig, Watch and Caleb. They found 25 real issues, and I fixed them all on the existing PRs (#71 to #80), with a regression test for each. The ones that mattered most:
   - Hedwig could silently drop a finished wipe, and missed a canary that disappeared twice.
   - Watch's Sigma export could fire on every event, or on none, through an unverified field.
   - Caleb raised a high finding on an approver who approved once and rejected four times.

   Round 2 reviewed #65, #67, #69 and #70.
   - #65 (scale) had a real regression. The new end-of-collect fsync could fail silently, so `collect` reported success for a snapshot that was not on disk. Fixed and tested. The reach rewrite itself gives byte-identical answers.
   - #67 and #69: the README and site claims now match the code.
   - #70: the write-boundary ADRs gained 18 proposed stricter rules for your review.

   Round 3 reviewed the blog draft (#68) and my own earlier fixes (#59 to #63).
   - **#63's hang fix was incomplete.** The range cap still let `{MaxInt-1..MaxInt}` through, and that looped forever. Fixed properly now, with a 2,000,000-name budget per spec and fuzz targets that check real properties, not only that nothing panics.
   - #60, #62 and #59 got follow-up fixes. #61 checked out clean.
   - The blog and README now quote Stryker's own statement, with exact dates for both sources.

   Round 4 re-checked the round-1 fixes on Session 2 and #66's new tests.
   - Hedwig had another false negative. One malformed action entry made the whole device read fail, which hid a real wipe listed next to it. Fixed, along with 4 smaller gaps.
   - Watch: an empty `canary_devices` list silently turned off the wipe-on-canary rule. Such lists are now refused.
   - Caleb: two small identity fixes. #66: two weak tests strengthened.

   Round 5 audited every outbound network path and the site's security.
   - **No code path can write to a tenant.** Hardening was added to #60: the exported live transport is now the read-only guard itself, sign-in is pinned to the public cloud, and the OIDC fetch refuses redirects.
   - Site (#69): tenant names cannot inject script. The docs renderer, CSP and error handling were hardened.
10. **A second rule slip, round 5.** While checking that a new test fails without its fix, the reverted code sent about 4 unauthenticated HTTP requests to graph.microsoft.com (DELETE, PATCH, PUT, POST to a made-up device path, with no token). No tenant was reached: Graph refuses requests without a token. But it broke the no-network rule for tests. The test is now structural and cannot dial even if the fix is reverted, and I saved the lesson to memory.
11. One rule slip, already undone: merging #51 with `--delete-branch` deleted `night-rc2`. I restored it and stopped using that flag.

## Needs Daniel

- **New, 2026-12-02 (merge day):**
  - **Session 2 decisions are still open.** #70 to #72 were merged into session-2 as "proposed", as instructed. BUILD_PLAN.md §2.13 is still undecided:
    - a separate binary or a build tag;
    - the lab-size default;
    - whether `scope.yaml` is signed;
    - Watch as a service or as scheduled runs;
    - Caleb's data source.
  - **One merge-script slip, no harm done.** #71 was squash-merged while 3 of its 8 checks on the final commit were still running: the script read the PR head before GitHub had registered the push. All 8 passed afterwards. Every merge since has used the pushed commit and `--match-head-commit`, and the rulesets now enforce green checks.
  - **Low memory on this machine stopped background work twice.** Docker Desktop's WSL VM holds about 2.4 GB. Quit it before resuming, or start Claude Code with `CLAUDE_CODE_DISABLE_BG_SHELL_PRESSURE_REAP=1`.
  - **Pushes during the outage lost their CI events.** After it ends, check that #73 has a run on `17767e2`. If not, close and reopen it.
  - **Main has no CI run on `71fa657` (#81).** The push-to-main event after #81 was also lost in the outage. The PR run on the same tree passed all 10 checks. The next merge to main will run it again.

- **Resolved: CI billing.** The repository was made public on 2026-12-02. The original queue order for merging is kept below for the record; what merged and what is still open is under "Handoff". Merge order: #59, #60, #61, #62, #63, #65, #66, #67, #68, #69. #64 is this log.
  - Each PR conflicts on CHANGELOG.md once the one before it merges. Keep both sides; the entries are independent.
  - #63 and #65 also conflict in `.github/workflows/ci.yml`: each adds a job (fuzz, scale). Keep both. I trial-merged them: the build passes and the 100,000-device tenant still generates under #63's new per-spec name budget.
  - Re-run CI on each PR, then squash-merge.
  - Every PR passed the full gate on my machine: build, vet, gofmt, tidy, golangci-lint, `go test ./...` and `fixtures verify --all`. CI's `-race`, the Action replay, the release dry run, the site and the secret scan have not run on them yet.
- **Session 2 stack (into `session-2`, not main).** Merge #70 first. Then merge #71, #72, #73, #74 and #75 in order: each is based on the one before, and GitHub retargets the next one when its base merges. Before you merge, please decide on the open questions in BUILD_PLAN.md §2.13:
  - a separate binary or a build tag;
  - the lab-size default (25);
  - whether `scope.yaml` is signed;
  - Watch as a service or as scheduled runs;
  - Caleb's data source.

  Then merge #76 and #77 in order, then #78, #79 and #80 in order.
  - The Watch, Caleb and Hedwig stacks each start from `session-2`. Each one adds a line to `cmd/exmachina/root.go` (command registration), a CI step and a CHANGELOG entry. When the second and third stacks merge, those lines conflict. Keep both sides.
- **Watch exports after review (#74, #75): expect fewer runnable rules.**
  - A KQL query now fails closed on any unverified name it matches or groups on. So W-001 to W-003 (the Entra target column) and every Intune rule do not run until V2-004 and V2-007 are settled. Before, they ran and could silently match nothing.
  - The Sigma export now contains no rules, only a header that lists each rule and the name it is waiting for. Sigma cannot fail closed: a `TODO_VERIFY_` field is valid Sigma.
  - Please check that you agree with "refuse rather than guess" here. The candidate expressions are kept in the query comments.
- **Review notes in ADR-019 to ADR-021 (#70).** A security review of the write-boundary design found real gaps. Each ADR now ends with "Review notes (2026-12-02): proposed additions"; none is accepted.
  - The most important: never retry a write automatically. Session 1's client retries 502, 503 and 504, and copying that would send a wipe twice.
  - Scope-check object IDs in request bodies, not only paths.
  - Check the tenant on every token.
  - Make the ledger mandatory, at a fixed path, so a shell loop cannot reset the limits.
  - Treat an approval request as destructive.
- **Public wording changed in the README (#67) and site (#69), please check.** I corrected claims the code does not support:
  - "every identity" and "every way" became "the identities" and "the ways it models";
  - excluded apps are marked as coming from a file you supply;
  - "loads into BloodHound" became "writes JSON you upload";
  - the collector pool and the `--record` contents are described correctly.

  In the Stryker paragraph, I dropped the unsourced "One identity with Intune power was enough." Round 3 read both articles. The README, blog and threat model now quote Stryker's 8-K wording as BleepingComputer reported it ("no indication of ransomware or malware", 11 March 2026), date Security Affairs 17 March 2026, and give both device counts with their sources: about 80,000 from a source, and over 200,000 claimed by the attackers.
- **#67 and #69 say "tests and fuzzing check" the allowlist.** That becomes true when #63 (the fuzz tests) merges, so keep the queue order: #63 before #67 and #69.
- **Two behaviours to confirm (round 4).**
  - Hedwig's heartbeat is strict: a read exactly at the deadline still raises H-003. I kept that because it fails loud, but "within" could reasonably include the deadline.
  - Hedwig's agent events are not limited to the watch window, and the agent's device is not checked against the canary list. Both stay permissive, which alerts on more.
  - In Caleb, the weekend is the calendar day of the decision. With an overnight shift, 01:00 on Saturday after a Friday-night shift counts as off-hours. The docs now say so. Tell me if a shift should belong to the day it started.
- **Merge #70 first, for its references.** The Hedwig, Watch and Caleb PRs cite V2-002 to V2-005 in `docs/verify-list.md`. Those items exist only in #70.
- **Caleb: new proposed settings (#76).** `weekend: [saturday, sunday]` moved from code into `caleb.yaml`, and work hours may now wrap past midnight. C-001 and C-004 now need 5 approvals, not 5 decisions. These are scoring choices, still `status: proposed`.
- **Hedwig tuning (#78).** The heartbeat length and the poll interval are not set. They trade alert speed against Graph throttling. One choice is already made: a read that lands exactly on the deadline counts as silent, the stricter reading.
- **Hedwig facts that need one lab wipe (V2-002, V2-003).**
  - The real `actionName` strings.
  - Whether `$select=deviceActionResults` works.
  - Which Windows events log a wipe, a reset or an unenrollment that succeeds.

  Until then Hedwig alerts on every action, and the agent knows only the documented failure event 400.
- **Caleb thresholds (#76) are scoring decisions.** All the numbers live in `catalogs/caleb/caleb.yaml`, each with a reason, marked `status: proposed`:
  - 2-minute "fast" approvals, with half of all approvals that fast;
  - 3 weak or off-hours approvals;
  - a 60% requester share;
  - 10 decisions with no rejection;
  - 25% of requests expired;
  - work hours 07:00 to 19:00, in UTC by default.

  Every output says "proposed" until you change the status.
- **Watch: Intune audit operation names (V2-007).** Microsoft Learn does not list the IntuneAuditLogs `OperationName` values for wipe, retire, delete or MAA policy changes. A community post shows "wipe ManagedDevice". Until a lab confirms them with `IntuneAuditLogs | distinct OperationName`, the KQL for W-004 to W-006 holds `TODO_VERIFY_` tokens and will not run. That is deliberate: fail closed.
- **Four Eyes ignores escalation for MAA adders and forgers** (review finding, design gap). The Four Eyes checks look at who can approve, add approvers or forge a second key directly. They do not follow a path where someone first gains such a role, for example a Groups Administrator who adds themselves to the approver group. Reach already models this kind of escalation. Should Four Eyes reuse it? That changes counts and wording, so I left it for you.
- **Catalog: an app-only route into role-assignable groups.** `RoleManagement.ReadWrite.Directory` combined with `GroupMember.ReadWrite.All` may let an app add members to a role-assignable group. The catalog cannot express "needs both" (`all_of`), and I could not confirm the semantics on Microsoft Learn tonight. Not changed; worth a verify-list entry.
- **Disabled principals are handled inconsistently.** Some findings skip disabled users and service principals, and some count them. Pick one rule (my suggestion: report them, marked "disabled", never count them toward device reach). This is a methodology decision.
- **Per-object 404 in collectors.** An object deleted between a list call and its per-object call (members, owners) fails the whole collector. It could be skipped and noted instead. That changes `collector_runs` semantics, so I left it.
- **The release-smoke `github-oidc` check calls Entra.** It sends a GitHub OIDC token to `login.microsoftonline.com/common` for a made-up app ID, and Entra answers `AADSTS70025`. No tenant and no Graph are involved, but it is a call to Microsoft's sign-in service. It ran twice tonight as part of A1 ("confirm the Action works end to end"). I will not run it again tonight. Keep it, or make it opt-in?
- **Merged branches piled up on GitHub.** I no longer delete branches after merging. Delete them when you like, or turn on "Automatically delete head branches" in the repo settings.

## Ideas for Daniel

- **Harden the source guard test.** `TestNoHTTPOutsideGraphhttp` could also flag `http.Request{...}` literals, non-GET `http.Method*` constants, and `net` or `crypto/tls` imports outside graphhttp and auth. `LiveTransport` is guarded now, but the test is the second line of defence.

These are ideas only. Nothing here is built.

- **Hedwig attribution.** Beta Graph has `GET /deviceManagement/remoteActionAudits`, with the initiator's UPN, the action as an enum (`factoryReset`, `removeCompanyData`, `delete`) and the target device. An H-001 alert could say who sent the wipe. It is beta only, and the enum-to-action mapping is my inference (see `docs/research/hedwig-sources.md`).
- **Sigma field names.** logs.yaml notes that SigmaHQ's own `azure/auditlogs` rules mix field names (`properties.message`, `OperationName`, `ActivityDisplayName`). Choosing one, with a source, is needed before any Sigma rule can be exported.
- **Caleb's default ticket pattern is loose.** It accepts `ISO27001` and `SHA256`, and refuses `inc0012345`. A per-tenant pattern in the docs' quick start would help more than a smarter default.
- **Mutation checks.** Flipping each Caleb threshold from `>=` to `>` was a cheap and convincing test: all 7 mutants are caught now, and none were before. A small `make mutants` script over the threshold lines of Caleb, Watch and Reach could run in CI.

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

### D9. Session 2 plan and write-boundary ADRs (done; #70 into `session-2`, waits for CI)

- I created the `session-2` branch from main.
- BUILD_PLAN.md §2 is now a full plan:
  - goals, non-goals and the write boundary;
  - layout;
  - Range, Hedwig, Watch, Caleb and Four Eyes proven;
  - milestones M12 to M20 with gates;
  - open questions.
- The ADRs, all "proposed, needs Daniel's review":
  - ADR-019: a separate binary;
  - ADR-020: `scope.yaml`;
  - ADR-021: dry run, size guard, rate limits, ledger and STOP file.

  There is no write code anywhere.
- Six `V2-` verify-list items.
- I also added the missing ADR-018 (snapshot sync) to #65, which already cited it.

### D10. Watch, offline (done; #71 to #75 stacked into `session-2`, wait for CI)

- The work is split five ways to stay under about 800 lines each:
  1. the format and vocabulary;
  2. the engine;
  3. the harness, fixtures and CLI;
  4. the KQL export;
  5. the Sigma export.
- 6 rules, EXM-W-001 to 006, from precursor to impact.
- 3 replays with answer keys. `benign-week` is full of near misses, such as 5 wipes in 10 minutes and 1 second, and a `CANARY-010`.
- I mutation-checked the harness by hand, and it caught every change I made.
- A research subagent checked the facts. Each has a source, read 2026-12-02:
  - the Log Analytics tables;
  - the Entra activity names (verified);
  - the Sigma taxonomy and correlation spec.

  The Intune operation names are **not** documented (V2-007).
- The exports fail closed: an unknown name becomes a token that does not parse. Both exports are self-checked and compared with golden files in CI.
- Mistakes I caught on the way:
  - the first gate chain hid a gofmt failure, so I re-ran each step separately;
  - an invented Sigma tag namespace, which I removed;
  - a `panic` in library code, which I removed.

### D11. Caleb, offline (done; #76 and #77 stacked into `session-2`, wait for CI)

- Normalized MAA approval records. A self-approval record is refused, because Intune does not allow it.
- Per-approver statistics and 6 findings, EXM-C-001 to 006. All thresholds are data with reasons, `status: proposed`.
- Fixtures:
  - `rubber-stamp`: Ana raises C-001 to C-005, and the scripts policy raises C-006;
  - `healthy`: near misses on every threshold, with no findings.

  The edge tests check exact boundaries and time zones.
- `exmachina caleb verify` (CI) and `caleb analyze`.
- Split into two PRs to stay under about 800 lines.
- Things I caught: a fixture that sat exactly on the C-006 threshold, an unsourced Stryker remark in a catalog comment, and a test string that defeated the ticket regex.

### D12. Hedwig, read-only parts (done; #78 to #80 stacked into `session-2`, wait for CI)

- A research subagent read Learn first. Sources and dates are in `docs/research/hedwig-sources.md`.
  - `deviceActionResults` and the `actionState` enum are documented.
  - The values of `actionName` are not.
  - No success event exists for a wipe, a reset or an unenrollment. The only documented wipe event is the failure event 400 with the `./Vendor/MSFT/RemoteWipe/doWipe` URI.
- #78, the watcher.
  - It raises EXM-H-001 for any new action on a canary, H-002 when the record is deleted (404) and H-003 for silence.
  - It polls `GET /v1.0/deviceManagement/managedDevices/{id}` through the read-only client. Its interface has only `Get`, and the test drives the real client and allowlist on a replay transport.
  - Canary IDs must be GUIDs before they go into a URL.
  - Unknown action states count as live.
- #79, the agent. A strict event XML parser (no DTD, size caps), a sourced event catalog that raises H-004, and fuzz tests for both parsers. The fuzzer found no crash. While writing it I added an explicit refusal of the zero time.
- #80, the scenarios: `wipe-on-canary` fires H-001, H-002 and H-004; `quiet` raises nothing; `silent-watcher` raises H-003 once. Also `exmachina hedwig verify` (a CI step), `hedwig run` and `docs/hedwig.md`.
- Things I caught:
  - The quiet fixture's throttled read put the next good read exactly on the heartbeat deadline. I kept the strict rule and added a realistic retry to the fixture.
  - A branch-name clash made one commit land on the wrong local branch. I repointed the local branches before pushing; nothing pushed was rewritten.
- Split into 3 PRs to stay under about 800 lines. No enrollment, no writes and no network.

### E13. Fresh-eyes reviews (round 1 done; fixes pushed to #71 to #80)

Three reviewers each read one Session 2 stack cold, with the code but not my reasoning. Each fix is on the branch that owns the code, merged forward through its stack (no force-push), with a test that fails without it. Every branch passed the full gate again.

- **Hedwig (#78 to #80), 10 findings.**
  - A finished action with no last-update time, or one that started after watching began, counted as history. It now alerts unless every condition is certain.
  - A canary that came back and disappeared again raised no second alert.
  - Device IDs compared case-sensitively.
  - Polls outside the watch window, or a zero start time, gave bogus silence alerts. They are now errors.
  - The 64 KiB event cap was checked after decoding, so a 100 MB event used about 200 MB. It is now enforced while reading.
  - Unnamed `<Data>` and `<UserData>` were ignored.
  - The docs overstated the DTD refusal.
  - Smaller: symlinks, trailing JSON, duplicate H-004s from overlapping exports, and alert times that no test checked.
- **Watch (#71 to #75), 8 findings.**
  - Sigma did not fail closed. A `not` filter on an unmapped field would fire on every event.
  - Unverified raw names, and unverified matched columns, made runnable queries.
  - Sigma wildcards were not escaped. `MAA-*` would have matched the benign near miss.
  - KQL grouped thresholds case-sensitively; the engine does not.
  - Grouping by a field an event lacks lumped events together. `by` is now `actor` or `action` only.
  - Prop names allowed `//` and spaces.
- **Caleb (#76, #77), 7 findings.**
  - C-001 and C-004 judged approvers on 1 approval.
  - 5 boundary mutations survived every test; all are caught now.
  - Padded or zero-width names passed the self-approval check and split stats.
  - The weekend was hard-coded.
  - Verify ignored duplicates and unknown IDs.
  - An empty result encoded as `null`.
- Not fixed, by design or deferred:
  - The default ticket pattern is still loose (documented, and in Ideas).
  - The docs test for Caleb findings checks one way only.
  - Cross-stack V2 references resolve once #70 merges (Needs Daniel).
- Process note: the shell heredoc turned `\n` and `\u200b` escapes into real characters three more times tonight. Each was caught by the compiler or the linter. I now write edit scripts to files first.

### E13. Fresh-eyes reviews, round 2 (done; fixes pushed to #65, #67, #69, #70)

- **#65 scale, 4 findings.**
  - The fsync that ADR-018 moved into `Store.Close` ran in a deferred close whose error was dropped, so `collect` and `stryker-test` printed success and exited 0 for a snapshot that may not be on disk. Both now close explicitly and check the error before printing. A test forces the failure. `Close` is idempotent.
  - The scale job never compared answers. Against main, it now diffs the JSON reports without run-specific fields and warns on any change.
  - The large tenant now has a user-group-scoped assignment, so the primary-user path runs at scale.
  - ADR-018's crash argument was wrong: with sync off, the seal is not last on disk. The real protection is the hash recheck on every analysis, which I verified (`analyze.go:66`).
  - What the reviewer confirmed: the reach rewrite matched the old code on 300 random fleets, and reports on the 100,000-device tenant are byte-identical to main's apart from names and times.
- **#67 README and #69 site, 7 findings.** Overclaims ("every"), excluded apps without the file caveat, "loads" for a JSON export, the collector pool, and `--record` contents. Licences and MT.1103 now have direct sources: I checked them with `gh api`, and BloodHound CE is Apache-2.0, not just "open source". Every other command, flag, exit code, finding ID and count checked out. Site tests pass 39 of 39, and accessibility is 1.00 on every page.
- **#70 ADRs, 12 findings plus 4 contradictions.** Recorded as proposed review notes (see Needs Daniel). BUILD_PLAN §2.3 gained the STOP-file row, and the M15 gate now points at ADR-021's full refusal list instead of a shorter copy.

### E13. Fresh-eyes reviews, round 3 (done; fixes pushed to #59, #60, #62, #63, #67, #68)

- **#68 blog draft, 9 findings.**
  - The Stryker facts are now attributed and dated. Stryker said "no indication of ransomware or malware" (BleepingComputer, 11 March 2026). The device counts are about 80,000 from a source and over 200,000 claimed by the attackers (Security Affairs, 17 March 2026). The post says the facts are contested.
  - I checked both articles myself. The README (#67) and the threat model now carry the same wording and dates.
  - Each Microsoft claim now links to a Learn page already cited in the catalogs.
  - Two claims are hedged to match the tool's own weakest-reading model:
    - "can approve as them" became "may be able to" (V-025);
    - a new approver account may also need an Intune licence, which the tool does not model.
  - Other corrections:
    - the scope-tag sentence applies only to scoped assignments;
    - the client allows GETs and all-GET batches, not only GETs;
    - Autopatch's delete power comes from Intune Administrator;
    - the 17 s figure is a median of 3 replay runs.
  - A publishing note says the repo is private, so the links and clone command do not work yet.
  - The reviewer confirmed that the doomsday sample output matches the real output exactly, and that the post never claims "proven".
- **#63 fuzz: the hang it claimed to fix was still there.**
  - The cap checked `hi-lo`, so `{MaxInt-1..MaxInt}` (2 values) passed it and then looped forever. The loop now counts values.
  - The cap was per range, so 1,000 ranges of 1,000,000 values could still exhaust memory. `Resolve` now counts every range in the spec first (by reflection, so new fields are covered), with a limit of 2,000,000 names.
  - A NaN scoring weight was accepted. It is now refused.
  - The fuzz targets now assert properties:
    - accepted requests carry no method-override header, nested batch or more than 20 inner requests;
    - a new target fuzzes the outer method, URL and header;
    - batch responses keep request order;
    - every collector is reported, and a failed one has an error;
    - loaded weights are valid.
  - A mutation check: with the batch header guard deleted, the fuzz seed corpus now fails.
  - `fuzz.sh` no longer hides a package that does not build.
- **#60 retry, 3 findings.**
  - Replay misses were retried 7 times. They now fail at once.
  - Oversized responses were written to the recording before being refused. They no longer are.
  - Since #60 stopped retrying token errors, one GitHub 5xx failed a collector. The GitHub OIDC token request now retries 429, 5xx and network errors (3 attempts), and a 403 fails at once.
- **#62 weekly workflow.**
  - Requiring a *successful* baseline run meant one failed comparison froze the baseline, and once that expired after 30 days, the job failed every week.
  - The baseline is now the newest unexpired snapshot from a default-branch, same-repository run, found with the artifacts API. I ran the step against this repo to check both paths.
  - The doc explains how a new finding, an expired baseline and a partial collection behave.
- **#59:** a database error while reading the analysis hash was reported as "analysis changed". It is now reported as itself; a missing hash still counts as changed.
- **#61:** confirmed correct and complete.
- Process note: one commit on #60 was pushed before lint finished (a `cancelled` spelling). It was fixed in the next commit. Commits now go through a gate script that stops on the first failure.

### E13. Fresh-eyes reviews, round 4 (done; fixes pushed to #66, #71 to #80)

- **Hedwig (#78 to #80), 5 fixes, each with a test that fails without it.**
  - A malformed `deviceActionResults` entry (Graph's zero time `0001-01-01`, no name, or a time that does not parse) made `ParseDevice` refuse the whole device. The poll became an error, so a real wipe next to it never alerted; only H-003 fired, an hour later, blaming the watcher. Malformed entries are now kept, and they alert.
  - An action first seen as history (finished before the watch) that came back live, with the same name and start time, was silent. It now alerts.
  - A `<Data>` name used twice overwrote the first value, which could drop the wipe payload. Both values are now kept.
  - The agent dedup key now includes the computer and the time. Record IDs repeat across computers, and after a log clear, which is what a reset does.
  - An empty canary list, and two canaries with the same name, are refused.
- **Watch (#71 to #75), 3 fixes.**
  - An empty, null or padded params list was accepted, so EXM-W-006 (wipe on a canary) never fired, while the exports refused the same list. Such lists are now refused, along with invisible characters.
  - The `exm_` prefix is reserved, so a list name cannot shadow a KQL column the export adds.
  - The Sigma export now uses a field's Sigma name only when it equals that field's *verified* Log Analytics column. Before, any mapped name was used, verified or not. No exported rule changes today.
- **Caleb (#76, #77), 2 fixes.** Request IDs that differ only in case now count as duplicates. Names not in Unicode NFC form are refused, so `José` cannot appear twice (precomposed and decomposed) and slip past the self-approval check. This uses `golang.org/x/text`, which was already in the module graph; it moved from indirect to direct.
- **#66 coverage tests.** The reviewer ran 15 mutants, and the new tests killed 14; 10 of those 14 survived the old tests.
  - The survivor showed that `TestSleepContextStopsOnCancel` canceled only *before* the call. It now also cancels during the wait, and kills that mutant (checked with a test overlay).
  - `TestAdderVia` could pass while checking nothing. It now fails if either expected adder is missing.
- The gate script caught a lint issue before commit this round, as intended.

### E13. Fresh-eyes reviews, round 5 (done; fixes pushed to #60 and #69)

- **Egress audit across all four trees (Session 1 and Session 2): clean.**
  - Every Graph request goes through the client from `graphhttp.New`, behind `readOnlyTransport`, with redirects off.
  - A tenant can steer `@odata.nextLink`, but the host, scheme and method checks hold.
  - No non-test code imports `os/exec`, `net` or `crypto/tls`.
  - Hedwig, Watch and Caleb read only local files and the GET-only Getter.
  - The workflows have no step that writes to a tenant.
  - Three latent items were fixed in #60, each with a test that fails without it:
    - `graphhttp.LiveTransport()` was exported and returned a raw transport. A future caller could have sent a DELETE directly. It now returns the guard itself.
    - azidentity reads `AZURE_AUTHORITY_HOST` when no cloud is set (I confirmed this in its source), so an earlier workflow step could send the certificate or OIDC assertion to another host. Sign-in is now pinned to `cloud.AzurePublic`. The test sets the variable to an `.invalid` host and records where requests go.
    - The GitHub OIDC fetch no longer follows redirects.
- **The rule slip** is described in the summary, item 10. Graph saw unauthenticated requests only, and no tenant was touched.
- **Site security (#69).**
  - Tenant names cannot inject script: they reach the DOM only as React text, SVG text or `aria-label`.
  - The docs renderer passed raw HTML and `javascript:` links into `innerHTML`. Only merged repo docs could reach it, but it is fixed: raw HTML now shows as text, and only `https:` and `mailto:` links survive.
  - Also added:
    - a Content-Security-Policy (`default-src 'self'`). I checked that pages still render with data under it, using headless Chrome against the built site.
    - a page error boundary, so bad data no longer blanks the whole site;
    - a top-level shape check on `report.json`;
    - finding links only for real `EXM-[RF]-###` IDs;
    - no more `Math.max(...spread)` on large graphs.
  - Results: 45 site tests pass, and accessibility is still 1.00 on every page.
- **Left as ideas:**
  - the source guard test (`TestNoHTTPOutsideGraphhttp`) could also flag `http.Request` literals, non-GET method constants and `net`/`crypto/tls` imports;
  - `AZURE_REGIONAL_AUTHORITY_NAME` can make MSAL call IMDS;
  - site node IDs can collide (a principal named `fleet`, two approver groups with one name).
