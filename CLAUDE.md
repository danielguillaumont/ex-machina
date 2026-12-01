# CLAUDE.md — Ex Machina

Instructions for Claude Code working in this repo. Read `BUILD_PLAN.md` first; it is the source of truth for scope, milestones and gates.

## What this is

Ex Machina shows who can turn the Microsoft Intune / Entra management plane into a weapon (wipe, retire, delete, run scripts, deploy apps), how many devices each identity can destroy, and every way the Multi Admin Approval (MAA) second key can be forged.
Tagline: **When your defense turns on you.**

The current target is **Session 1 = v1.0 (Know)**: read-only analysis, reports, BloodHound OpenGraph export, GitHub Action and site.

## Hard rules

1. **Read-only in Session 1.** Never add code that writes to a tenant. `internal/graphhttp` must refuse anything except `GET`, and `POST /$batch` whose inner requests are all `GET`. Never weaken that allowlist. Any change to it needs a test proving that writes are still refused.
2. **No invented API facts.** Do not guess Graph endpoints, fields, permission names, Intune `allowedResourceActions` or OpenGraph schema details. Check Microsoft Learn or Graph docs. If you can't verify something, implement it behind a clearly marked `// TODO(verify): <what and where to check>` and add it to `docs/verify-list.md`.
3. **Catalogs are data.** Permission-to-capability mappings live in `catalogs/*.yaml` with `source:` and `verified:` fields, never hard-coded in Go. Resolve Graph app permission GUIDs to names at runtime; never hard-code GUIDs.
4. **Fixtures first.** Every new collector, capability or finding gets BlueBook fixture data and an answer-key entry before (or with) the logic. Unit tests never touch the network; use replay mode.
5. **No secrets.** Never commit tokens, tenant IDs from real tenants, client secrets, certificates or `*.exm.db` snapshots. Real-tenant fixtures must be sanitized (replace IDs, names, UPNs and domains with BlueBook values).
6. **Commits and PRs: no Claude attribution.** Do not add `Co-Authored-By: Claude`, "Generated with Claude Code", or any similar attribution line to commit messages, PR titles or PR bodies. The repo owner is the only author.
7. **Never claim "proven" in Session 1.** Four Eyes checks are `status: modelled`. Only Session 2 lab evidence can upgrade them.
8. **Authorized use only.** Don't add features aimed at tenants the user doesn't own or administer (no stealth modes, no evasion, no token theft helpers).

## How to work

- Follow the milestone order in `BUILD_PLAN.md` §1.17. **One milestone = one branch = one PR.** Branch name: `m<N>-<short-name>` (e.g. `m4-reach-engine`).
- Before coding a milestone, write a short plan in the PR description: files to touch, fixtures to add, tests to write.
- Don't start the next milestone until the current gate is green in CI.
- Keep PRs reviewable. If one grows past roughly 800 changed lines (excluding fixtures and generated files), split it.
- When a decision has trade-offs (library choice, data model, scoring), write an ADR in `docs/adr/NNN-title.md`.
- Update `CHANGELOG.md` under `Unreleased` in every PR.

## Commands

```bash
go build ./...
go test ./... -race
golangci-lint run
go run ./cmd/exmachina fixtures verify --all       # BlueBook answer keys (CI gate)
go run ./cmd/exmachina stryker-test --replay fixtures/bluebook-forged-key
go run ./cmd/exmachina report <snap>.exm.db --format html --out report.html
cd site && npm ci && npm run build                  # site (M10+)
```

## Stack and conventions

- **Go** (latest stable). The module path matches the GitHub repo. `cobra` for the CLI. `azidentity` for credentials. Plain `net/http` with typed structs for Graph calls; don't pull in the full Graph SDK unless an ADR justifies it. `modernc.org/sqlite` (pure Go, no CGO).
- Format with `gofmt`/`goimports` and lint with `golangci-lint`. Errors are wrapped with context (`fmt.Errorf("collect groups: %w", err)`). No panics in library code.
- Logging uses `log/slog`. Never log tokens, credentials or full Graph response bodies at info level.
- Concurrency stays bounded with worker pools for collectors, and respects `Retry-After`.
- HTML reports use `html/template` and are fully self-contained via `go:embed`: no CDN, no external fonts.
- JSON report schema is versioned (`schemas/report.v1.json`). Breaking changes mean a new version.
- Finding IDs are stable: `EXM-R-###` (Reach) and `EXM-F-###` (Four Eyes). Each has `docs/findings/<ID>.md` covering what it is, why it matters, how it's derived, how to fix it, references, and status.
- Site: Vite + React + TypeScript + D3, data from the CI-generated report JSON. Accessible colours and keyboard navigation.

## Repo map

```
cmd/exmachina/        CLI
internal/auth         credentials + token claim decoding (self-audit, EXM-R-008)
internal/graphhttp    read-only client, paging, retry, $batch, record/replay
internal/collect      one collector per source
internal/store        SQLite snapshot schema
internal/model        node/edge kinds
internal/catalog      YAML catalog loader
internal/reach        capabilities, device counting, paths, scoring
internal/foureyes     MAA coverage + approval-defeat analysis
internal/findings     finding types and severity
internal/report       terminal/json/md/html/sarif
internal/opengraph    BloodHound OpenGraph export
catalogs/             permission → capability data (with sources)
fixtures/bluebook-*   synthetic tenants + answer-key.yaml
docs/                 methodology, threat model, permissions, findings, ADRs
site/                 project website
```

## Naming and theme

The theme is the film *Ex Machina*. Use it lightly and consistently, and never at the cost of clarity in code:
- **BlueBook** = synthetic test tenants (Nathan's company).
- **Sessions 1 to 5** = major versions (Caleb's interview sessions).
- Module names: Reach, Four Eyes, Hedwig, Watch, Caleb, Wuxi, Latency Lab, Phoenix, Range.
- Code identifiers stay descriptive (`reach.DeriveCapabilities`, not `ava.Awaken`).

## Writing style for docs and README

Short, plain sentences. Lead with the point. Specific numbers with units. No hype words. Cite sources for every claim about Microsoft behaviour or the Stryker incident ("as reported by…"), and date them.

## When unsure

Stop and ask rather than guessing on: Graph endpoint shapes, permission semantics, anything that could write to a tenant, scoring weights, and the public wording of findings.
