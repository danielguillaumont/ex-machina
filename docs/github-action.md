# GitHub Action

The Ex Machina Action runs `exmachina stryker-test` against your tenant from
a GitHub workflow. It is read-only. It signs in with OpenID Connect (OIDC)
workload identity federation (`--auth github-oidc`), so no client secret or
certificate is stored in GitHub, and it needs no login action or Azure
CLI.

It:

1. refuses to run in a public repository, unless you allow it;
2. downloads the Ex Machina release for the runner, then checks its cosign
   signature and checksum (the README's "Verify a release" steps);
3. signs in to Microsoft Entra with
   OIDC: for every token request, `exmachina` asks GitHub for a new OIDC
   token and exchanges it with Entra (see "How sign-in works");
4. collects, analyzes and writes the report files;
5. optionally diffs against last week's snapshot;
6. adds the Markdown report (and the diff) to the job summary;
7. uploads the reports, and optionally the snapshot, as workflow artifacts;
8. exits with exmachina's exit code.

## Keep the repository private

Reports, job summaries and snapshots show which identities can wipe your
devices and how to forge the second approval. That is an attacker's map
of your tenant.

GitHub lets anyone who is signed in and has read access to a repository
download its workflow artifacts (GitHub docs, "Downloading workflow
artifacts", read 2026-12-01). In a public repository, that is every
GitHub user. Workflow logs and job summaries of a public repository are
public too.

So the Action checks the repository's visibility first. In a public
repository it stops with an error, before it signs in or collects
anything, unless you set `allow-public-repo: true`. Run it in a private
repository with few readers instead. Only set `allow-public-repo` for
fixture data (`replay`), as this repository's own CI does.

## Setup

1. **Create the app registration** with the read-only permissions in
   [`permissions.md`](permissions.md), and grant admin consent. Check it
   from your machine first: `exmachina auth check`.
2. **Add a federated credential** to the app registration. In the Entra
   admin center, open the app, then **Certificates & secrets** >
   **Federated credentials** > **Add credential**, and pick the scenario
   **GitHub Actions deploying Azure resources**. Then:
   - Organization and Repository: the private repository that runs the
     Action.
   - Entity type: **Environment**, name `exmachina`. Then only jobs that
     use that environment can sign in as the app. Add protection rules to
     the environment (required reviewers, or the default branch only).
   - The portal fills in the issuer
     (`https://token.actions.githubusercontent.com`) and the audience
     (`api://AzureADTokenExchange`).

   Source: Microsoft Learn, "Configure an app to trust an external identity
   provider", GitHub Actions section (ms.date 2024-12-13, read 2026-12-01).
   Microsoft also recommends GitHub's immutable subjects, which use the
   repository's numeric IDs so that a renamed or recreated repository
   cannot match your credential ("Migrate GitHub Actions federated
   credentials to immutable subjects", ms.date 2026-07-28, read
   2026-12-01).
3. **Store the IDs as repository variables**, not secrets: they are not
   credentials. Settings > Secrets and variables > Actions > Variables:
   `EXMACHINA_TENANT_ID` and `EXMACHINA_CLIENT_ID`.
4. **Create the `exmachina` environment** (Settings > Environments).
5. Optional: commit your `maa-exclusions.yaml` and `agents.yaml`
   ([`permissions.md`](permissions.md)) to the repository.

The job needs `permissions: id-token: write`. Without it, GitHub does not
issue the OIDC token, and `exmachina` stops with an error that says so.

## Weekly run with a diff

Save as `.github/workflows/exmachina-weekly.yml`. Replace `<commit-sha>`
with the commit SHA of the release tag you use (see "Pin the Action").

```yaml
name: exmachina-weekly

on:
  schedule:
    - cron: "17 6 * * 1" # Mondays 06:17 UTC
  workflow_dispatch:

permissions:
  contents: read # check out maa-exclusions.yaml and agents.yaml
  actions: read # find and download last week's snapshot
  id-token: write # OIDC sign-in to Entra

jobs:
  exmachina:
    runs-on: ubuntu-latest
    environment: exmachina # the federated credential trusts this environment
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false

      # The baseline is the newest snapshot that has not expired, uploaded
      # by a run on the default branch of this repository. A run on another
      # branch or from a fork never is: it could upload a crafted snapshot.
      # A run that failed still counts if it uploaded one, so a new finding
      # fails one run, not every run until the baseline expires.
      - name: Download last week's snapshot
        env:
          GH_TOKEN: ${{ github.token }}
        run: |
          default_branch=$(gh repo view "$GITHUB_REPOSITORY" --json defaultBranchRef --jq .defaultBranchRef.name)
          run_id=$(gh api "repos/$GITHUB_REPOSITORY/actions/artifacts?name=exmachina-snapshot&per_page=100" \
            --jq "[.artifacts[] | select(.expired == false
                    and .workflow_run.head_branch == \"$default_branch\"
                    and .workflow_run.head_repository_id == .workflow_run.repository_id)]
                  | sort_by(.created_at) | last | .workflow_run.id // empty")
          if [ -z "$run_id" ]; then
            echo "::notice::No snapshot from an earlier run (first run, or the last one expired): this run sets the baseline."
            exit 0
          fi
          # A baseline that exists but cannot be downloaded fails the job,
          # rather than silently skipping the comparison below.
          gh run download "$run_id" --repo "$GITHUB_REPOSITORY" \
            --name exmachina-snapshot --dir "$RUNNER_TEMP/previous"
          echo "PREVIOUS=$RUNNER_TEMP/previous/exmachina.exm.db" >> "$GITHUB_ENV"

      - id: exm
        uses: danielguillaumont/ex-machina@<commit-sha> # v1.0.0
        with:
          tenant-id: ${{ vars.EXMACHINA_TENANT_ID }}
          client-id: ${{ vars.EXMACHINA_CLIENT_ID }}
          version: v1.0.0
          maa-exclusions: maa-exclusions.yaml
          previous-snapshot: ${{ env.PREVIOUS }}
          upload-snapshot: "true" # next week's diff needs it
          retention-days: "30"

      # Fail only on what got worse this week, not on known findings.
      - name: Fail on new high or critical findings
        if: env.PREVIOUS != ''
        env:
          EXM: ${{ steps.exm.outputs.exmachina }}
          SNAPSHOT: ${{ steps.exm.outputs.snapshot }}
        run: |
          "$EXM" diff "$PREVIOUS" "$SNAPSHOT" --fail-on high --format md > /dev/null
```

How the comparison behaves:

- **A new high or critical finding fails one run.** That run still uploads
  its snapshot, so next week's run compares against it and passes unless
  something else got worse. Fix the finding, or accept it, after the first
  failure.
- **An expired baseline** (no run for longer than `retention-days`, for
  example after GitHub disabled the schedule for inactivity) is treated like
  the first run: a notice, no comparison, and the run sets a new baseline.
- **A partial collection** uploads a snapshot that lacks what the failed
  collectors would have read. The next full run may then report findings
  from those collectors as new. That is a false alarm, not a missed one.

`fail-on` on the Action itself counts every finding, old and new. Use it
when you want a run to fail until the findings are fixed.

### Upload SARIF to code scanning (optional)

Code scanning is available for public repositories on GitHub.com, and for
organization-owned repositories with GitHub Code Security (GitHub docs,
code scanning availability note, read 2026-12-01). Add
`security-events: write` to the job's permissions, then:

```yaml
      - uses: github/codeql-action/upload-sarif@915412ff23e8b7659517e607487dbeae018f2934 # v4.39.5
        if: always() && steps.exm.outputs.sarif != ''
        with:
          sarif_file: ${{ steps.exm.outputs.sarif }}
          category: exmachina
```

Ex Machina findings are not about files, so each SARIF result points at
`exmachina/tenant`, line 1. Code scanning shows each finding as its own
alert at that path, with the finding ID as the rule, and Ex Machina's
severity. A later upload updates the same alerts instead of opening new
ones: each finding has its own fingerprint (ID, principal, capability, role
and target). Checked by uploading twice on this repository, 2026-12-03
(V-023 in [`verify-list.md`](verify-list.md)).

## Inputs

| Input | Default | Meaning |
|---|---|---|
| `tenant-id` | | Entra tenant ID. Required unless `replay` is set |
| `client-id` | | Application (client) ID of the app with the federated credential. Required unless `replay` is set |
| `version` | `latest` | Release to download, for example `v1.0.0`. Pin it for repeatable runs |
| `fail-on` | `none` | Fail when a finding is at or above `critical`, `high`, `medium` or `low` |
| `fail-on-experimental` | `false` | Let experimental findings (EXM-R-007) count towards `fail-on` |
| `threshold` | CLI default (10) | EXM-R-001 fleet share in percent |
| `maa-exclusions` | | Path to `maa-exclusions.yaml` in the repository |
| `agents` | | Path to `agents.yaml` in the repository |
| `accepted-risks` | | Path to an accepted-risks file in the repository. Matching findings are listed apart and do not count towards `fail-on` ([`accepted-risks.md`](accepted-risks.md)) |
| `formats` | `sarif,html` | Report files to write. `md` is added when `step-summary` is true |
| `previous-snapshot` | | Earlier snapshot of the same tenant. The diff goes to the job summary |
| `step-summary` | `true` | Put the Markdown report and the diff in the job summary |
| `artifact-name` | `exmachina` | Artifact name prefix: `<name>-report`, `<name>-snapshot` |
| `upload-snapshot` | `false` | Also upload the snapshot. It holds tenant data |
| `retention-days` | `30` | Days to keep the artifacts |
| `allow-public-repo` | `false` | Run in a public repository anyway |
| `replay` | | Collect from a BlueBook fixture instead of a tenant. No sign-in |
| `exmachina-path` | | Use this binary instead of downloading a release. Skips the signature check |
| `token` | `github.token` | Checks repository visibility and downloads the release |

## Outputs

| Output | Meaning |
|---|---|
| `exit-code` | 0 nothing at or above `fail-on`, 1 findings at or above it, 2 usage or auth error, 3 partial collection |
| `report-dir` | Directory with the report files |
| `sarif` | Path of the SARIF report, when `sarif` is in `formats` |
| `snapshot` | Path of the snapshot |
| `exmachina` | Path of the `exmachina` binary, for later steps |

## Pin the Action

Use the Action by the commit SHA of a release tag, not by the tag: a tag
can be moved to other code, a commit SHA cannot. Find the SHA with:

```bash
gh api repos/danielguillaumont/ex-machina/git/ref/tags/v1.0.0 --jq '.object.type + " " + .object.sha'
# For an annotated tag ("tag ..."), resolve it to the commit:
gh api repos/danielguillaumont/ex-machina/git/tags/<sha> --jq .object.sha
```

Set `version` to the same tag, so the binary matches the Action.

## How sign-in works

`--auth github-oidc` uses the Azure SDK's client assertion credential
(`azidentity.ClientAssertionCredential`). Its assertion is a GitHub OIDC
token, which `exmachina` fetches the way the Actions toolkit does: a `GET`
of `ACTIONS_ID_TOKEN_REQUEST_URL` with `&audience=api://AzureADTokenExchange`,
using `ACTIONS_ID_TOKEN_REQUEST_TOKEN` as the bearer token. GitHub sets both
variables only in jobs with `id-token: write`.

The SDK asks for a new assertion every time it requests a token from Entra,
including when the Graph token nears expiry. So a collection that runs past
the first token's lifetime (about 1 hour) signs in again with a fresh GitHub
token, instead of failing on an expired one. `TestGitHubOIDCFreshAssertionPerTokenRequest`
checks this against fake GitHub and Entra endpoints (V-028, resolved).

You can use `--auth github-oidc` in your own workflow steps too:

```bash
exmachina auth check --auth github-oidc --tenant "$TENANT_ID" --client-id "$CLIENT_ID"
```

On your own machine, use `--auth azcli`, `devicecode` or `cert` instead.

## Limits

- **Release download.** While the Ex Machina repository is private,
  workflows in other repositories cannot download its releases with
  `github.token`. Build the binary yourself and pass `exmachina-path`.
- **Runners.** GitHub-hosted Linux, macOS and Windows runners on x64 and
  arm64. The Action runs its scripts with `bash`, and uses `pwsh` to
  unpack the Windows archive.

## How the Action is tested

CI runs the Action from this repository on Linux and Windows on every pull
request, with a self-built binary and the `bluebook-forged-key` fixture
(`replay`). It checks a clean run, a run that must fail with
`fail-on: critical` and adds a diff, and a run without tenant inputs that
must stop. `internal/repocheck` checks that the Action uses OIDC only,
passes inputs to scripts only through environment variables, pins every
action by commit SHA, and keeps safe defaults. The download and signature
check run for real only once a release exists.
