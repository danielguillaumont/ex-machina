# Ex Machina

[![ci](https://github.com/danielguillaumont/ex-machina/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/danielguillaumont/ex-machina/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/danielguillaumont/ex-machina)](https://github.com/danielguillaumont/ex-machina/releases)
[![Go Reference](https://pkg.go.dev/badge/github.com/danielguillaumont/ex-machina.svg)](https://pkg.go.dev/github.com/danielguillaumont/ex-machina)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/danielguillaumont/ex-machina/badge)](https://scorecard.dev/viewer/?uri=github.com/danielguillaumont/ex-machina)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

> **When your defense turns on you.** Ex Machina finds the identities that can wipe your fleet through Microsoft Intune, counts the devices each one could destroy, and shows the ways it models for such an identity to supply the Multi Admin Approval second key itself. Read-only, one command, offline report.

![exmachina stryker-test on a synthetic tenant: two identities can wipe devices and forge the MAA second key](docs/img/stryker-test.svg)

The image above is a real run on a synthetic tenant. `go test ./internal/report -run TestDemoSVG -update` regenerates it, and the test fails if it goes stale.

> **Status:** `v1.3.1` (22 December 2026) is the current signed release. See
> [`CHANGELOG.md`](CHANGELOG.md) for what has shipped and
> [`BUILD_PLAN.md`](BUILD_PLAN.md) for scope. Read [Limitations](#limitations)
> before you rely on a result.
>
> **Tested on:** six synthetic BlueBook tenants with hand-written answer keys
> ([accuracy](docs/evaluation.md)), and one real lab tenant (two runs on
> 2026-12-22, 0 devices enrolled; 13 findings, all hand-checked, no false
> positives). Device counts have not yet been checked on a real tenant.
> [Case study of the live run](docs/case-study-live-run.md).

## Why

On 11 March 2026, attackers reportedly used Intune's own remote wipe to erase
tens of thousands of Stryker devices. Stryker said it had "no indication of
ransomware or malware" (as quoted by
[BleepingComputer](https://www.bleepingcomputer.com/news/security/medtech-giant-stryker-offline-after-iran-linked-wiper-malware-attack/),
11 March 2026, and
[Security Affairs](https://securityaffairs.com/189535/hacking/attack-on-stryker-s-microsoft-environment-wiped-employee-devices-without-malware.html),
17 March 2026). Reports differ on the details, including the number of
devices; see the [threat model](docs/threat-model.md).

[`docs/stryker-replay.md`](docs/stryker-replay.md) rebuilds the reported case
as a test tenant and walks it step by step: the findings that flag it, the
three changes that stop it, and an alert that fires in the first 5 minutes.

Ex Machina answers two questions for your tenant:

1. **Reach:** which identities can wipe, retire, delete, run scripts on or deploy apps to your devices? How many devices, by which path?
2. **Four Eyes:** if Multi Admin Approval (MAA) protects those actions, can an attacker supply the second approval themselves?

## Quick start

Try it without a tenant. It runs on a synthetic BlueBook fixture, entirely offline.

```bash
git clone https://github.com/danielguillaumont/ex-machina && cd ex-machina
go run ./cmd/exmachina stryker-test --replay fixtures/bluebook-forged-key
```

On your own tenant, with a [release binary](#install):

1. Grant the read-only permissions in [`docs/permissions.md`](docs/permissions.md).
2. Run:

   ```bash
   exmachina auth check      # sign in; lists your token's permissions and warns on any write permission
   exmachina stryker-test    # collect, analyze, print the doomsday list; writes exmachina-report.html
   ```

`stryker-test` keeps the snapshot (`exmachina-<UTC time>.exm.db`). It holds
your tenant's directory data, so keep it private. To run weekly in GitHub
Actions with OIDC sign-in and no stored secret, use the
[GitHub Action](docs/github-action.md).

## What it finds

Each finding has a stable ID and a page in [`docs/findings/`](docs/findings/README.md):
what it is, why it matters, how it is derived, and how to fix it.

| ID | Severity | Finding |
|---|---|---|
| [EXM-R-001](docs/findings/EXM-R-001.md) | critical | An identity can wipe, retire or delete at least the threshold share of the fleet (default 10%) with no MAA protection |
| [EXM-R-002](docs/findings/EXM-R-002.md) | high | An app-only identity holds a destructive capability: no human sign-in needed |
| [EXM-R-003](docs/findings/EXM-R-003.md) | high | Self-grant escalation: an identity can give itself a destructive capability |
| [EXM-R-004](docs/findings/EXM-R-004.md) | high | Personal devices fall inside a destructive blast radius |
| [EXM-R-005](docs/findings/EXM-R-005.md) | high | Standing (non-PIM) Global Administrator or Intune Administrator assignments |
| [EXM-R-006](docs/findings/EXM-R-006.md) | medium | An Intune role assignment is scoped to all devices or all users |
| [EXM-R-007](docs/findings/EXM-R-007.md) | medium | An AI agent identity holds a destructive capability (experimental) |
| [EXM-R-008](docs/findings/EXM-R-008.md) | medium | Ex Machina's own token holds write permissions |
| [EXM-R-009](docs/findings/EXM-R-009.md) | high | An admin who can wipe devices can sign in without MFA to some apps; critical when the same admin has EXM-R-001 (needs Conditional Access) |
| [EXM-R-010](docs/findings/EXM-R-010.md) | high | An identity can run code on the primary device of a Global, Intune, Privileged Role or Privileged Authentication Administrator |
| [EXM-R-011](docs/findings/EXM-R-011.md) | high | A GitHub Actions workflow or other outside workload can get a token for an app that can wipe devices, with no secret to steal |
| [EXM-R-012](docs/findings/EXM-R-012.md) | high | A PIM-eligible admin can activate a role that wipes devices with no approval |
| [EXM-R-013](docs/findings/EXM-R-013.md) | medium | An account that has not signed in for 90 days still holds standing power to wipe devices |
| [EXM-R-014](docs/findings/EXM-R-014.md) | high | A user or app can read Windows LAPS passwords or BitLocker recovery keys, which no Intune control covers |
| [EXM-R-015](docs/findings/EXM-R-015.md) | medium | Company-owned Windows devices that can be wiped have no Autopilot registration, so they cannot set themselves up again |
| [EXM-F-001](docs/findings/EXM-F-001.md) | high | No MAA policy covers device wipe, retire or delete |
| [EXM-F-002](docs/findings/EXM-F-002.md) | high | No MAA policy covers scripts |
| [EXM-F-003](docs/findings/EXM-F-003.md) | high | No MAA policy covers apps |
| [EXM-F-004](docs/findings/EXM-F-004.md) | high | No MAA policy covers Intune RBAC changes |
| [EXM-F-005](docs/findings/EXM-F-005.md) | medium | No MAA policy protects changes to MAA itself |
| [EXM-F-006](docs/findings/EXM-F-006.md) | high | An MAA policy has excluded apps, which bypass it |
| [EXM-F-007](docs/findings/EXM-F-007.md) | high | Some script channels are not documented as covered by the script policy |
| [EXM-F-010](docs/findings/EXM-F-010.md) | high | Someone outside the approver group can add members to it |
| [EXM-F-011](docs/findings/EXM-F-011.md) | medium | The approver group is not role-assignable |
| [EXM-F-012](docs/findings/EXM-F-012.md) | critical | Someone can create a new account and make it an approver |
| [EXM-F-013](docs/findings/EXM-F-013.md) | medium | Someone is PIM-eligible for a role that controls approvers or MAA policies |
| [EXM-F-014](docs/findings/EXM-F-014.md) | high | Approvers without phishing-resistant MFA registered |
| [EXM-F-015](docs/findings/EXM-F-015.md) | medium | The approver group has fewer than 2 enabled human members |
| [EXM-F-016](docs/findings/EXM-F-016.md) | critical | One identity can both destroy devices and forge its own approval |
| [EXM-F-017](docs/findings/EXM-F-017.md) | critical | Approver takeover: someone can reset an approver's credentials |
| [EXM-F-018](docs/findings/EXM-F-018.md) | medium | Rubber-stamp approver: approves requests within minutes or with no real justification |
| [EXM-F-019](docs/findings/EXM-F-019.md) | medium | One approver made most of the tenant's approvals |
| [EXM-F-020](docs/findings/EXM-F-020.md) | medium | Two approvers approve each other's requests |

Four Eyes findings are `modelled`: they follow Microsoft's documentation, not
lab evidence. Gaps are tracked in [`docs/verify-list.md`](docs/verify-list.md).

## Limitations

Read these before you act on a result. Each one is tracked, with how to check
it, in [`docs/verify-list.md`](docs/verify-list.md).

- **Device counts are not yet checked on a live tenant.** The live lab
  runs (2026-12-22) had no enrolled devices. They confirmed collection,
  permissions, and the role and approval-coverage findings; device counts so
  far come from synthetic BlueBook tenants. The checks that need Entra ID P1
  or P2 (PIM, MFA registration, sign-in activity) were skipped on that
  tenant and are also untested live
  ([`docs/m11-lab-run.md`](docs/m11-lab-run.md)).
- **Intune permission strings are not published by Microsoft.** Strings such
  as `Microsoft.Intune_RemoteTasks_Wipe` first came from community exports.
  All 13 in the catalog were then found, spelled exactly so, in a lab
  tenant's built-in role definitions (2026-12-22). Which permission runs
  Windows PowerShell platform scripts is still inferred (V-008). Every run
  also checks the strings against your own tenant (below).
- **Scoping is modelled.** A device counts as reachable when it is in an
  assignment's scope groups and carries one of its scope tags (V-011).
  Microsoft does not state that intersection for remote actions. App-only
  Graph permissions are counted as reaching every device (V-012).
- **Approver takeover is the worst case.** EXM-F-017 treats a password
  reset as enough to take over an approver, even where MFA would stop it
  (V-025). With `Policy.Read.All`, the finding names the Conditional Access
  policies that require MFA for those approvers, but the severity does not
  change until a lab test shows what MFA stops.
- **Four Eyes is modelled, not proven.** Its checks follow Microsoft's
  documentation. Lab evidence comes in Session 2.
- **MAA exclusions come from you.** Microsoft Graph has no property for them,
  so EXM-F-006 sees only the exclusions in the file you pass to
  `collect --maa-exclusions` (V-017).

Where a finding depends on a verify item, its page names it. If a result looks
wrong on your tenant, please
[open a false-positive report](https://github.com/danielguillaumont/ex-machina/issues/new?template=false-positive.yml).

[`docs/evaluation.md`](docs/evaluation.md) scores every finding against the
BlueBook answer keys: planted cases found, traps avoided and pinned values
matched, by fixture and by finding. It is generated by
`exmachina fixtures evaluate`, and a test fails if it is out of date. It
measures the synthetic tenants only, not real ones.

## How it compares

Ex Machina does one narrow job: device reach, and whether the MAA second key holds. The tools below do other jobs well, and most fit alongside it.

| | Ex Machina | [Maester](https://maester.dev) | [IntuneAccess](https://github.com/ControlAltDeleteTechBits/intune-access) | [BloodHound CE](https://bloodhound.specterops.io) + AzureHound | Intune MAA (native) |
|---|---|---|---|---|---|
| What it is | Read-only CLI (Go) | Microsoft 365 security test framework (PowerShell) | Read-only Intune RBAC access analysis (PowerShell) | Attack-path graph for AD, Entra ID and Azure | Microsoft's control: a second admin approves protected changes |
| Devices each identity can wipe, retire or delete | Yes, per path, scope group and scope tag | No | No; device-changing remote actions are "not part of the roadmap" | No; AzureHound does not collect Intune roles or managed devices | Not applicable |
| Exact Intune RBAC per admin | Yes, as used for reach | MT.1103 checks that RBAC groups are protected | Yes, compared with audit activity | No | Not applicable |
| Entra admin roles | Yes | Yes, many tests | Out of scope | Yes; `AZExecuteCommand` models Intune Administrator running scripts | Not applicable |
| Is MAA configured? | Per action and script channel | MT.1096: at least one policy, optionally of given types | No | No | It is the control |
| Can the second key be forged? | Yes: group adders, new approver accounts, credential resets, excluded apps (from an exclusions file you supply: Graph does not expose MAA exclusions), PIM-eligible roles | No | No | Not modelled | Blocks self-approval; excluded apps bypass it |
| Licence | MIT | MIT | MIT | BloodHound CE: Apache-2.0; AzureHound: GPL-3.0 | Built into Intune; participating admins need an Intune licence by default |

To see device reach next to the rest of your Entra attack paths,
`exmachina export opengraph` writes Ex Machina's nodes and edges as an
OpenGraph JSON file that you upload to BloodHound CE v8.0.0 or later ([`docs/bloodhound.md`](docs/bloodhound.md)).
Ex Machina does not replace MAA. It checks whether MAA still holds when an
identity can supply the second approval.

Sources, read 2026-12-02:
- Maester: [repository](https://github.com/maester365/maester) (v3.0.0, 2026-11-30); [MT.1096](https://maester.dev/docs/tests/MT.1096). [MT.1103](https://github.com/maester365/maester/blob/main/tests/maester/intune/Test.MT.1103.md).
- IntuneAccess: [README](https://github.com/ControlAltDeleteTechBits/intune-access) (v5.0.0, 2026-10-04).
- Licences: [Ex Machina](LICENSE), [Maester](https://github.com/maester365/maester/blob/main/LICENSE), [IntuneAccess](https://github.com/ControlAltDeleteTechBits/intune-access/blob/main/LICENSE), [BloodHound CE](https://github.com/SpecterOps/BloodHound/blob/main/LICENSE), [AzureHound](https://github.com/SpecterOps/AzureHound/blob/main/LICENSE.md).
- BloodHound: [AzureHound permissions](https://bloodhound.specterops.io/collect-data/azurehound-data-permissions); [AZExecuteCommand](https://bloodhound.specterops.io/resources/edges/az-execute-command); [OpenGraph in v8.0.0](https://bloodhound.specterops.io/resources/release-notes/v8-0-0) (2025-07-29).
- Microsoft Learn: [Multi Admin Approval](https://learn.microsoft.com/en-us/intune/fundamentals/role-based-access-control/multi-admin-approval) (updated 2026-11-16). Two quotes from it: "An administrator can't approve their own requests, even if they're a member of the approver group." "Excluding an application bypasses MAA protection for the affected resource type."

If a row here is wrong or out of date, please open an issue.

## Safety

- **Read-only by construction.**
  - The Graph client refuses every request except `GET`, and `POST /$batch` whose inner requests are all `GET`. It then sends its own re-encoding of the checked batch, so nothing unchecked reaches Graph.
  - Tests and fuzzing check this (`internal/graphhttp`).
  - Ex Machina has no code that writes to a tenant.
- **Least privilege.** It needs only `*.Read*` Graph permissions ([`docs/permissions.md`](docs/permissions.md)). `auth check` warns, and finding EXM-R-008 reports, if its own token can write.
- **No secrets on disk.**
  - Tokens are never logged or recorded.
  - `collect --record` stores each response (method, URL, status, `Retry-After` and body), never request headers.
  - Snapshots are written `0600`, and outputs never overwrite a snapshot.
- **Honest about evidence.** Four Eyes checks are modelled from Microsoft's documentation and marked `modelled`. Unverified assumptions are listed in [`docs/verify-list.md`](docs/verify-list.md).
- **Authorized use only.** Run it on tenants you own or administer. See [`SECURITY.md`](SECURITY.md) and the [threat model](docs/threat-model.md).

## Install

Download the archive for your system from the
[releases page](https://github.com/danielguillaumont/ex-machina/releases).
There are builds for Linux, macOS and Windows, each on amd64 (x86-64) and
arm64:

| System | Archive |
|---|---|
| Linux | `exmachina_<version>_linux_amd64.tar.gz`, `exmachina_<version>_linux_arm64.tar.gz` |
| macOS (Intel, Apple silicon) | `exmachina_<version>_darwin_amd64.tar.gz`, `exmachina_<version>_darwin_arm64.tar.gz` |
| Windows | `exmachina_<version>_windows_amd64.zip`, `exmachina_<version>_windows_arm64.zip` |

Each release also has:

- `checksums.txt`: SHA-256 of every archive, the source archive and every SBOM;
- `checksums.txt.sigstore.json`: a [cosign](https://docs.sigstore.dev/) keyless
  signature of `checksums.txt`, in Sigstore bundle format;
- `<archive>.sbom.json`: an SPDX software bill of materials for each archive,
  made by [syft](https://github.com/anchore/syft).

Or build from source with Go 1.27+:
`go install github.com/danielguillaumont/ex-machina/cmd/exmachina@latest`.

### Verify a release

Releases are signed by the release workflow itself. No signing key exists:
cosign gets a short-lived certificate from Sigstore for the workflow's GitHub
OIDC identity, and the signature is logged in Sigstore's public transparency
log. Verifying proves two things: `checksums.txt` was signed by
`.github/workflows/release.yml` in this repository for that tag, and your
archive matches it.

You need [cosign](https://docs.sigstore.dev/cosign/system_config/installation/)
v3 or later (the release workflow signs and verifies with v3), and `git` for
the synthetic fixture in step 3. On Linux or macOS, this downloads a release,
verifies it and runs it offline:

<!-- readme-check: unix (CI runs this block on Linux and macOS: .github/workflows/readme-check.yml) -->
```bash
VERSION=v1.3.1          # the release to install
OS=linux ARCH=amd64     # macOS: OS=darwin. Arm, including Apple silicon: ARCH=arm64
ARCHIVE=exmachina_${VERSION#v}_${OS}_${ARCH}.tar.gz
BASE=https://github.com/danielguillaumont/ex-machina/releases/download/${VERSION}
curl -fsSL -O "$BASE/$ARCHIVE" -O "$BASE/checksums.txt" -O "$BASE/checksums.txt.sigstore.json"

# 1. checksums.txt was signed by this repository's release workflow for $VERSION.
cosign verify-blob \
  --certificate-identity "https://github.com/danielguillaumont/ex-machina/.github/workflows/release.yml@refs/tags/${VERSION}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --bundle checksums.txt.sigstore.json \
  checksums.txt

# 2. Your archive is the one in checksums.txt.
grep "  ${ARCHIVE}\$" checksums.txt | sha256sum --check          # Linux
grep "  ${ARCHIVE}\$" checksums.txt | shasum -a 256 --check      # macOS

# 3. Unpack it and run it on a synthetic fixture from the same release.
tar -xzf "$ARCHIVE" exmachina
./exmachina --version
git clone --quiet --depth 1 --branch "$VERSION" https://github.com/danielguillaumont/ex-machina exm-src
./exmachina stryker-test --replay exm-src/fixtures/bluebook-forged-key
```

On macOS, use `shasum`: the `sha256sum` that macOS 15 ships has no
`--check` option.

On Windows, in PowerShell:

<!-- readme-check: windows (CI runs this block on Windows: .github/workflows/readme-check.yml) -->
```powershell
$VERSION = "v1.3.1"   # the release to install
$ARCH = "amd64"       # Arm: "arm64"
$ARCHIVE = "exmachina_$($VERSION.Substring(1))_windows_$ARCH.zip"
$BASE = "https://github.com/danielguillaumont/ex-machina/releases/download/$VERSION"
foreach ($f in $ARCHIVE, "checksums.txt", "checksums.txt.sigstore.json") { Invoke-WebRequest "$BASE/$f" -OutFile $f -UseBasicParsing }

# 1. checksums.txt was signed by this repository's release workflow for $VERSION.
cosign verify-blob `
  --certificate-identity "https://github.com/danielguillaumont/ex-machina/.github/workflows/release.yml@refs/tags/$VERSION" `
  --certificate-oidc-issuer https://token.actions.githubusercontent.com `
  --bundle checksums.txt.sigstore.json `
  checksums.txt

# 2. Your archive is the one in checksums.txt.
$want = (Get-Content checksums.txt | Where-Object { $_ -like "*  $ARCHIVE" } | ForEach-Object { ($_ -split '\s+')[0] })
$got = (Get-FileHash $ARCHIVE -Algorithm SHA256).Hash
if ($want -and $got -ieq $want) { "${ARCHIVE}: OK" } else { "${ARCHIVE}: MISMATCH, do not run it" }

# 3. Unpack it and run it on a synthetic fixture from the same release.
Expand-Archive $ARCHIVE -DestinationPath exmachina
.\exmachina\exmachina.exe --version
git clone --quiet --depth 1 --branch $VERSION https://github.com/danielguillaumont/ex-machina exm-src
.\exmachina\exmachina.exe stryker-test --replay exm-src\fixtures\bluebook-forged-key
```

Step 1 prints `Verified OK`. Step 2 prints `<archive>: OK`. Anything else
means: do not run the binary. Step 3 prints the version, then the doomsday
list for the synthetic BlueBook "forged key" tenant, and writes
`exmachina-report.html`.

The release workflow runs steps 1 and 2 before it publishes a release. The
`readme-check` workflow runs both blocks above, as written, on fresh Linux,
macOS and Windows runners.

### Check build provenance (optional)

From v1.0.0, every file in `checksums.txt` also has a GitHub artifact
attestation: signed [SLSA build provenance](https://slsa.dev/spec/v1.0/provenance)
that names the repository, commit, tag and workflow run that built it. The
release workflow makes it with
[`actions/attest-build-provenance`](https://github.com/actions/attest-build-provenance).
Check it with the [GitHub CLI](https://cli.github.com/). It fetches the
attestation from the GitHub API, so sign in first with `gh auth login`.

```bash
gh attestation verify "$ARCHIVE" \
  --repo danielguillaumont/ex-machina \
  --signer-workflow danielguillaumont/ex-machina/.github/workflows/release.yml \
  --source-ref "refs/tags/${VERSION}"
```

In PowerShell, end the lines with a backtick instead of `\` and use
`$ARCHIVE` and `$VERSION` from the block above. It exits with status 0
when the attestation checks out, and non-zero otherwise. Outside a terminal
it prints nothing on success; add `--format json` to see the attestation,
including the commit and workflow run that built the file.

## Commands

```
exmachina auth check                       # who am I, which permissions, warn on write perms
exmachina collect --out tenant.exm.db      # read-only collection
exmachina collect --record dir            # also keep the raw Graph responses, to replay offline
exmachina analyze tenant.exm.db            # run Reach and Four Eyes
exmachina report tenant.exm.db --format terminal|json|md|html|sarif
exmachina export opengraph tenant.exm.db   # BloodHound OpenGraph
exmachina export attack-navigator tenant.exm.db  # MITRE ATT&CK Navigator layer
exmachina diff old.exm.db new.exm.db       # blast radius and findings delta
exmachina trend week*.exm.db               # how the headline numbers moved over many snapshots
exmachina plan tenant.exm.db               # fewest changes that remove unprotected reach, each proved
exmachina plan tenant.exm.db --format html > fix.html  # step through the fixes and watch the reach shrink
exmachina stryker-test                     # collect + analyze + report in one shot
exmachina mcp tenant.exm.db                # serve the findings to an AI assistant (MCP, read-only)
exmachina detections tenant.exm.db         # KQL rules naming this tenant's dangerous identities, with test logs
exmachina tripwires tenant.exm.db          # where one alert catches the most paths to destroying devices
exmachina brakes tenant.exm.db --break-glass <upn> --out brakes/  # report-only Conditional Access brakes, written not applied
exmachina fixtures verify --all            # check the BlueBook answer keys
exmachina fixtures evaluate --all --out docs/evaluation.md  # accuracy on every fixture, as Markdown
```

`stryker-test` collects a snapshot, analyzes it and prints the doomsday list:
who can destroy how many devices, by which path, and who can forge the MAA
second key. The snapshot is kept, so `exmachina report <snapshot>.exm.db`
reports it again without collecting.

`stryker-test` also writes `exmachina-report.html`, a self-contained page
that opens offline. `exmachina report <snapshot> --format md|json|html|sarif`
writes any format again. JSON follows the versioned schema
[`schemas/report.v1.json`](schemas/report.v1.json), and SARIF 2.1.0 is for
GitHub code scanning.

`exmachina export opengraph <snapshot>` writes BloodHound OpenGraph JSON.
It needs BloodHound CE v8.0.0+ on PostgreSQL. See
[`docs/bloodhound.md`](docs/bloodhound.md) for upload steps and Cypher
queries.

Every finding maps to the MITRE ATT&CK Enterprise techniques an attacker
could use because of it (ATT&CK v20.1). The mapping shows in SARIF tags,
the JSON and HTML reports, and each finding's page.
`exmachina export attack-navigator <snapshot>` writes a Navigator layer that
scores each technique by its most severe finding. See
[`docs/attack.md`](docs/attack.md) for the mapping and the reason behind
each row.

`exmachina diff old.exm.db new.exm.db` shows how the blast radius moved
between two snapshots of one tenant. It lists new, resolved and changed
findings, and principals whose reach or brake changed. Use `--format
terminal|json|md`; the JSON follows
[`schemas/diff.v1.json`](schemas/diff.v1.json). With `--fail-on`, exit 1
means a *new* finding at or above that severity.

`exmachina trend a.exm.db b.exm.db c.exm.db` puts two or more snapshots of
one tenant in collection order and shows, for each: devices, principals with
reach, the widest reach, unprotected principals (EXM-R-001), forgeable second
keys (EXM-F-016) and findings by severity. The terminal format adds a
sparkline per row. The JSON follows
[`schemas/trend.v1.json`](schemas/trend.v1.json). With `--fail-on-rise high`,
exit 1 means the newest snapshot has more high or critical findings than the
oldest. Snapshots from different tenants are refused.

`exmachina plan <snapshot>` proposes the fewest changes it can find that stop
any identity from wiping, retiring or deleting devices without MAA. For
example, it can add an MAA policy, remove an exclusion, or make a standing
admin PIM-eligible. It proves each step by re-running the full analysis on a
changed copy of the snapshot, and `--changes` measures your own change list.
`--format html` writes a page where you step through the changes and watch
the blast radius shrink, with no scripts.
See [`docs/fix-planner.md`](docs/fix-planner.md).

`exmachina mcp <snapshot>` lets an assistant such as Claude or Copilot ask
who can wipe your fleet and by which path. It answers from the snapshot
over stdio and never contacts a tenant. Tools and client setup are in
[`docs/mcp.md`](docs/mcp.md).

`exmachina detections <snapshot>` writes Microsoft Sentinel (KQL) rules that
name this tenant's own dangerous identities, MAA-excluded apps, approvers and
Conditional Access policies. A bulk-wipe rule fires on 5 devices in 5
minutes, not 5 in an hour. Each rule comes with a synthetic log that must
fire it and one that must not, as runnable KQL. See
[`docs/detections.md`](docs/detections.md).

To run it weekly from GitHub with OIDC sign-in (no stored secret), use the
[GitHub Action](docs/github-action.md).

Exit codes: 0 no findings at or above `--fail-on` (default `none`), 1
findings at or above it, 2 usage or auth error, 3 partial collection or a
failed catalog check (below).
Experimental findings (EXM-R-007) do not count towards `--fail-on` unless
you add `--fail-on-experimental`.

Every run checks its own catalog against your tenant. Microsoft does not
publish the Intune permission strings (V-008), so Ex Machina counts how many
of your Intune role definitions use each string in
[`catalogs/intune_actions.yaml`](catalogs/intune_actions.yaml). If your tenant
has built-in Intune roles but none of them uses the catalog's wipe, retire or
delete strings, the strings are probably wrong for your tenant. The run then
prints a warning and exits 3 instead of reporting less reach than there is.
The JSON report has the counts under `catalogCheck`.

To accept a known risk, such as a break-glass account, list it in a file
and pass `--accepted-risks <file>` to `report` or `stryker-test`. Each entry
names the finding and principal, a reason, an owner and an expiry date at
most a year away. Accepted findings are listed apart, do not count towards
`--fail-on`, and are marked suppressed in SARIF. When an entry expires, the
finding is reported again. See [`docs/accepted-risks.md`](docs/accepted-risks.md). Each finding is explained in [`docs/findings/`](docs/findings/README.md).

The permissions to grant are listed in [`docs/permissions.md`](docs/permissions.md).

## Development

Requirements:

| Tool | Version | Used for |
|---|---|---|
| Go | 1.27+ | build and test |
| [golangci-lint](https://golangci-lint.run/) | v2.15+ | lint (`go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest`) |
| [goreleaser](https://goreleaser.com/) | v2.20.3 | optional: a local release dry run (release binary from its GitHub releases, checked against its `checksums.txt`) |
| [syft](https://github.com/anchore/syft) | v1.57.2 | optional: SBOMs in that dry run (release binary, checked the same way) |
| [gitleaks](https://github.com/gitleaks/gitleaks) | v8.30.1 | optional: secret scan of the full history, as CI runs it (`gitleaks git --log-opts="--all" --redact`; release binary, checksum checked) |
| [Node.js](https://nodejs.org/) | 22.12+ (developed on 26.13.1; CI uses 24) | the project site in `site/` |
| Google Chrome | any current | optional: the site's accessibility check (`npm run a11y`; set `CHROME_PATH` if Lighthouse cannot find it) |

```bash
go build ./...
go test ./... -race     # -race needs a C toolchain; CI runs it on Linux
golangci-lint run
go run ./cmd/exmachina fixtures generate --all   # after editing a fixtures/*/tenant.yaml
go run ./cmd/exmachina fixtures verify --all     # answer keys; CI fails on any miss or extra finding
go run ./cmd/exmachina fixtures evaluate --all --out docs/evaluation.md  # after any finding or fixture change
goreleaser release --snapshot --clean --skip=sign  # optional: release dry run into dist/ (CI runs it too)
scripts/coverage-gate.sh coverage.out  # after go test ./... -coverprofile=coverage.out; CI fails below scripts/coverage-floors.txt
scripts/fuzz.sh 1m   # fuzz every parser of untrusted input for 1 minute each (CI: 10s each)
```

The project site (Vite, React, TypeScript, D3) is in [`site/`](site/README.md).
Its explorer and Four Eyes pages can open your own
`exmachina report <snapshot> --format json` file. The page reads it in the
browser: nothing is uploaded, and it is gone when you reload. To build it:

```bash
cd site && npm ci
npm run data      # runs the CLI on bluebook-forged-key; needs Go
npm test && npm run build && npm run a11y
```

Releases are cut by pushing a `v*` tag; see
[`docs/releasing.md`](docs/releasing.md).

Test tenants live in [`fixtures/`](fixtures/README.md). Tests never touch the
network; they replay generated Graph JSON. Two checks enforce this:

- Every package with tests has a `TestMain` that swaps the default HTTP
  transport for one that refuses every dial and fails the run
  ([`internal/nonet`](internal/nonet/nonet.go)). A test checks that every
  test package has one.
- On Linux, CI runs `go test` inside a network namespace with only loopback
  up ([`scripts/offline-test.sh`](scripts/offline-test.sh)), so any other
  network attempt fails too. Run it yourself with
  `scripts/offline-test.sh` (needs sudo).

The answer keys are written by hand, so they only catch the mistakes their
author thought of. Metamorphic tests need no expected values
(`internal/reach/metamorphic_test.go`, `internal/findings/metamorphic_test.go`):

- shuffling every collected list changes nothing;
- adding a principal that holds nothing changes nobody else's result;
- adding a role, permission, owner or membership never lowers anyone's
  reach or lengthens their shortest path, and removing one never raises it;
- adding an MAA policy never adds an EXM-R-001 finding or raises a score;
- ±20% changes to the scoring weights never change the top 3
  ([methodology §5](docs/methodology.md#sensitivity)).

Each relation runs on every BlueBook fixture with fixed random seeds. A
check that too few of the random changes had any effect stops a relation
from passing without testing anything.

CI writes statement coverage per package to the job summary
(`go test ./... -coverprofile=coverage.out` locally). Total coverage is
91.5% (2026-12-22). The build fails if it drops below 90%, or if a core
package such as the read-only HTTP client or the reach engine drops below
its floor in [`scripts/coverage-floors.txt`](scripts/coverage-floors.txt).

### How this was built

Most of the code was written with an AI coding assistant (Claude Code),
working to a plan and rules I set. Two files show that process openly:

- [`CLAUDE.md`](CLAUDE.md): the rules the assistant follows. Read-only
  Graph access, no invented API facts, catalogs as data with sources,
  fixtures before logic, no secrets.
- [`NIGHT_LOG.md`](NIGHT_LOG.md): the log of one unattended overnight run,
  including what failed and what was left for me to decide.

AI output is treated as untrusted until something checks it:

- Every Graph endpoint, field and permission name links to Microsoft Learn.
  Anything not yet confirmed is marked `TODO(verify)` and listed in
  [`docs/verify-list.md`](docs/verify-list.md).
- Every finding is pinned by a hand-written answer key on a BlueBook
  fixture, and metamorphic tests check properties that need no answer key.
- 10 required CI checks gate every merge, including Windows, race, fuzz,
  secret scan and a 100,000-device scale test.
- Nothing is called "proven" until it has been seen in a real lab tenant.

## Roadmap

Major versions are "Sessions" ([`BUILD_PLAN.md`](BUILD_PLAN.md)). Session 1 shipped as v1.0.0 on 2026-12-03, v1.1.0 on 2026-12-18, and v1.2.0, v1.3.0 and v1.3.1 on 2026-12-22.

Validated on synthetic BlueBook tenants ([`docs/evaluation.md`](docs/evaluation.md)). Two live-tenant runs on 2026-12-22 had no enrolled devices. The first found two bugs, fixed in v1.3.1; the second matched the hand-checked list. Live validation of device counts and of the Entra ID P1/P2 checks is still to come: [`docs/m11-lab-run.md`](docs/m11-lab-run.md).

| Version | Theme | What it adds |
|---|---|---|
| **v1.0** | **Know** | Reach and Four Eyes: who can destroy what, and whether the second key holds (shipped) |
| v1.1 | Know | ATT&CK mapping, LAPS and BitLocker key readers (EXM-R-014), accuracy page, coverage gate (shipped) |
| v1.2 | Know | Approval history (EXM-F-018, EXM-F-019), "Fix it live" plan page, tripwires, open your own report on the site (shipped) |
| v1.3 | Know | Approvers who approve each other (EXM-F-020), rebuild readiness from Autopilot (EXM-R-015), report-only Conditional Access brakes (shipped) |
| v1.3.1 | Know | Fixes from the first live-tenant run: tenants with no devices (shipped) |
| next | Know | Live-tenant validation of device counts (M11, with enrolled devices) |
| v2.0 | Trap | Canary devices that detect a forged approval, and a lab range that turns modelled Four Eyes checks into tested ones |
| v3.0 | Stop | Pre-armed brakes, measuring how fast a wipe can be stopped |
| v4.0 | Recover | Snapshots, drift and rebuild drills |
| v5.0 | Beyond Intune | SCCM, Jamf and Kandji collectors, posture over time |

Session 2 is the first to touch a tenant on purpose: lab tenants and canary devices only, and every write path is reviewed before it ships.

## Security

Authorized use only. See [`SECURITY.md`](SECURITY.md) and the
[threat model](docs/threat-model.md).

## License

[MIT](LICENSE)
