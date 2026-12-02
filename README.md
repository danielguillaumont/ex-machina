# Ex Machina

> **When your defense turns on you.**

Ex Machina shows who can turn your Microsoft Intune and Entra management plane
into a weapon: who can wipe, retire, delete, run scripts on or deploy apps to
your devices, how many devices each identity can reach, and every way the
Multi Admin Approval (MAA) second key can be forged.

It is read-only. It never writes to your tenant.

> **Status:** under active development towards v1.0 ("Session 1: Know").
> See [`BUILD_PLAN.md`](BUILD_PLAN.md) for scope and milestones and
> [`CHANGELOG.md`](CHANGELOG.md) for what has shipped.

## Why

On 11 March 2026 attackers reportedly used Intune's own remote wipe to erase
tens of thousands of Stryker devices, with no malware involved (as reported by
[BleepingComputer](https://www.bleepingcomputer.com/news/security/medtech-giant-stryker-offline-after-iran-linked-wiper-malware-attack/)
and [Security Affairs](https://securityaffairs.com/189535/hacking/attack-on-stryker-s-microsoft-environment-wiped-employee-devices-without-malware.html),
March 2026). One identity with Intune power was enough.

Ex Machina answers two questions for your tenant:

1. **Reach:** which identities can destroy devices, how many, and by which path?
2. **Four Eyes:** if MAA protects those actions, can an attacker supply the
   second approval themselves?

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
v3 or later; the release workflow signs and verifies with v3. On Linux or
macOS:

```bash
VERSION=v1.0.0   # the tag you downloaded
ARCHIVE=exmachina_${VERSION#v}_linux_amd64.tar.gz

# 1. checksums.txt was signed by this repository's release workflow for $VERSION.
cosign verify-blob \
  --certificate-identity "https://github.com/danielguillaumont/ex-machina/.github/workflows/release.yml@refs/tags/${VERSION}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --bundle checksums.txt.sigstore.json \
  checksums.txt

# 2. Your archive is the one in checksums.txt.
grep "  ${ARCHIVE}\$" checksums.txt | sha256sum --check          # Linux
grep "  ${ARCHIVE}\$" checksums.txt | shasum -a 256 --check      # macOS
```

On macOS, use `shasum`: the `sha256sum` that macOS 15 ships has no
`--check` option.

On Windows, in PowerShell:

```powershell
$VERSION = "v1.0.0"   # the tag you downloaded
$ARCHIVE = "exmachina_$($VERSION.Substring(1))_windows_amd64.zip"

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
```

Step 1 prints `Verified OK`. Step 2 prints `<archive>: OK`. Anything else
means: do not run the binary. The PowerShell steps were checked against
the v1.0.0-rc.2 release in Windows PowerShell 5.1 (2026-12-02).

The release workflow runs these same checks before it publishes a release.

## Commands

```
exmachina auth check                       # who am I, which permissions, warn on write perms
exmachina collect --out tenant.exm.db      # read-only collection
exmachina collect --record dir            # also keep the raw Graph responses, to replay offline
exmachina analyze tenant.exm.db            # run Reach and Four Eyes
exmachina report tenant.exm.db --format terminal|json|md|html|sarif
exmachina export opengraph tenant.exm.db   # BloodHound OpenGraph
exmachina diff old.exm.db new.exm.db       # blast radius and findings delta
exmachina stryker-test                     # collect + analyze + report in one shot
exmachina fixtures verify --all            # check the BlueBook answer keys
```

Try it without a tenant, against the synthetic BlueBook fixture:

```bash
go run ./cmd/exmachina stryker-test --replay fixtures/bluebook-forged-key
```

This collects a snapshot from replayed Graph responses, analyzes it and
prints the doomsday list: who can destroy how many devices, by which path,
and who can forge the MAA second key. The snapshot is kept, so you can
report it again with `exmachina report <snapshot>.exm.db`.

`stryker-test` also writes `exmachina-report.html`, a self-contained page
that opens offline. `exmachina report <snapshot> --format md|json|html|sarif`
writes any format again. JSON follows the versioned schema
[`schemas/report.v1.json`](schemas/report.v1.json), and SARIF 2.1.0 is for
GitHub code scanning.

`exmachina export opengraph <snapshot>` writes BloodHound OpenGraph JSON.
It needs BloodHound CE v8.0.0+ on PostgreSQL. See
[`docs/bloodhound.md`](docs/bloodhound.md) for upload steps and Cypher
queries.

`exmachina diff old.exm.db new.exm.db` shows how the blast radius moved
between two snapshots of one tenant. It lists new, resolved and changed
findings, and principals whose reach or brake changed. Use `--format
terminal|json|md`; the JSON follows
[`schemas/diff.v1.json`](schemas/diff.v1.json). With `--fail-on`, exit 1
means a *new* finding at or above that severity.

To run it weekly from GitHub with OIDC sign-in (no stored secret), use the
[GitHub Action](docs/github-action.md).

Exit codes: 0 no findings at or above `--fail-on` (default `none`), 1
findings at or above it, 2 usage or auth error, 3 partial collection.
Experimental findings (EXM-R-007) do not count towards `--fail-on` unless
you add `--fail-on-experimental`. Each finding is explained in [`docs/findings/`](docs/findings/README.md).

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
goreleaser release --snapshot --clean --skip=sign  # optional: release dry run into dist/ (CI runs it too)
scripts/fuzz.sh 1m   # fuzz every parser of untrusted input for 1 minute each (CI: 10s each)
```

The project site (Vite, React, TypeScript, D3) is in [`site/`](site/README.md):

```bash
cd site && npm ci
npm run data      # runs the CLI on bluebook-forged-key; needs Go
npm test && npm run build && npm run a11y
```

Releases are cut by pushing a `v*` tag; see
[`docs/releasing.md`](docs/releasing.md).

Test tenants live in [`fixtures/`](fixtures/README.md). Tests never touch the
network; they replay generated Graph JSON. CI writes statement coverage per
package to the job summary (`go test ./... -coverprofile=coverage.out`
locally).

## Security

Authorized use only. See [`SECURITY.md`](SECURITY.md) and the
[threat model](docs/threat-model.md).

## License

[MIT](LICENSE)
