# ADR-015: Releases, keyless signing and SBOMs

- Status: accepted
- Date: 2026-12-01
- Milestone: M9

## Context

Ex Machina reads a tenant's whole Intune and Entra management plane. A
tampered binary would be a direct path into that tenant. Users must be able
to check that the binary they run was built by this repository's release
workflow from a tagged commit, and know what is inside it.

The repo owner set these requirements on 2026-12-01: pin every third-party
Action by commit SHA, sign checksums with cosign keyless signing (GitHub
OIDC), make SBOMs with syft through goreleaser, build for Windows, macOS
(arm64 and amd64) and Linux, and document `cosign verify-blob` in the
README.

## Decision

1. **goreleaser v2** builds, archives, checksums, signs and uploads
   (`.goreleaser.yaml`). It is pinned to v2.20.3 in both workflows.
   - Targets: linux, darwin and windows, each on amd64 and arm64. The
     build is pure Go (`CGO_ENABLED=0`), so all six cross-compile on one
     Linux runner.
   - Builds are reproducible as far as goreleaser allows: `-trimpath`,
     and file times and the build date come from the commit.
   - The version, commit and date are stamped into `internal/version`.
2. **One signature over `checksums.txt`.** It lists every archive, the
   source archive and every SBOM, so a single signature covers all of
   them. This follows goreleaser's own secure example
   (github.com/goreleaser/example-secure, read 2026-12-01).
3. **cosign keyless, bundle format.** `cosign sign-blob --bundle` writes
   `checksums.txt.sigstore.json`. It holds the signature, the Fulcio
   certificate for the workflow identity and the Rekor log entry. No
   signing key exists, so there is no key to leak or rotate. This is the
   cosign v3 format (goreleaser blog "Upgrading to Cosign v3",
   2025-11-05).
4. **SBOMs:** syft writes one SPDX JSON per archive and one for the
   source archive.
5. **Draft, verify, publish.** The release workflow creates a draft, then
   runs the README's `cosign verify-blob` and `sha256sum --check` on the
   files it built. It publishes only if both pass. A broken signing setup
   therefore never reaches users.
6. **The gate runs again on the tag:** build, `go test -race` and
   `fixtures verify --all`.
7. **Release notes come from `CHANGELOG.md`.** The workflow fails if the
   tag has no `## [X.Y.Z]` section.
8. **CI runs a snapshot dry run on every pull request.** It builds all six
   targets, makes SBOMs and checksums, checks them, and runs the Linux
   binary on a fixture. It does not sign: signing needs `id-token: write`,
   and each signature adds a public Rekor entry.
9. **Every third-party action is pinned to a full commit SHA**, with its
   tag as a comment. `internal/repocheck` fails the build otherwise.

## Consequences

- Users need cosign v3 or later to verify. The README gives the commands.
- The signing identity names the repository and the workflow file.
  Renaming either changes the identity users must check, so the README
  and `TestReleaseWorkflow` must change with it.
- Each release adds an entry to Sigstore's public Rekor log. The entry
  names the repository. While the repository is private, a release
  therefore reveals its name.
- Signing is only exercised by a real tag. The dry run covers everything
  else. The first release should be a pre-release tag (for example
  `v1.0.0-rc.1`) to prove signing end to end before v1.0.0.
- Pinned SHAs go stale. Update them by resolving the new tag to its
  commit (`gh api repos/<owner>/<repo>/git/ref/tags/<tag>`, then the tag
  object for annotated tags), never by switching back to a tag.

## Not chosen

- **A long-lived cosign or GPG key.** It must be stored as a secret and
  protected, and users must get the public key from somewhere they trust.
- **GitHub artifact attestations** (`actions/attest-build-provenance`).
  They are useful, but they were not asked for. On Free, Pro and Team
  plans they work only in public repositories; private repositories need
  GitHub Enterprise Cloud (GitHub docs, "Artifact attestations"
  availability note, read 2026-12-01). They can be added once the
  repository is public.

  Update 2026-12-03: the repository is public, and v1.0.0 adds them
  alongside cosign. The release workflow attests every file in
  `checksums.txt` and runs `gh attestation verify` on each one before it
  publishes. cosign stays the primary check: it needs no GitHub account.
