# Releasing

How a maintainer cuts an Ex Machina release. Users verify releases with the
steps in the README ("Verify a release"). Design decisions are in
[ADR-015](adr/015-release-signing.md).

## Steps

1. Make sure `main` is green in CI, including the **release dry run** job.
2. In `CHANGELOG.md`, rename `## [Unreleased]` to `## [X.Y.Z] - YYYY-MM-DD`,
   and add a new empty `## [Unreleased]` above it. Merge that PR.
3. Tag the merge commit and push the tag:

   ```bash
   git checkout main && git pull
   git tag -a vX.Y.Z -m "vX.Y.Z"
   git push origin vX.Y.Z
   ```

4. The `release` workflow then:
   - runs the gate again (`go test -race`, `fixtures verify --all`);
   - takes the release notes from the `## [X.Y.Z]` section of
     `CHANGELOG.md`, and stops if there is none;
   - builds the six archives, the source archive and their SBOMs, writes
     `checksums.txt`, signs it with cosign keyless, and uploads everything
     to a **draft** release;
   - attests SLSA build provenance for every file in `checksums.txt`
     (`actions/attest-build-provenance`);
   - verifies the signature, every checksum and every attestation, exactly
     as the README tells users to;
   - publishes the draft.
5. Run the **release-smoke** workflow by hand (Actions > release-smoke >
   Run workflow, with the tag). A release made by the workflow's own token
   does not trigger other workflows. It checks:
   - the assets: 6 archives, 1 source archive, 7 SBOMs, `checksums.txt` and
     `checksums.txt.sigstore.json`;
   - the Action's download, cosign check, unpack and run on Linux, Windows,
     macOS arm64 and macOS x64;
   - the README's verify steps, including `gh attestation verify`, on
     Linux and macOS;
   - that `--auth github-oidc` gets a real GitHub OIDC token and Entra
     answers it.
6. Run the **readme-check** workflow by hand with the tag. It runs the
   README's install blocks, as written, on fresh Linux, macOS and Windows
   runners: download, verify, unpack, then `stryker-test --replay` on a
   synthetic fixture.

For v1.0.0, also go through [`release-checklist.md`](release-checklist.md).

A tag with a suffix (`v1.0.0-rc.1`) becomes a pre-release.

## If the workflow fails

- **Before the draft is created** (gate, notes, build): fix the problem on
  `main`, delete the tag (`git push --delete origin vX.Y.Z` and
  `git tag -d vX.Y.Z`), and tag again.
- **After the draft is created** (verification failed): do not publish the
  draft by hand. Delete the draft release and the tag, fix the problem,
  and tag again.

## Dry run on your machine

```bash
goreleaser release --snapshot --clean --skip=sign
```

This writes everything except the signature to `dist/` (ignored by git).
SBOMs need `syft` on your `PATH`. Versions are listed in the README's
Development section.

## Updating pinned actions

Every third-party action is pinned to a full commit SHA, with the tag in a
comment. To update one, resolve the new tag to its commit:

```bash
gh api repos/<owner>/<repo>/git/ref/tags/<tag> --jq '.object.type + " " + .object.sha'
# For an annotated tag ("tag ..."), resolve the tag object to its commit:
gh api repos/<owner>/<repo>/git/tags/<sha> --jq .object.sha
```

Replace both the SHA and the tag comment. `TestWorkflowsPinActions` fails
if any `uses:` is not pinned this way.
