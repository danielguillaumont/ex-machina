# Night log

Overnight autonomous run, started 2026-12-02. The newest entries are at the
bottom of "Log". The summary is kept current.

## Summary

1. A1 done: **v1.0.0-rc.2** is a published pre-release. The Action at that tag downloads it, verifies the signature and checksum, and runs on ubuntu, windows, macOS arm64 and macOS x64 (release-smoke run 46819850854).
2. Found and fixed during A1: every release so far had **empty release notes**. The cause was goreleaser's `changelog.disable`; fixed in #52. rc.1 and rc.2 notes were filled in by hand, and rc.1 is marked superseded.
3. One rule slip, already undone: merging #51 with `--delete-branch` deleted `night-rc2`. I restored it at its original commit and stopped using that flag.

## Needs Daniel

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
