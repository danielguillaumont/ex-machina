# ADR-012: SARIF mapping

- Status: accepted
- Date: 2026-12-01

## Context

The Action uploads SARIF so findings appear in GitHub code scanning
(BUILD_PLAN §1.16). SARIF describes results in source files. Ex Machina's
findings are about a tenant. GitHub's "SARIF support for code scanning"
page (read 2026-12-01) states:

- Only SARIF 2.1.0 is supported.
- At least one location is needed to display a result, and the location is
  a `physicalLocation` with an `artifactLocation.uri`. A relative path is
  recommended, and the path must stay the same across runs.
- Alerts are de-duplicated with `partialFingerprints.primaryLocationLineHash`.
  The upload action computes it from the source file when it is missing.
- `properties.security-severity` is a string. Over 9.0 is critical, 7.0 to
  8.9 high, 4.0 to 6.9 medium and 0.1 to 3.9 low.

The page does not cover results that are not in a file.

## Decision

1. **One fixed location.** Every result points to the relative path
   `exmachina/tenant`, line 1. A logical location names the principal.
   How GitHub shows a path that is not in the repository was unverified
   (V-023). Checked on 2026-12-03: code scanning accepts it, shows every
   result as an alert at `exmachina/tenant` line 1, and a second upload
   opens no new alerts (docs/verify-list.md, V-023).
2. **Our own fingerprints.** `primaryLocationLineHash` is a SHA-256 of the
   finding's identity: ID, principal object ID (or name), capability, role
   and target. The detail and score can change without opening a new alert.
3. **Severity.** `security-severity` is 9.5, 8.0, 5.5 or 2.0 for critical,
   high, medium or low. Each value sits inside GitHub's band, so GitHub
   shows the same severity as Ex Machina. These are not new scores. The
   `level` is `error` for critical and high, `warning` for medium and
   `note` for low.
4. **Rules.** There is one rule per finding ID in the run. `helpUri` and
   `help` link to the finding's docs page. Tags are `security` and
   `intune`, plus `reach` or `four-eyes` and `modelled`, plus
   `experimental` where it applies.
5. **Partial collection.** `invocations[0].executionSuccessful` is false
   when a required collector failed. Each failed or skipped collector is a
   tool execution notification.
6. **Validation.** Tests validate the SARIF against the official OASIS
   2.1.0 schema, saved in `internal/report/testdata`, and check GitHub's
   rules: description lengths, tag count, security-severity bands, one
   location and a unique fingerprint per result.

## Consequences

- V-023 showed that GitHub does not hide results whose path is not in the
  repository (2026-12-03), so no placeholder file is needed. A location
  change would still reopen every alert once.
