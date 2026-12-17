# ADR-028: Federated credentials on destructive apps (EXM-R-011)

- Status: accepted
- Date: 2026-12-17

## Context

EXM-R-002 reports an app-only identity that can wipe devices, and assumes
the risk is its secret or certificate. Workload identity federation removes
the secret: Entra trusts tokens from GitHub Actions or another issuer for a
given subject. The question moves to who can run that workload. Microsoft
documents one weakness itself (subject recycling, Learn, 30 Jul 2026), and
GitHub documents the subject formats.

## Decision

- New optional collector `federated_credentials`. It reads
  `/v1.0/applications/{id}/federatedIdentityCredentials` for every
  application the `apps` collector listed, in `$batch` requests. It needs no
  new permission (`Application.Read.All`). Records are written only when
  every application was read.
- Snapshot schema 3 adds `federated_credentials`. Version 1 and 2 snapshots
  still open, with the table empty.
- New Reach finding EXM-R-011 for a service principal with direct wipe,
  retire, delete or script reach whose app registration has a credential.
- `internal/fedcred` reads each credential from its issuer and subject
  only. It knows the four documented GitHub subject formats and the
  immutable `owner@id/repo@id` form. Any other issuer is named by host and
  not graded.
- Severity: high when any gate is weak, critical when the app also has
  EXM-R-001, medium when every gate is narrow. A narrow gate still hands
  the app's reach to whoever passes it, so it is not dropped.

## Consequences

- Ex Machina does not read GitHub. It cannot tell whether an environment
  really requires reviewers, or who can push to a branch. The finding says
  what the credential admits, not who can satisfy it.
- Flexible credentials (preview) are read only if v1.0 returns
  `claimsMatchingExpression` (V-032). Otherwise their subject reads as
  empty, and an empty subject is reported as weak.
- One more Graph call per 20 applications.
