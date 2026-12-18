# EXM-R-011: Outside workload (such as a GitHub Actions workflow) can get a token for an app that can wipe devices

| | |
|---|---|
| Severity | high |
| Varies | critical when the app also has EXM-R-001; medium when every gate is narrow |
| Status | derived from Reach and the app's federated identity credentials |
| Since | Unreleased |
| ATT&CK | [T1199](https://attack.mitre.org/techniques/T1199/) Trusted Relationship, [T1550.001](https://attack.mitre.org/techniques/T1550/001/) Use Alternate Authentication Material: Application Access Token |

## What it is

An app that can wipe, retire, delete or run scripts on devices has a
federated identity credential. Entra exchanges a token from the outside
issuer, such as a GitHub Actions workflow, for the app's own token when the
subject matches. One finding is reported per app. It lists every credential
and says why each gate is weak.

## Why it matters

A federated credential has no secret to steal. Whoever can run a matching
workload gets the app's reach. The workflow, the repository and the people
who can push to it become part of the fleet's attack surface, outside Entra
and outside any Entra review.

Ex Machina calls a GitHub gate weak when:

- The subject is `repo:ORG/REPO:pull_request`. Any pull request workflow
  gets the token before review, and no environment approval applies.
- The subject is a branch or tag (`ref:refs/heads/...`,
  `ref:refs/tags/...`). The job runs without an environment, so no required
  reviewer can stop it.
- The subject uses repository and owner names instead of the immutable
  `owner@id/repo@id` format. Microsoft calls this *subject recycling*: a
  renamed, transferred or recreated repository can produce a matching token
  (Learn, updated 30 Jul 2026).
- A flexible credential uses a matching expression. It admits every
  subject that matches.
- The subject is a customized format Ex Machina does not read.

The narrowest documented GitHub gate is an environment subject in the
immutable format. GitHub environments can require reviewers before a job
gets its token.

## How it is derived

- The service principal holds wipe, retire, delete or a script capability
  directly (Reach, no escalation).
- Its app registration is in the tenant, and
  `GET /applications/{id}/federatedIdentityCredentials` returned at least
  one credential. The optional `federated_credentials` collector reads it
  with `Application.Read.All`.
- Each credential is read by `internal/fedcred` from its issuer and subject
  only. Ex Machina never calls GitHub or the issuer.
- Severity is high when any gate is weak, and critical when the app also
  has EXM-R-001. It is medium when every gate is narrow (ADR-028).

In `bluebook-small`, BlueBook Autopatch trusts every pull request workflow
in `bluebook-corp/autopatch` (critical). BlueBook Packaging trusts only the
`Production` environment in the immutable format (medium). BlueBook Reports
trusts pull requests too, but reaches no device, so it is not reported.

## How to fix it

- Use an environment subject (`repo:ORG/REPO:environment:NAME`) and require
  reviewers on that environment in GitHub.
- Switch the repository to immutable subjects, add a credential for the new
  subject, check the workflow, then delete the old credential.
- Remove the `pull_request` credential. Plan-only jobs do not need a token
  that can wipe devices; give them a separate read-only app.
- Require Multi Admin Approval for wipe, retire, delete and scripts, so a
  stolen workflow token still needs a second admin
  ([EXM-F-001](EXM-F-001.md), [EXM-F-002](EXM-F-002.md)).

## References

- Microsoft Graph, List federatedIdentityCredentials (v1.0): <https://learn.microsoft.com/graph/api/application-list-federatedidentitycredentials?view=graph-rest-1.0>
- GitHub, OpenID Connect reference (subject claim formats): <https://docs.github.com/en/actions/reference/security/oidc>
- Microsoft Learn, Immutable subjects for GitHub Actions federated credentials (updated 30 Jul 2026): <https://learn.microsoft.com/entra/workload-id/workload-identities-github-immutable-subjects>
- Microsoft Learn, Flexible federated identity credentials (preview): <https://learn.microsoft.com/entra/workload-id/workload-identities-flexible-federated-identity-credentials>
