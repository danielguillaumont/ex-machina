# ADR-016: GitHub OIDC sign-in and the one HTTP exception

- Status: accepted
- Date: 2026-12-01
- Milestone: M9

## Context

The GitHub Action first signed in with `azure/login` and then used the Azure
CLI (`--auth azcli`). `azure/login` exchanges GitHub's OIDC token once. It
was not clear whether the Azure CLI could get a new Microsoft Graph token
after about an hour, once that GitHub token had expired (V-028). A large
tenant's collection can take longer than that.

On 2026-12-01 the repo owner decided: add `--auth github-oidc`, which
fetches a fresh GitHub OIDC token on every token request, and use it in the
Action instead of `azure/login` and the Azure CLI. Keep `azcli` for local
use.

## Decision

1. **`--auth github-oidc`** builds `azidentity.ClientAssertionCredential`
   (azidentity v1.15.0). Its assertion callback fetches a GitHub OIDC
   token.
   - The request follows the Actions toolkit's `OidcClient`
     (`packages/core/src/oidc-utils.ts`, read 2026-12-01): `GET
     $ACTIONS_ID_TOKEN_REQUEST_URL` plus `&audience=<aud>`, with
     `Authorization: Bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN`. The response
     is `{"value": "<JWT>"}`.
   - The audience is `api://AzureADTokenExchange`, Microsoft's recommended
     value (Microsoft Learn, "Configure an app to trust an external identity
     provider", read 2026-12-01).
   - The credential asks for a new assertion whenever it requests a token
     from Entra, including a refresh near expiry. A test with fake GitHub
     and Entra endpoints shows this
     (`TestGitHubOIDCFreshAssertionPerTokenRequest`).
2. **The Action drops `azure/login` and the Azure CLI.** It passes
   `--auth github-oidc --tenant --client-id`. That is one fewer
   third-party action to pin, and no CLI session is left on the runner.
3. **One narrow exception to the HTTP guard.** `TestNoHTTPOutsideGraphhttp`
   forbids `net/http` requests outside `internal/graphhttp`, so that all
   Graph traffic passes the read-only allowlist (hard rule 1). The GitHub
   token request is not Graph traffic and cannot go through `graphhttp`,
   which accepts only Graph hosts.
   - `internal/auth/github_oidc.go` is the only excepted file, and the
     guard still checks it. It may use only `http.MethodGet`, never
     `DefaultClient`, `DefaultTransport` or the `http.Get` and `http.Post`
     helpers.
   - `TestHTTPExceptionsExist` fails if the excepted file is renamed or
     removed.
   - A mutation check (a `MethodPost` in the file, and a `DefaultClient`
     elsewhere) fails the guard.
4. **No secrets leak.** Neither the request token nor the OIDC token is
   logged or put into an error message. The response read is capped at
   64 KiB.

## Consequences

- Long collections in the Action no longer depend on a token from the
  start of the job. V-028 is resolved by design. A real long run is still
  worth watching in M11.
- `--auth github-oidc` works only inside GitHub Actions, in a job with
  `permissions: id-token: write`. Elsewhere it stops with an error that
  says so.
- The app registration needs a federated credential for the repository
  (docs/github-action.md). No secret or certificate is stored.
