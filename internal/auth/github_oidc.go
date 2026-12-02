package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"time"
)

// GitHub Actions OIDC (--auth github-oidc).
//
// In a GitHub Actions job with `permissions: id-token: write`, GitHub sets
// ACTIONS_ID_TOKEN_REQUEST_URL and ACTIONS_ID_TOKEN_REQUEST_TOKEN. A GET of
// that URL with "&audience=<aud>" and the request token as a bearer token
// returns {"value": "<JWT>"}. Source: the Actions toolkit's OidcClient
// (github.com/actions/toolkit, packages/core/src/oidc-utils.ts, read
// 2026-12-01), which `core.getIDToken` and azure/login use.
//
// The JWT is the client assertion for Microsoft Entra workload identity
// federation. Microsoft's recommended audience is api://AzureADTokenExchange
// (Microsoft Learn, "Configure an app to trust an external identity
// provider", read 2026-12-01).
//
// azidentity.ClientAssertionCredential calls the assertion callback each time
// MSAL requests a token from Entra, so every token request gets a fresh
// GitHub token. A run longer than GitHub's token or Entra's access token
// lifetime keeps working.
const (
	GitHubOIDCAudience = "api://AzureADTokenExchange"
	githubTokenURLEnv  = "ACTIONS_ID_TOKEN_REQUEST_URL"
	githubTokenEnv     = "ACTIONS_ID_TOKEN_REQUEST_TOKEN"
)

// maxOIDCResponse bounds the GitHub OIDC response read into memory.
const maxOIDCResponse = 64 << 10

// githubOIDC fetches GitHub Actions OIDC tokens.
type githubOIDC struct {
	url    string
	token  string
	client *http.Client
	log    *slog.Logger
}

func newGitHubOIDC(getenv func(string) string, client *http.Client) (*githubOIDC, error) {
	raw, tok := getenv(githubTokenURLEnv), getenv(githubTokenEnv)
	if raw == "" || tok == "" {
		return nil, fmt.Errorf("auth: --auth github-oidc works only in a GitHub Actions job with `permissions: id-token: write` (%s and %s are not set)", githubTokenURLEnv, githubTokenEnv)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("auth: %s is not an https URL", githubTokenURLEnv)
	}
	q := u.Query()
	q.Set("audience", GitHubOIDCAudience)
	u.RawQuery = q.Encode()
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	return &githubOIDC{url: u.String(), token: tok, client: client, log: slog.New(slog.DiscardHandler)}, nil
}

// assertion returns a new GitHub OIDC token. Neither the request token nor
// the response is ever logged or put in an error.
func (g *githubOIDC) assertion(ctx context.Context) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, g.url, nil)
	if err != nil {
		return "", fmt.Errorf("auth: github oidc request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+g.token)
	req.Header.Set("Accept", "application/json")
	res, err := g.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("auth: github oidc request: %w", err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("auth: github oidc request: %s (does the job have `permissions: id-token: write`?)", res.Status)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, maxOIDCResponse))
	if err != nil {
		return "", fmt.Errorf("auth: github oidc response: %w", err)
	}
	var r struct {
		Value string `json:"value"`
	}
	if err := json.Unmarshal(body, &r); err != nil {
		return "", errors.New("auth: github oidc response is not JSON")
	}
	if r.Value == "" {
		return "", errors.New("auth: github oidc response has no token")
	}
	g.log.Debug("fetched a GitHub OIDC token", "audience", GitHubOIDCAudience)
	return r.Value, nil
}
