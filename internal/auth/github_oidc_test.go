package auth

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
)

// fakeGitHub serves the Actions OIDC endpoint the way the Actions toolkit
// calls it: GET, bearer request token, audience in the query.
func fakeGitHub(t *testing.T, calls *atomic.Int32) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		switch {
		case r.Method != http.MethodGet:
			http.Error(w, "want GET", http.StatusMethodNotAllowed)
		case r.Header.Get("Authorization") != "Bearer request-token":
			http.Error(w, "bad request token", http.StatusUnauthorized)
		case r.URL.Query().Get("audience") != GitHubOIDCAudience || r.URL.Query().Get("api-version") != "2.0":
			http.Error(w, "bad query "+r.URL.RawQuery, http.StatusBadRequest)
		default:
			_, _ = fmt.Fprintf(w, `{"count":1,"value":"jwt-%d"}`, n)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestGitHubOIDCAssertion(t *testing.T) {
	var calls atomic.Int32
	srv := fakeGitHub(t, &calls)
	// GitHub's URL already has a query; the audience is added to it.
	gh, err := newGitHubOIDC(env(map[string]string{
		githubTokenURLEnv: srv.URL + "/token?api-version=2.0",
		githubTokenEnv:    "request-token",
	}), srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	// Each call fetches a new token: nothing is cached here.
	for want := 1; want <= 2; want++ {
		tok, err := gh.assertion(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if tok != fmt.Sprintf("jwt-%d", want) {
			t.Errorf("token %q, want jwt-%d", tok, want)
		}
	}
	if calls.Load() != 2 {
		t.Errorf("%d requests, want 2", calls.Load())
	}
}

func TestGitHubOIDCErrors(t *testing.T) {
	if _, err := newGitHubOIDC(env(nil), nil); err == nil || !strings.Contains(err.Error(), "id-token: write") {
		t.Errorf("no env: %v", err)
	}
	if _, err := newGitHubOIDC(env(map[string]string{githubTokenURLEnv: "http://plain.example/x", githubTokenEnv: "t"}), nil); err == nil {
		t.Error("an http (not https) URL was accepted")
	}

	var calls atomic.Int32
	srv := fakeGitHub(t, &calls)
	bad, err := newGitHubOIDC(env(map[string]string{githubTokenURLEnv: srv.URL + "/token?api-version=2.0", githubTokenEnv: "wrong"}), srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	_, err = bad.assertion(context.Background())
	if err == nil || !strings.Contains(err.Error(), "401") || strings.Contains(err.Error(), "wrong") {
		t.Errorf("rejected request token: %v (the error must not contain the token)", err)
	}

	empty := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"count":0}`))
	}))
	defer empty.Close()
	gh, err := newGitHubOIDC(env(map[string]string{githubTokenURLEnv: empty.URL, githubTokenEnv: "t"}), empty.Client())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gh.assertion(context.Background()); err == nil || !strings.Contains(err.Error(), "no token") {
		t.Errorf("empty response: %v", err)
	}
}

func TestNewCredentialGitHubOIDC(t *testing.T) {
	if _, err := NewCredential(Config{Mode: ModeGitHubOIDC, TenantID: "t"}); err == nil {
		t.Error("github-oidc without --client-id was accepted")
	}
	if _, err := NewCredential(Config{Mode: ModeGitHubOIDC, TenantID: "t", ClientID: "c", Getenv: env(nil)}); err == nil {
		t.Error("github-oidc outside GitHub Actions was accepted")
	}
	cred, err := NewCredential(Config{Mode: ModeGitHubOIDC, TenantID: "00000000-0000-0000-0000-000000000001", ClientID: "c",
		Getenv: env(map[string]string{githubTokenURLEnv: "https://token.example/x?api-version=2.0", githubTokenEnv: "t"})})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := cred.(*azidentity.ClientAssertionCredential); !ok {
		t.Errorf("credential is %T, want *azidentity.ClientAssertionCredential", cred)
	}
}

// fakeEntra answers MSAL's metadata and token requests in memory. It
// records the client assertion of each token request.
type fakeEntra struct {
	assertions []string
}

func (f *fakeEntra) Do(r *http.Request) (*http.Response, error) {
	reply := func(body string) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
			Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	}
	base := "https://login.microsoftonline.com/" + testTenant
	switch {
	case strings.HasSuffix(r.URL.Path, "/.well-known/openid-configuration"):
		return reply(`{"token_endpoint":"` + base + `/oauth2/v2.0/token","authorization_endpoint":"` + base +
			`/oauth2/v2.0/authorize","issuer":"https://login.microsoftonline.com/` + testTenant + `/v2.0"}`)
	case strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token"):
		if err := r.ParseForm(); err != nil {
			return nil, err
		}
		f.assertions = append(f.assertions, r.PostForm.Get("client_assertion"))
		return reply(`{"access_token":"at","token_type":"Bearer","expires_in":60}`)
	}
	return nil, fmt.Errorf("unexpected request %s", r.URL)
}

const testTenant = "00000000-0000-0000-0000-000000000001"

// TestGitHubOIDCFreshAssertionPerTokenRequest is the V-028 check: every
// token request azidentity sends to Entra carries a new GitHub OIDC token,
// so a run past the first token's lifetime does not depend on an expired
// GitHub token. Entra and GitHub are both fakes; nothing leaves the process.
func TestGitHubOIDCFreshAssertionPerTokenRequest(t *testing.T) {
	var calls atomic.Int32
	srv := fakeGitHub(t, &calls)
	gh, err := newGitHubOIDC(env(map[string]string{githubTokenURLEnv: srv.URL + "/token?api-version=2.0", githubTokenEnv: "request-token"}), srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	entra := &fakeEntra{}
	cred, err := azidentity.NewClientAssertionCredential(testTenant, "client", gh.assertion, &azidentity.ClientAssertionCredentialOptions{
		ClientOptions: azcore.ClientOptions{Transport: entra}, DisableInstanceDiscovery: true})
	if err != nil {
		t.Fatal(err)
	}
	// Entra's fake tokens expire in 60 s, inside MSAL's refresh margin, so
	// the second request for the same scope is a refresh, as after an hour
	// of collection.
	for _, scope := range []string{GraphScope, GraphScope} {
		if _, err := cred.GetToken(context.Background(), policy.TokenRequestOptions{Scopes: []string{scope}}); err != nil {
			t.Fatal(err)
		}
	}
	if want := []string{"jwt-1", "jwt-2"}; strings.Join(entra.assertions, ",") != strings.Join(want, ",") {
		t.Errorf("assertions sent to Entra %v, want %v (a new GitHub token per request)", entra.assertions, want)
	}
}

// Review finding: the Graph client no longer retries token errors, so one
// GitHub 5xx at a token refresh failed a collector. The OIDC request now
// retries 429, 5xx and network errors, a bounded number of times, and
// nothing else.
func TestGitHubOIDCRetriesTransientFailures(t *testing.T) {
	cases := []struct {
		name     string
		statuses []int // per call; past the end, 200
		ok       bool
		calls    int32
	}{
		{"one 503", []int{503}, true, 2},
		{"two 502 then ok", []int{502, 429}, true, 3},
		{"always 503", []int{503, 503, 503, 503}, false, oidcAttempts},
		{"403 is not retried", []int{403, 403}, false, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				n := int(calls.Add(1))
				if n <= len(tc.statuses) {
					w.WriteHeader(tc.statuses[n-1])
					return
				}
				_, _ = w.Write([]byte(`{"value":"jwt"}`))
			}))
			defer srv.Close()
			gh, err := newGitHubOIDC(env(map[string]string{githubTokenURLEnv: srv.URL, githubTokenEnv: "t"}), srv.Client())
			if err != nil {
				t.Fatal(err)
			}
			gh.sleep = func(context.Context, time.Duration) error { return nil }
			tok, err := gh.assertion(context.Background())
			if (err == nil) != tc.ok || (tc.ok && tok != "jwt") {
				t.Errorf("token %q, err %v", tok, err)
			}
			if calls.Load() != tc.calls {
				t.Errorf("%d requests, want %d", calls.Load(), tc.calls)
			}
		})
	}
}
