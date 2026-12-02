package auth

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
)

type countingCred struct {
	calls  int
	expiry time.Time
	err    error
	scopes []string
}

func (c *countingCred) GetToken(_ context.Context, o policy.TokenRequestOptions) (azcore.AccessToken, error) {
	c.calls++
	c.scopes = o.Scopes
	if c.err != nil {
		return azcore.AccessToken{}, c.err
	}
	return azcore.AccessToken{Token: "t" + strings.Repeat("x", c.calls), ExpiresOn: c.expiry}, nil
}

func TestTokenSourceCachesUntilNearExpiry(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	cred := &countingCred{expiry: now.Add(time.Hour)}
	ts := &TokenSource{Credential: cred, now: func() time.Time { return now }}
	ctx := context.Background()

	a, _ := ts.Token(ctx)
	b, _ := ts.Token(ctx)
	if a != b || cred.calls != 1 {
		t.Fatalf("token not cached: calls=%d", cred.calls)
	}
	if len(cred.scopes) != 1 || cred.scopes[0] != GraphScope {
		t.Errorf("scopes = %v", cred.scopes)
	}
	now = now.Add(56 * time.Minute) // inside the 5 minute refresh margin
	c, _ := ts.Token(ctx)
	if c == a || cred.calls != 2 {
		t.Errorf("token not refreshed near expiry: calls=%d", cred.calls)
	}
}

func TestTokenSourceError(t *testing.T) {
	ts := &TokenSource{Credential: &countingCred{err: errors.New("denied")}}
	if _, err := ts.Token(context.Background()); err == nil || !strings.Contains(err.Error(), "denied") {
		t.Fatalf("err = %v", err)
	}
}

func TestNewCredentialValidation(t *testing.T) {
	if _, err := NewCredential(Config{Mode: "password"}); err == nil {
		t.Error("unknown mode accepted")
	}
	if _, err := NewCredential(Config{Mode: ModeCert, TenantID: "t"}); err == nil {
		t.Error("cert mode without client id and cert path accepted")
	}
	if _, err := NewCredential(Config{Mode: ModeCert, TenantID: "t", ClientID: "c", CertPath: "does-not-exist.pem"}); err == nil {
		t.Error("missing certificate file accepted")
	}
}

func TestNewCredentialOfflineModes(t *testing.T) {
	// Constructing these credentials does not touch the network.
	for _, m := range []Mode{ModeDeviceCode, ModeAzureCLI} {
		if _, err := NewCredential(Config{Mode: m}); err != nil {
			t.Errorf("%s: %v", m, err)
		}
	}
}

// hostRecorder records where azidentity sends requests, and fails them.
type hostRecorder struct{ hosts []string }

func (h *hostRecorder) Do(req *http.Request) (*http.Response, error) {
	h.hosts = append(h.hosts, req.URL.Host)
	// A 400 is not retried, so the test stays fast.
	return &http.Response{StatusCode: http.StatusBadRequest, Header: http.Header{}, Request: req,
		Body: io.NopCloser(strings.NewReader(`{"error":"invalid_request"}`))}, nil
}

// Egress review: without a pinned cloud, AZURE_AUTHORITY_HOST redirected
// sign-in, and with it the GitHub OIDC assertion, to any https host.
func TestSignInIgnoresAuthorityHostFromEnvironment(t *testing.T) {
	// .invalid never resolves (RFC 2606), so even if this regresses and
	// azidentity ignores the test transport, nothing leaves the machine.
	t.Setenv("AZURE_AUTHORITY_HOST", "https://attacker.invalid/")
	rec := &hostRecorder{}
	azTransport = rec
	t.Cleanup(func() { azTransport = nil })
	cred, err := NewCredential(Config{Mode: ModeGitHubOIDC, TenantID: "00000000-0000-0000-0000-000000000001", ClientID: "00000000-0000-0000-0000-000000000002",
		Getenv: env(map[string]string{githubTokenURLEnv: "https://token.invalid/x", githubTokenEnv: "t"})})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = cred.GetToken(context.Background(), policy.TokenRequestOptions{Scopes: []string{"https://graph.microsoft.com/.default"}})
	if len(rec.hosts) == 0 {
		t.Fatal("no sign-in request was made")
	}
	for _, h := range rec.hosts {
		if h != "login.microsoftonline.com" {
			t.Errorf("sign-in request to %s", h)
		}
	}
}

func TestGitHubOIDCDoesNotFollowRedirects(t *testing.T) {
	var calls atomic.Int32
	srv := fakeGitHub(t, &calls)
	redir := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, srv.URL+"/token?api-version=2.0", http.StatusFound)
	}))
	defer redir.Close()
	gh, err := newGitHubOIDC(env(map[string]string{githubTokenURLEnv: redir.URL, githubTokenEnv: "request-token"}), nil)
	if err != nil {
		t.Fatal(err)
	}
	gh.client.Transport = redir.Client().Transport // trust the test certificate, keep our redirect policy
	if _, err := gh.assertion(context.Background()); err == nil {
		t.Error("a redirected token request succeeded")
	}
	if calls.Load() != 0 {
		t.Errorf("the redirect was followed (%d requests to its target)", calls.Load())
	}
}
