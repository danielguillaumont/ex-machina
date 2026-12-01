package auth

import (
	"context"
	"errors"
	"strings"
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
