package auth

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/cloud"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
)

// GraphScope requests the permissions already consented for the app on
// Microsoft Graph. Source: https://learn.microsoft.com/entra/identity-platform/scopes-oidc#the-default-scope
const GraphScope = "https://graph.microsoft.com/.default"

// CertPasswordEnv names the environment variable holding the password of an
// encrypted certificate file. Passwords are never taken as flags, so they
// don't land in shell history.
const CertPasswordEnv = "EXMACHINA_CERT_PASSWORD" //nolint:gosec // env var name, not a credential

// Mode is an authentication mode.
type Mode string

// Supported modes. Client secrets are deliberately not supported.
const (
	ModeDeviceCode Mode = "devicecode"
	ModeAzureCLI   Mode = "azcli"
	ModeCert       Mode = "cert"
	// ModeGitHubOIDC signs in from a GitHub Actions job with workload
	// identity federation: no secret, no certificate (github_oidc.go).
	ModeGitHubOIDC Mode = "github-oidc"
)

// Config selects and configures a credential.
type Config struct {
	Mode     Mode
	TenantID string
	ClientID string
	CertPath string
	// Prompt receives device-code instructions. Defaults to stderr.
	Prompt io.Writer
	// Getenv reads environment variables (github-oidc). Defaults to
	// os.Getenv; tests replace it.
	Getenv func(string) string
	// Logger receives debug events, never tokens. Defaults to discard.
	Logger *slog.Logger
}

// azTransport replaces azidentity's HTTP transport in tests. Nil in use.
var azTransport policy.Transporter

// clientOptions pins sign-in to the public cloud's authority host. Without
// a cloud, azidentity reads AZURE_AUTHORITY_HOST from the environment, so a
// step earlier in a workflow could send the certificate or OIDC assertion
// to another host (egress review, 2026-12-02). Graph is only ever
// graph.microsoft.com, so the public cloud is the only one Ex Machina uses.
func clientOptions() azcore.ClientOptions {
	return azcore.ClientOptions{Cloud: cloud.AzurePublic, Transport: azTransport}
}

// NewCredential builds an azidentity credential for cfg.
func NewCredential(cfg Config) (azcore.TokenCredential, error) {
	switch cfg.Mode {
	case ModeDeviceCode:
		prompt := cfg.Prompt
		if prompt == nil {
			prompt = os.Stderr
		}
		cred, err := azidentity.NewDeviceCodeCredential(&azidentity.DeviceCodeCredentialOptions{
			ClientOptions: clientOptions(),
			TenantID:      cfg.TenantID,
			ClientID:      cfg.ClientID,
			UserPrompt: func(_ context.Context, m azidentity.DeviceCodeMessage) error {
				_, err := fmt.Fprintln(prompt, m.Message)
				return err
			},
		})
		if err != nil {
			return nil, fmt.Errorf("auth: device code credential: %w", err)
		}
		return cred, nil
	case ModeAzureCLI:
		cred, err := azidentity.NewAzureCLICredential(&azidentity.AzureCLICredentialOptions{TenantID: cfg.TenantID})
		if err != nil {
			return nil, fmt.Errorf("auth: azure cli credential: %w", err)
		}
		return cred, nil
	case ModeCert:
		if cfg.TenantID == "" || cfg.ClientID == "" || cfg.CertPath == "" {
			return nil, errors.New("auth: --auth cert needs --tenant, --client-id and --cert")
		}
		data, err := os.ReadFile(cfg.CertPath)
		if err != nil {
			return nil, fmt.Errorf("auth: read certificate: %w", err)
		}
		var password []byte
		if p := os.Getenv(CertPasswordEnv); p != "" {
			password = []byte(p)
		}
		certs, key, err := azidentity.ParseCertificates(data, password)
		if err != nil {
			return nil, fmt.Errorf("auth: parse certificate: %w", err)
		}
		cred, err := azidentity.NewClientCertificateCredential(cfg.TenantID, cfg.ClientID, certs, key,
			&azidentity.ClientCertificateCredentialOptions{ClientOptions: clientOptions()})
		if err != nil {
			return nil, fmt.Errorf("auth: certificate credential: %w", err)
		}
		return cred, nil
	case ModeGitHubOIDC:
		if cfg.TenantID == "" || cfg.ClientID == "" {
			return nil, errors.New("auth: --auth github-oidc needs --tenant and --client-id")
		}
		getenv := cfg.Getenv
		if getenv == nil {
			getenv = os.Getenv
		}
		gh, err := newGitHubOIDC(getenv, nil)
		if err != nil {
			return nil, err
		}
		if cfg.Logger != nil {
			gh.log = cfg.Logger
		}
		cred, err := azidentity.NewClientAssertionCredential(cfg.TenantID, cfg.ClientID, gh.assertion,
			&azidentity.ClientAssertionCredentialOptions{ClientOptions: clientOptions()})
		if err != nil {
			return nil, fmt.Errorf("auth: github oidc credential: %w", err)
		}
		return cred, nil
	default:
		return nil, fmt.Errorf("auth: unknown mode %q", cfg.Mode)
	}
}

// TokenSource adapts an azcore.TokenCredential to graphhttp.TokenSource and
// reuses a token until five minutes before it expires.
type TokenSource struct {
	Credential azcore.TokenCredential

	mu  sync.Mutex
	tok azcore.AccessToken
	now func() time.Time
}

// refreshMargin is how long before expiry a cached token is replaced.
const refreshMargin = 5 * time.Minute

// Token returns a Graph access token.
func (s *TokenSource) Token(ctx context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now
	if s.now != nil {
		now = s.now
	}
	if s.tok.Token != "" && now().Add(refreshMargin).Before(s.tok.ExpiresOn) {
		return s.tok.Token, nil
	}
	tok, err := s.Credential.GetToken(ctx, policy.TokenRequestOptions{Scopes: []string{GraphScope}})
	if err != nil {
		return "", fmt.Errorf("auth: get token: %w", err)
	}
	s.tok = tok
	return tok.Token, nil
}
