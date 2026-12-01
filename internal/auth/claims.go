// Package auth obtains Microsoft Graph tokens and audits them.
//
// The self-audit decodes Ex Machina's own access token and reports any
// permission that is not read-only (finding EXM-R-008). Ex Machina only needs
// to read; a token that can write is a liability if it leaks.
package auth

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Claims are the access-token claims Ex Machina uses. The token is not
// verified: Ex Machina only inspects its own token, which it got from Entra
// over TLS, and Graph verifies it on every call.
//
// Claim names: https://learn.microsoft.com/entra/identity-platform/access-token-claims-reference
type Claims struct {
	Audience          string   `json:"aud"`
	TenantID          string   `json:"tid"`
	ObjectID          string   `json:"oid"`
	AppID             string   `json:"appid"`
	AuthorizedParty   string   `json:"azp"`
	AppDisplayName    string   `json:"app_displayname"`
	IDType            string   `json:"idtyp"`
	UPN               string   `json:"upn"`
	PreferredUsername string   `json:"preferred_username"`
	Name              string   `json:"name"`
	Scope             string   `json:"scp"`
	Roles             []string `json:"roles"`
	ExpiresAt         int64    `json:"exp"`
}

// ErrMalformedToken is returned for anything that is not a three-part JWT
// with a JSON payload.
var ErrMalformedToken = errors.New("auth: malformed access token")

// DecodeClaims decodes the payload of a JWT access token without verifying
// its signature.
func DecodeClaims(token string) (*Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("%w: want 3 parts, got %d", ErrMalformedToken, len(parts))
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return nil, fmt.Errorf("%w: payload is not base64url: %w", ErrMalformedToken, err)
	}
	var c Claims
	if err := json.Unmarshal(payload, &c); err != nil {
		return nil, fmt.Errorf("%w: payload is not JSON: %w", ErrMalformedToken, err)
	}
	return &c, nil
}

// AppOnly reports whether the token was issued to an application rather than
// a signed-in user. Entra sets idtyp=app for app-only tokens when the optional
// claim is configured; otherwise an app-only token has roles but no scp.
func (c *Claims) AppOnly() bool {
	if c.IDType != "" {
		return c.IDType == "app"
	}
	return c.Scope == "" && len(c.Roles) > 0
}

// Principal returns a human-readable name for whoever holds the token.
func (c *Claims) Principal() string {
	switch {
	case c.UPN != "":
		return c.UPN
	case c.PreferredUsername != "":
		return c.PreferredUsername
	case c.AppDisplayName != "":
		return c.AppDisplayName
	case c.AppID != "":
		return c.AppID
	case c.AuthorizedParty != "":
		return c.AuthorizedParty
	}
	return c.ObjectID
}

// Permissions returns delegated scopes (scp) and application roles (roles),
// sorted and de-duplicated.
func (c *Claims) Permissions() []string {
	var out []string
	out = append(out, strings.Fields(c.Scope)...)
	out = append(out, c.Roles...)
	slices.Sort(out)
	return slices.Compact(out)
}

// WritePermissions returns every permission that is not provably read-only.
func (c *Claims) WritePermissions() []string {
	var out []string
	for _, p := range c.Permissions() {
		if !IsReadOnlyPermission(p) {
			out = append(out, p)
		}
	}
	return out
}

// GraphAudiences are the audience values of a Microsoft Graph token: the
// resource URI, and the Microsoft Graph application ID (a documented
// well-known first-party app ID, not a permission ID).
// Source: https://learn.microsoft.com/graph/permissions-reference (resolves
// permission IDs via servicePrincipals(appId='00000003-0000-0000-c000-000000000000')).
var GraphAudiences = []string{
	"https://graph.microsoft.com",
	"https://graph.microsoft.com/",
	"00000003-0000-0000-c000-000000000000",
}

// IsGraphToken reports whether the token is for Microsoft Graph.
func (c *Claims) IsGraphToken() bool {
	return slices.Contains(GraphAudiences, strings.ToLower(c.Audience))
}
