package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/graphhttp"
)

type fixedToken string

func (f fixedToken) Token(context.Context) (string, error) { return string(f), nil }

func testJWT(t *testing.T, claims map[string]any) string {
	t.Helper()
	b, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	e := base64.RawURLEncoding
	return e.EncodeToString([]byte(`{"alg":"none"}`)) + "." + e.EncodeToString(b) + ".x"
}

// runWithToken runs the CLI with a fake token source; no credential or
// network is used.
func runWithToken(t *testing.T, token string, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	root, opts := newRootCmd(&out, &errb)
	opts.tokenSource = func(*globalOptions) (graphhttp.TokenSource, error) { return fixedToken(token), nil }
	root.SetArgs(args)
	err := root.Execute()
	var ee *exitError
	if err != nil && (!errors.As(err, &ee) || ee.err != nil) {
		errb.WriteString(err.Error())
	}
	return codeFor(err), out.String(), errb.String()
}

func TestAuthCheckReadOnly(t *testing.T) {
	tok := testJWT(t, map[string]any{"aud": "https://graph.microsoft.com", "idtyp": "app", "app_displayname": "exm-reader",
		"roles": []string{"Directory.Read.All", "DeviceManagementRBAC.Read.All"}})
	code, out, _ := runWithToken(t, tok, "auth", "check")
	if code != exitOK {
		t.Fatalf("exit = %d, out = %s", code, out)
	}
	for _, want := range []string{"exm-reader", "app-only", "OK: every permission is read-only"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
}

func TestAuthCheckFlagsWrite(t *testing.T) {
	tok := testJWT(t, map[string]any{"aud": "https://graph.microsoft.com", "upn": "nathan@bluebook.test",
		"scp": "Directory.Read.All DeviceManagementManagedDevices.PrivilegedOperations.All"})
	code, out, _ := runWithToken(t, tok, "auth", "check")
	if code != exitFindings {
		t.Fatalf("exit = %d, want %d", code, exitFindings)
	}
	if !strings.Contains(out, "WRITE  DeviceManagementManagedDevices.PrivilegedOperations.All") || !strings.Contains(out, "EXM-R-008") {
		t.Errorf("write permission not flagged:\n%s", out)
	}
}

func TestAuthCheckJSON(t *testing.T) {
	tok := testJWT(t, map[string]any{"aud": "https://graph.microsoft.com", "upn": "a@bluebook.test", "scp": "User.ReadWrite.All"})
	code, out, _ := runWithToken(t, tok, "auth", "check", "--json")
	if code != exitFindings {
		t.Fatalf("exit = %d", code)
	}
	var v struct {
		WritePermissions []string `json:"writePermissions"`
	}
	if err := json.Unmarshal([]byte(out), &v); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	if len(v.WritePermissions) != 1 {
		t.Errorf("writePermissions = %v", v.WritePermissions)
	}
}

func TestAuthCheckRejectsNonGraphToken(t *testing.T) {
	tok := testJWT(t, map[string]any{"aud": "https://management.azure.com", "scp": "user_impersonation"})
	code, _, errOut := runWithToken(t, tok, "auth", "check")
	if code != exitUsage || !strings.Contains(errOut, "not Microsoft Graph") {
		t.Fatalf("exit = %d, stderr = %q", code, errOut)
	}
}

func TestAuthCheckMalformedToken(t *testing.T) {
	code, _, _ := runWithToken(t, "not-a-jwt", "auth", "check")
	if code != exitUsage {
		t.Fatalf("exit = %d", code)
	}
}
