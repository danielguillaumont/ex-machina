package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const smallFixture = "../../fixtures/bluebook-small"

var hashLine = regexp.MustCompile(`(?m)^hash +([0-9a-f]{64})$`)

func collectHash(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "t.exm.db")
	code, stdout, stderr := runCLI(t, append([]string{"collect", "--out", out}, args...)...)
	m := hashLine.FindStringSubmatch(stdout)
	if m == nil {
		return code, "", stderr
	}
	return code, m[1], stderr
}

// TestCollectReplayTwiceSameHash is the M3 gate, run through the CLI.
func TestCollectReplayTwiceSameHash(t *testing.T) {
	code1, h1, errOut := collectHash(t, "--replay", smallFixture)
	if code1 != exitOK || h1 == "" {
		t.Fatalf("exit %d, hash %q: %s", code1, h1, errOut)
	}
	_, h2, _ := collectHash(t, "--replay", smallFixture)
	if h1 != h2 {
		t.Fatalf("hashes differ: %s vs %s", h1, h2)
	}
}

func TestCollectRefusesBadOut(t *testing.T) {
	if code, _, _ := runCLI(t, "collect", "--replay", smallFixture, "--out", filepath.Join(t.TempDir(), "x.db")); code != exitUsage {
		t.Errorf("bad extension: exit %d, want %d", code, exitUsage)
	}
	if code, _, _ := runCLI(t, "collect", "--replay", filepath.Join(t.TempDir(), "missing"), "--out", filepath.Join(t.TempDir(), "x.exm.db")); code != exitUsage {
		t.Errorf("missing replay dir: exit %d, want %d", code, exitUsage)
	}
}

// copyFixture copies the small fixture so a test can alter it.
func copyFixture(t *testing.T) string {
	t.Helper()
	dst := t.TempDir()
	err := filepath.WalkDir(smallFixture, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(smallFixture, path)
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o750)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, raw, 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
	return dst
}

func TestCollectPartialExitCode(t *testing.T) {
	dir := copyFixture(t)
	denied := `[{"request":{"method":"GET","url":"/beta/deviceManagement/roleScopeTags"},` +
		`"response":{"status":403,"body":{"error":{"code":"Forbidden","message":"denied"}}}}]`
	if err := os.WriteFile(filepath.Join(dir, "graph", "beta-deviceManagement-roleScopeTags.json"), []byte(denied), 0o600); err != nil {
		t.Fatal(err)
	}
	code, h, errOut := collectHash(t, "--replay", dir)
	if code != exitPartial {
		t.Fatalf("exit %d, want %d: %s", code, exitPartial, errOut)
	}
	if h == "" || !strings.Contains(errOut, "scope_tags failed") {
		t.Errorf("want a sealed snapshot and the failed collector named; hash %q, stderr %q", h, errOut)
	}
}

func TestCollectWarnsOnWritePermissions(t *testing.T) {
	dir := copyFixture(t)
	audit := `{"principal":"x","tenantId":"t","appOnly":true,"graphToken":true,` +
		`"permissions":["Directory.Read.All","DeviceManagementManagedDevices.ReadWrite.All"],"writePermissions":[]}`
	if err := os.WriteFile(filepath.Join(dir, "token-audit.json"), []byte(audit), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := collectHash(t, "--replay", dir)
	if code != exitOK {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	// The recorded (empty) write list is ignored and recomputed.
	if !strings.Contains(errOut, "EXM-R-008") || !strings.Contains(errOut, "DeviceManagementManagedDevices.ReadWrite.All") {
		t.Errorf("stderr = %q, want a write-permission warning", errOut)
	}
}

func TestCollectExclusionsErrors(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(bad, []byte("version: 1\nexclusions:\n  - {policy: p, app_id: not-a-guid}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := runCLI(t, "collect", "--replay", smallFixture, "--maa-exclusions", bad, "--out", filepath.Join(dir, "a.exm.db"))
	if code != exitUsage || !strings.Contains(stderr, "application (client) ID") {
		t.Errorf("bad file: exit %d, stderr %q", code, stderr)
	}
	// bluebook-small has no MAA policies, so any exclusion names an unknown
	// policy. The snapshot is left unsealed, and analyze refuses it.
	unknown := filepath.Join(dir, "unknown.yaml")
	if err := os.WriteFile(unknown, []byte("version: 1\nexclusions:\n  - {policy: Wipe, app_id: 11111111-2222-3333-4444-555555555555}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "b.exm.db")
	code, _, stderr = runCLI(t, "collect", "--replay", smallFixture, "--maa-exclusions", unknown, "--out", out)
	if code != exitUsage || !strings.Contains(stderr, "no access policy") {
		t.Errorf("unknown policy: exit %d, stderr %q", code, stderr)
	}
	if code, _, stderr := runCLI(t, "analyze", out); code != exitUsage || !strings.Contains(stderr, "not sealed") {
		t.Errorf("analyze after failed exclusions: exit %d, stderr %q", code, stderr)
	}
}

// TestCollectAgentsFile: --agents declares agents (EXM-R-007); a bad file or
// an entry that matches nobody is a usage error, and the snapshot stays
// unsealed.
func TestCollectAgentsFile(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(bad, []byte("version: 1\nagents:\n  - {name: bot}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := runCLI(t, "collect", "--replay", smallFixture, "--agents", bad, "--out", filepath.Join(dir, "a.exm.db"))
	if code != exitUsage || !strings.Contains(stderr, "agents") {
		t.Errorf("bad file: exit %d, stderr %q", code, stderr)
	}

	unknown := filepath.Join(dir, "unknown.yaml")
	if err := os.WriteFile(unknown, []byte("version: 1\nagents:\n  - {upn: nobody@bluebook.test}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "b.exm.db")
	code, _, stderr = runCLI(t, "collect", "--replay", smallFixture, "--agents", unknown, "--out", out)
	if code != exitUsage || !strings.Contains(stderr, "upn nobody@bluebook.test") {
		t.Errorf("unknown agent: exit %d, stderr %q", code, stderr)
	}
	if code, _, stderr := runCLI(t, "analyze", out); code != exitUsage || !strings.Contains(stderr, "not sealed") {
		t.Errorf("analyze after failed agents: exit %d, stderr %q", code, stderr)
	}

	// Declaring a bluebook-small user makes no agent finding appear unless
	// they hold a destructive capability; nathan does.
	nathan := filepath.Join(dir, "nathan.yaml")
	if err := os.WriteFile(nathan, []byte("version: 1\nagents:\n  - {upn: nathan@bluebook.test}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out = filepath.Join(dir, "c.exm.db")
	if code, _, stderr := runCLI(t, "collect", "--replay", smallFixture, "--agents", nathan, "--out", out); code != exitOK {
		t.Fatalf("collect: exit %d, stderr %q", code, stderr)
	}
	code, stdout, _ := runCLI(t, "report", out, "--format", "md")
	if code != exitOK || !strings.Contains(stdout, "nathan@bluebook.test is declared as an agent in agents.yaml and can wipe") {
		t.Errorf("declared agent: exit %d, report has no EXM-R-007 for nathan", code)
	}
}
