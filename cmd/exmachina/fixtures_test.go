package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const miniSpec = `name: mini
domain: mini.test
apps:
  - {key: graph, name: Microsoft Graph, app_id: 00000003-0000-0000-c000-000000000000, app_roles: [Directory.Read.All]}
users:
  - {key: "u{1..3}"}
devices:
  - {names: "D-{1..2}"}
`

func TestFixturesGenerate(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "mini")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tenant.yaml"), []byte(miniSpec), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runCLI(t, "fixtures", "generate", "--root", root, "--all")
	if code != exitOK {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	if !strings.Contains(out, "3 users") || !strings.Contains(out, "2 devices") {
		t.Errorf("output = %q", out)
	}
	if _, err := os.Stat(filepath.Join(dir, "graph", "v1-0-users.json")); err != nil {
		t.Errorf("users file not written: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "token-audit.json")); err != nil {
		t.Errorf("token audit not written: %v", err)
	}
}

func TestFixturesGenerateArgs(t *testing.T) {
	root := t.TempDir()
	for _, args := range [][]string{
		{"fixtures", "generate", "--root", root},               // neither name nor --all
		{"fixtures", "generate", "--root", root, "x", "--all"}, // both
		{"fixtures", "generate", "--root", root, "--all"},      // no fixtures
	} {
		if code, _, _ := runCLI(t, args...); code != exitUsage {
			t.Errorf("%v: exit %d, want %d", args, code, exitUsage)
		}
	}
	if code, _, _ := runCLI(t, "fixtures", "generate", "--root", root, "missing"); code == exitOK {
		t.Error("missing fixture accepted")
	}
}
