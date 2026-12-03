package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const hedwigRoot = "../../fixtures/hedwig"

func TestHedwigVerify(t *testing.T) {
	code, out, errOut := runCLI(t, "hedwig", "verify", "--root", hedwigRoot)
	if code != exitOK {
		t.Fatalf("exit %d: %s\n%s", code, out, errOut)
	}
	for _, want := range []string{"PASS  quiet (0 alerts)", "PASS  silent-watcher (1 alerts)", "PASS  wipe-on-canary (3 alerts)"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestHedwigVerifyFailsOnAWrongKey(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "broken")
	src := filepath.Join(hedwigRoot, "silent-watcher")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"scenario.yaml", "polls.jsonl"} {
		raw, err := os.ReadFile(filepath.Join(src, f))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, f), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "expected.yaml"), []byte("alerts: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, _ := runCLI(t, "hedwig", "verify", "--root", root)
	if code != exitFindings || !strings.Contains(out, "FAIL  broken") || !strings.Contains(out, "EXM-H-003 on canary-02: 1 unexpected") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
}

func TestHedwigRun(t *testing.T) {
	code, out, errOut := runCLI(t, "hedwig", "run", "--root", hedwigRoot, "wipe-on-canary")
	if code != exitOK {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	for _, want := range []string{
		`2026-11-30T10:15:00Z  EXM-H-001  CANARY-01  remote action "wipe" pending`,
		"2026-11-30T10:16:00Z  EXM-H-004  CANARY-01  wipe_failed",
		"2026-11-30T10:25:00Z  EXM-H-002  CANARY-01",
		"3 alerts",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	for _, bad := range []string{"../quiet", ".", "nope"} {
		if code, _, _ := runCLI(t, "hedwig", "run", "--root", hedwigRoot, bad); code != exitUsage {
			t.Errorf("run %q: exit %d, want %d", bad, code, exitUsage)
		}
	}
}
