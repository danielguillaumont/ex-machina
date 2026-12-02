package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestCollectRecordThenReplay records a replay of bluebook-small, then
// collects from the recording alone. Both snapshots must be identical.
func TestCollectRecordThenReplay(t *testing.T) {
	rec := filepath.Join(t.TempDir(), "rec")
	code, h1, stderr := collectHash(t, "--replay", smallFixture, "--record", rec)
	if code != exitOK || h1 == "" {
		t.Fatalf("record: exit %d, hash %q: %s", code, h1, stderr)
	}
	if !strings.Contains(stderr, "do not commit it unsanitized") {
		t.Errorf("no warning about real tenant data: %q", stderr)
	}
	for _, f := range []string{UnsanitizedMarker, "token-audit.json"} {
		if _, err := os.Stat(filepath.Join(rec, f)); err != nil {
			t.Errorf("recording has no %s: %v", f, err)
		}
	}
	graph, err := os.ReadDir(filepath.Join(rec, "graph"))
	if err != nil || len(graph) == 0 {
		t.Fatalf("recording has no graph entries: %v", err)
	}

	code, h2, stderr := collectHash(t, "--replay", rec)
	if code != exitOK {
		t.Fatalf("replay of the recording: exit %d: %s", code, stderr)
	}
	if h1 != h2 {
		t.Errorf("replay of the recording differs: %s vs %s", h1, h2)
	}
}

func TestCollectRecordRefusesNonEmptyDir(t *testing.T) {
	rec := t.TempDir()
	if err := os.WriteFile(filepath.Join(rec, "x"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := collectHash(t, "--replay", smallFixture, "--record", rec)
	if code != exitUsage || !strings.Contains(stderr, "not empty") {
		t.Errorf("exit %d, stderr %q; want exit %d and a not-empty error", code, stderr, exitUsage)
	}
}
