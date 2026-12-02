package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestFixturesLargeRoundTrip generates a small bluebook-large, collects it
// from replay and analyzes it: the scale test's pipeline at a size that
// runs in every test run.
func TestFixturesLargeRoundTrip(t *testing.T) {
	dir := t.TempDir()
	tenant := filepath.Join(dir, "tenant")
	code, out, errOut := runCLI(t, "fixtures", "large", "--users", "50", "--devices-per-user", "2", "--regions", "5", "--out", tenant)
	if code != 0 || !strings.Contains(out, "100 devices") {
		t.Fatalf("fixtures large: code %d, %q %q", code, out, errOut)
	}
	db := filepath.Join(dir, "large.exm.db")
	if code, _, errOut := runCLI(t, "collect", "--replay", tenant, "--out", db); code != 0 {
		t.Fatalf("collect: code %d: %s", code, errOut)
	}
	if code, _, errOut := runCLI(t, "analyze", db); code > 1 {
		t.Fatalf("analyze: code %d: %s", code, errOut)
	}

	// A directory that is not empty is refused, so nothing is mixed in.
	if code, _, _ := runCLI(t, "fixtures", "large", "--users", "50", "--regions", "5", "--out", tenant); code != exitUsage {
		t.Errorf("non-empty --out: code %d, want %d", code, exitUsage)
	}
	if code, _, _ := runCLI(t, "fixtures", "large", "--users", "51", "--regions", "5", "--out", filepath.Join(dir, "x")); code != exitUsage {
		t.Errorf("uneven regions: code %d, want %d", code, exitUsage)
	}
	if _, err := os.Stat(filepath.Join(tenant, "graph")); err != nil {
		t.Fatal(err)
	}
}
