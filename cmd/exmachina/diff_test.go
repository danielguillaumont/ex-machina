package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// forgedPair collects bluebook-forged-key twice: before the Autopatch
// exclusion was added (no exclusions) and after (the fixture's default).
func forgedPair(t *testing.T) (before, after string) {
	t.Helper()
	dir := t.TempDir()
	none := filepath.Join(dir, "none.yaml")
	if err := os.WriteFile(none, []byte("version: 1\nexclusions: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	before, after = filepath.Join(dir, "before.exm.db"), filepath.Join(dir, "after.exm.db")
	if code, _, stderr := runCLI(t, "collect", "--replay", forgedFixture, "--maa-exclusions", none, "--out", before); code != exitOK {
		t.Fatalf("collect before: %s", stderr)
	}
	if code, _, stderr := runCLI(t, "collect", "--replay", forgedFixture, "--out", after); code != exitOK {
		t.Fatalf("collect after: %s", stderr)
	}
	return before, after
}

func TestDiffShowsTheExclusion(t *testing.T) {
	before, after := forgedPair(t)
	code, stdout, stderr := runCLI(t, "diff", before, after)
	if code != exitOK {
		t.Fatalf("diff: exit %d: %s", code, stderr)
	}
	for _, want := range []string{"EX MACHINA DIFF", "NEW", "EXM-F-006", "BlueBook Autopatch", readOnlyFooter} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout has no %q:\n%s", want, stdout)
		}
	}
	// The exclusion adds critical findings, so --fail-on critical fails;
	// the reverse diff resolves them and passes.
	if code, _, stderr := runCLI(t, "diff", before, after, "--fail-on", "critical"); code != exitFindings || !strings.Contains(stderr, "new") {
		t.Errorf("--fail-on critical: exit %d, stderr %q", code, stderr)
	}
	if code, _, stderr := runCLI(t, "diff", after, before, "--fail-on", "critical"); code != exitOK {
		t.Errorf("reverse --fail-on critical: exit %d: %s", code, stderr)
	}
}

func TestDiffJSONAndOut(t *testing.T) {
	before, after := forgedPair(t)
	out := filepath.Join(t.TempDir(), "diff.json")
	if code, _, stderr := runCLI(t, "diff", after, after, "--format", "json", "--out", out); code != exitOK {
		t.Fatalf("diff: %s", stderr)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var d struct {
		Summary struct {
			NoChange bool `json:"noChange"`
		} `json:"summary"`
	}
	if err := json.Unmarshal(raw, &d); err != nil || !d.Summary.NoChange {
		t.Errorf("same snapshot twice: noChange %v, err %v", d.Summary.NoChange, err)
	}
	code, stdout, _ := runCLI(t, "diff", before, after, "--format", "md")
	if code != exitOK || !strings.HasPrefix(stdout, "# Ex Machina diff") {
		t.Errorf("md: exit %d:\n%s", code, stdout)
	}
}

func TestDiffRefusals(t *testing.T) {
	before, after := forgedPair(t)
	small, _ := collected(t)
	for name, args := range map[string][]string{
		"other tenant":   {before, small},
		"bad format":     {before, after, "--format", "sarif"},
		"bad fail-on":    {before, after, "--fail-on", "severe"},
		"over snapshot":  {before, after, "--out", filepath.Join(t.TempDir(), "x.exm.db")},
		"missing old db": {filepath.Join(t.TempDir(), "gone.exm.db"), after},
	} {
		if code, _, _ := runCLI(t, append([]string{"diff"}, args...)...); code != exitUsage {
			t.Errorf("%s: exit %d, want %d", name, code, exitUsage)
		}
	}
}

// TestFailOnExperimental: declaring agents adds only experimental findings
// (EXM-R-007), which --fail-on skips unless --fail-on-experimental is set.
func TestFailOnExperimental(t *testing.T) {
	dir := t.TempDir()
	none := filepath.Join(dir, "none.yaml")
	if err := os.WriteFile(none, []byte("version: 1\nagents: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	before, after := filepath.Join(dir, "before.exm.db"), filepath.Join(dir, "after.exm.db")
	if code, _, stderr := runCLI(t, "collect", "--replay", agentsFixture, "--agents", none, "--out", before); code != exitOK {
		t.Fatalf("collect before: %s", stderr)
	}
	if code, _, stderr := runCLI(t, "collect", "--replay", agentsFixture, "--out", after); code != exitOK {
		t.Fatalf("collect after: %s", stderr)
	}

	code, _, stderr := runCLI(t, "diff", before, after, "--fail-on", "low")
	if code != exitOK || !strings.Contains(stderr, "note: 2 experimental findings at or above low not counted") {
		t.Errorf("--fail-on low: exit %d, stderr %q", code, stderr)
	}
	code, _, stderr = runCLI(t, "diff", before, after, "--fail-on", "low", "--fail-on-experimental")
	if code != exitFindings || !strings.Contains(stderr, "2 new findings at or above low") {
		t.Errorf("--fail-on-experimental: exit %d, stderr %q", code, stderr)
	}

	// report counts the non-experimental findings and notes the rest.
	code, _, stderr = runCLI(t, "report", after, "--format", "json", "--fail-on", "medium")
	if code != exitFindings || !strings.Contains(stderr, "note: 6 experimental findings at or above medium not counted") ||
		!strings.Contains(stderr, "23 findings at or above medium") {
		t.Errorf("report --fail-on medium: exit %d, stderr %q", code, stderr)
	}
	code, _, stderr = runCLI(t, "report", after, "--format", "json", "--fail-on", "medium", "--fail-on-experimental")
	if code != exitFindings || strings.Contains(stderr, "note:") || !strings.Contains(stderr, "29 findings at or above medium") {
		t.Errorf("report --fail-on-experimental: exit %d, stderr %q", code, stderr)
	}
}
