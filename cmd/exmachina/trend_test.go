package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTrend(t *testing.T) {
	before, after := forgedPair(t)
	code, stdout, stderr := runCLI(t, "trend", before, after)
	if code != exitOK {
		t.Fatalf("trend: exit %d: %s", code, stderr)
	}
	for _, want := range []string{"EX MACHINA TREND  2 snapshots", "before.exm.db", "after.exm.db", "widest reach", readOnlyFooter} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout has no %q:\n%s", want, stdout)
		}
	}

	// The exclusion adds findings, so a rise fails the run.
	code, _, stderr = runCLI(t, "trend", before, after, "--fail-on-rise", "low")
	if code != exitFindings || !strings.Contains(stderr, "rose from") {
		t.Errorf("--fail-on-rise low: exit %d, stderr %q", code, stderr)
	}

	out := filepath.Join(t.TempDir(), "trend.json")
	if code, _, stderr := runCLI(t, "trend", before, after, "--format", "json", "--out", out); code != exitOK {
		t.Fatalf("json: exit %d: %s", code, stderr)
	}
	var tr struct {
		Points []struct {
			Findings int `json:"findings"`
		} `json:"points"`
	}
	if err := json.Unmarshal(mustRead(t, out), &tr); err != nil || len(tr.Points) != 2 || tr.Points[1].Findings <= tr.Points[0].Findings {
		t.Errorf("trend JSON: %v %+v", err, tr)
	}
}

func TestTrendRefusals(t *testing.T) {
	before, after := forgedPair(t)
	small, _ := collected(t)
	for _, args := range [][]string{
		{"trend", before},
		{"trend", before, after, "--format", "html"},
		{"trend", before, after, "--fail-on-rise", "info"},
		{"trend", small, after},
	} {
		if code, _, stderr := runCLI(t, args...); code != exitUsage {
			t.Errorf("%v: exit %d, want %d: %s", args, code, exitUsage, stderr)
		}
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
