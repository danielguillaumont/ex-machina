package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDetectionsCommand(t *testing.T) {
	path, _ := collected(t)
	out := filepath.Join(t.TempDir(), "rules")
	code, stdout, stderr := runCLI(t, "detections", path, "--out", out, "--bulk", "3")
	if code != exitOK {
		t.Fatalf("detections: exit %d: %s", code, stderr)
	}
	if !strings.Contains(stdout, "EXM-D-001") || !strings.Contains(stdout, "wrote ") {
		t.Errorf("stdout:\n%s", stdout)
	}
	raw, err := os.ReadFile(filepath.Join(out, "EXM-D-001.kql"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "| where Devices >= 3") {
		t.Errorf("--bulk not applied:\n%s", raw)
	}
	for _, suffix := range []string{".fire.kql", ".quiet.kql"} {
		if _, err := os.Stat(filepath.Join(out, "EXM-D-001"+suffix)); err != nil {
			t.Error(err)
		}
	}
	if code, _, _ := runCLI(t, "detections", filepath.Join(t.TempDir(), "missing.exm.db")); code != exitUsage {
		t.Errorf("missing snapshot: exit %d, want %d", code, exitUsage)
	}
}

func TestTripwiresCommand(t *testing.T) {
	path, _ := collected(t)
	code, stdout, stderr := runCLI(t, "tripwires", path, "--top", "3")
	if code != exitOK {
		t.Fatalf("tripwires: exit %d: %s", code, stderr)
	}
	if !strings.Contains(stdout, "TRIPWIRES") || !strings.Contains(stdout, "   1. ") || strings.Contains(stdout, "   4. ") ||
		!strings.Contains(stdout, readOnlyFooter) {
		t.Errorf("stdout:\n%s", stdout)
	}
	code, stdout, _ = runCLI(t, "tripwires", path, "--format", "json", "--top", "0")
	var ts []struct {
		Name       string   `json:"name"`
		Identities int      `json:"identities"`
		Rules      []string `json:"rules"`
	}
	if err := json.Unmarshal([]byte(stdout), &ts); code != exitOK || err != nil || len(ts) == 0 || ts[0].Identities < 1 || ts[0].Rules == nil {
		t.Fatalf("json: exit %d, err %v, %+v", code, err, ts)
	}
	code, stdout, _ = runCLI(t, "tripwires", path, "--format", "md")
	if code != exitOK || !strings.HasPrefix(stdout, "# Tripwires") || !strings.Contains(stdout, "| 1 | ") {
		t.Errorf("md: exit %d:\n%s", code, stdout)
	}
	if code, _, _ := runCLI(t, "tripwires", path, "--format", "html"); code != exitUsage {
		t.Errorf("--format html: exit %d, want %d", code, exitUsage)
	}
}
