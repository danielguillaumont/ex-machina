package main

import (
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
