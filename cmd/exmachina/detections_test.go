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

func TestBrakesCommand(t *testing.T) {
	path, _ := collected(t)
	if code, _, stderr := runCLI(t, "brakes", path); code != exitUsage || !strings.Contains(stderr, "--break-glass") {
		t.Errorf("no --break-glass: exit %d: %s", code, stderr)
	}
	if code, _, _ := runCLI(t, "brakes", path, "--break-glass", "nobody@bluebook.test"); code != exitUsage {
		t.Errorf("unknown break-glass: exit %d", code)
	}
	dir := filepath.Join(t.TempDir(), "brakes")
	code, stdout, stderr := runCLI(t, "brakes", path, "--break-glass", "nathan@bluebook.test", "--out", dir)
	if code != exitOK || !strings.Contains(stdout, "BRAKES") || !strings.Contains(stdout, "kyoko@bluebook.test") ||
		!strings.Contains(stdout, "Wrote 2 policies") || !strings.Contains(stdout, readOnlyFooter) {
		t.Fatalf("text: exit %d: %s\n%s", code, stderr, stdout)
	}
	for _, f := range []string{"users-brake.json", "apps-brake.json", "README.md"} {
		b, err := os.ReadFile(filepath.Join(dir, f))
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(f, ".json") {
			var pol struct {
				State string `json:"state"`
			}
			if err := json.Unmarshal(b, &pol); err != nil || pol.State != "enabledForReportingButNotEnforced" {
				t.Errorf("%s: %v %+v", f, err, pol)
			}
		} else if !strings.HasPrefix(string(b), "# Brakes") || !strings.Contains(string(b), "Review users-brake.json") {
			t.Errorf("README:\n%s", b)
		}
	}
	code, stdout, _ = runCLI(t, "brakes", path, "--break-glass", "nathan@bluebook.test", "--format", "json")
	var p struct {
		Users    []struct{ Name string }  `json:"users"`
		Policies []struct{ State string } `json:"policies"`
	}
	if err := json.Unmarshal([]byte(stdout), &p); code != exitOK || err != nil || len(p.Users) != 6 || len(p.Policies) != 2 {
		t.Errorf("json: exit %d, err %v, %+v", code, err, p)
	}
	code, stdout, _ = runCLI(t, "brakes", path, "--break-glass", "nathan@bluebook.test", "--format", "md")
	if code != exitOK || !strings.HasPrefix(stdout, "# Brakes") || !strings.Contains(stdout, "--out <dir>") {
		t.Errorf("md: exit %d:\n%s", code, stdout)
	}
	if code, _, _ := runCLI(t, "brakes", path, "--break-glass", "nathan@bluebook.test", "--format", "html"); code != exitUsage {
		t.Errorf("--format html: exit %d", code)
	}
}
