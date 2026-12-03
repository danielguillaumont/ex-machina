package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCalebVerify(t *testing.T) {
	code, out, errOut := runCLI(t, "caleb", "verify", "--dir", "../../fixtures/caleb")
	if code != exitOK || !strings.Contains(out, "PASS rubber-stamp (6 findings)") || !strings.Contains(out, "PASS healthy (0 findings)") {
		t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
	}
}

func TestCalebVerifyFailsOnWrongKey(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "x")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../../fixtures/caleb/rubber-stamp/approvals.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "approvals.jsonl"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "answer-key.yaml"), []byte("findings: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, _ := runCLI(t, "caleb", "verify", "--dir", filepath.Dir(dir))
	if code != exitFindings || !strings.Contains(out, "unexpected EXM-C-001 for ana@forged.bluebook.test") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if code, _, _ := runCLI(t, "caleb", "verify", "--dir", t.TempDir()); code != exitUsage {
		t.Errorf("empty dir: exit %d, want %d", code, exitUsage)
	}
}

func TestCalebAnalyze(t *testing.T) {
	in := "../../fixtures/caleb/rubber-stamp/approvals.jsonl"
	code, out, errOut := runCLI(t, "caleb", "analyze", "--approvals", in, "--format", "json")
	if code != exitOK {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	var res struct {
		Status   string
		Findings []struct{ ID, Subject string }
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatal(err)
	}
	if res.Status != "proposed" || len(res.Findings) != 6 {
		t.Fatalf("got %+v", res)
	}
	code, out, _ = runCLI(t, "caleb", "analyze", "--approvals", in)
	if code != exitOK || !strings.Contains(out, "thresholds: proposed") || !strings.Contains(out, "6 findings") {
		t.Fatalf("text, exit %d:\n%s", code, out)
	}
	if code, _, _ := runCLI(t, "caleb", "analyze", "--approvals", in, "--format", "csv"); code != exitUsage {
		t.Errorf("--format csv: exit %d", code)
	}
}
