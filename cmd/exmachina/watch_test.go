package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const watchFixtures = "../../fixtures/watch"

func TestWatchTestPasses(t *testing.T) {
	code, out, errOut := runCLI(t, "watch", "test", "--dir", watchFixtures)
	if code != exitOK {
		t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
	}
	for _, want := range []string{"PASS benign-week (0 alerts)", "PASS forged-key-attack (5 alerts)", "all pass"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

func TestWatchTestFailsOnWrongAnswerKey(t *testing.T) {
	dir := t.TempDir()
	entries, err := os.ReadDir(watchFixtures)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		raw, err := os.ReadFile(filepath.Join(watchFixtures, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if e.Name() == "forged-key-attack.expected.yaml" {
			raw = []byte(strings.Replace(string(raw), "EXM-W-005, key: hal@forged.bluebook.test, count: 2", "EXM-W-005, key: hal@forged.bluebook.test, count: 3", 1))
		}
		if err := os.WriteFile(filepath.Join(dir, e.Name()), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	code, out, _ := runCLI(t, "watch", "test", "--dir", dir)
	if code != exitFindings || !strings.Contains(out, "FAIL forged-key-attack") || !strings.Contains(out, "expected 3 alerts, got 2") {
		t.Fatalf("exit %d, want %d with the miss reported:\n%s", code, exitFindings, out)
	}
}

func TestWatchRunJSONAndText(t *testing.T) {
	events := filepath.Join(watchFixtures, "app-credential-abuse.jsonl")
	params := filepath.Join(watchFixtures, "params.yaml")
	code, out, errOut := runCLI(t, "watch", "run", "--events", events, "--params", params, "--format", "json")
	if code != exitOK {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	var alerts []struct{ Rule, Key string }
	if err := json.Unmarshal([]byte(out), &alerts); err != nil {
		t.Fatalf("json: %v\n%s", err, out)
	}
	if len(alerts) != 3 || alerts[0].Rule != "EXM-W-002" || alerts[0].Key != "oscar@forged.bluebook.test" {
		t.Fatalf("alerts %+v", alerts)
	}
	code, out, _ = runCLI(t, "watch", "run", "--events", events, "--params", params)
	if code != exitOK || !strings.Contains(out, "high     staging   EXM-W-004") || !strings.Contains(out, "3 alerts from 9 events") {
		t.Fatalf("text output, exit %d:\n%s", code, out)
	}
	if code, _, _ := runCLI(t, "watch", "run", "--events", events, "--params", params, "--format", "xml"); code != exitUsage {
		t.Errorf("--format xml: exit %d, want %d", code, exitUsage)
	}
}

func TestWatchRunNeutralizesKeys(t *testing.T) {
	dir := t.TempDir()
	ev := `{"time":"2026-11-30T10:00:00Z","log":"intune_audit","action":"device.wipe","actor":"evil\u001b[2Jname","target":"CANARY-01"}` + "\n"
	if err := os.WriteFile(filepath.Join(dir, "e.jsonl"), []byte(ev), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runCLI(t, "watch", "run", "--events", filepath.Join(dir, "e.jsonl"), "--params", filepath.Join(watchFixtures, "params.yaml"))
	if code != exitOK {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	if strings.Contains(out, "\x1b") || !strings.Contains(out, "EXM-W-006") {
		t.Fatalf("escape not neutralized or alert missing: %q", out)
	}
}

func TestWatchExport(t *testing.T) {
	dir := t.TempDir()
	params := filepath.Join(watchFixtures, "params.yaml")
	for _, f := range []string{"kql", "sigma"} {
		out := filepath.Join(dir, "rules."+f)
		code, _, errOut := runCLI(t, "watch", "export", "--format", f, "--params", params, "--out", out)
		if code != exitOK {
			t.Fatalf("%s: exit %d: %s", f, code, errOut)
		}
		raw, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		golden, err := os.ReadFile(filepath.Join("../../internal/watch/testdata", map[string]string{"kql": "rules.kql", "sigma": "rules.sigma.yml"}[f]))
		if err != nil {
			t.Fatal(err)
		}
		if string(raw) != strings.ReplaceAll(string(golden), "\r\n", "\n") {
			t.Errorf("%s export differs from the golden file", f)
		}
	}
	if code, _, _ := runCLI(t, "watch", "export", "--format", "spl", "--params", params, "--out", filepath.Join(dir, "x")); code != exitUsage {
		t.Errorf("--format spl: exit %d, want %d", code, exitUsage)
	}
	if code, _, _ := runCLI(t, "watch", "export", "--params", params, "--out", filepath.Join(dir, "t.exm.db")); code != exitUsage {
		t.Errorf("snapshot-named output: exit %d, want %d", code, exitUsage)
	}
}
