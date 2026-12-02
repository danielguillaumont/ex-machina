package hedwig

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestScenarios is the Hedwig gate (BUILD_PLAN.md §2.11, M14): replays fire,
// quiet data stays quiet, and a silent watcher alarms.
func TestScenarios(t *testing.T) {
	events, err := DefaultEventCatalog()
	if err != nil {
		t.Fatal(err)
	}
	dirs, err := filepath.Glob("../../fixtures/hedwig/*")
	if err != nil || len(dirs) < 3 {
		t.Fatalf("scenarios: %v %v", dirs, err)
	}
	for _, d := range dirs {
		n, problems, err := VerifyScenario(d, events)
		if err != nil {
			t.Fatalf("%s: %v", d, err)
		}
		for _, p := range problems {
			t.Errorf("%s: %s", filepath.Base(d), p)
		}
		if filepath.Base(d) == "quiet" && n != 0 {
			t.Errorf("quiet raised %d alerts", n)
		}
	}
}

func TestVerifyScenarioCatchesAWrongKey(t *testing.T) {
	events, err := DefaultEventCatalog()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	src := "../../fixtures/hedwig/wipe-on-canary"
	for _, f := range []string{"scenario.yaml", "polls.jsonl", "events.xml"} {
		raw, err := os.ReadFile(filepath.Join(src, f))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, f), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "expected.yaml"), []byte("alerts:\n  - { id: EXM-H-001, device: CANARY-01, count: 2 }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, problems, err := VerifyScenario(dir, events)
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(problems, "\n")
	for _, want := range []string{"EXM-H-001 on canary-01: expected 2 alerts, got 1", "EXM-H-002 on canary-01: 1 unexpected", "EXM-H-004 on canary-01: 1 unexpected"} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q in:\n%s", want, all)
		}
	}
}

// The answer keys check counts. This pins when each alert fires, too.
func TestScenarioAlertTimes(t *testing.T) {
	events, err := DefaultEventCatalog()
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"wipe-on-canary": "10:15 EXM-H-001 CANARY-01|10:16 EXM-H-004 CANARY-01|10:25 EXM-H-002 CANARY-01",
		"silent-watcher": "10:20 EXM-H-003 CANARY-02",
		"quiet":          "",
	} {
		alerts, err := RunScenario(filepath.Join("../../fixtures/hedwig", name), events)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, a := range alerts {
			got = append(got, a.Time.UTC().Format("15:04")+" "+a.ID+" "+a.Device)
		}
		if strings.Join(got, "|") != want {
			t.Errorf("%s: got %q, want %q", name, strings.Join(got, "|"), want)
		}
	}
}

func copyScenario(t *testing.T, name string) string {
	t.Helper()
	dir := t.TempDir()
	src := filepath.Join("../../fixtures/hedwig", name)
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		raw, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, e.Name()), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestRunScenarioRejects(t *testing.T) {
	events, err := DefaultEventCatalog()
	if err != nil {
		t.Fatal(err)
	}
	for name, junk := range map[string]string{"trailing value": " {}", "trailing brace": "}"} {
		dir := copyScenario(t, "silent-watcher")
		p := filepath.Join(dir, "polls.jsonl")
		raw, _ := os.ReadFile(p)
		lines := strings.SplitN(string(raw), "\n", 2)
		if err := os.WriteFile(p, []byte(lines[0]+junk+"\n"+lines[1]), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := RunScenario(dir, events); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	dir := copyScenario(t, "wipe-on-canary")
	outside := filepath.Join(t.TempDir(), "elsewhere.xml")
	if err := os.WriteFile(outside, []byte(ev("1")), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(filepath.Join(dir, "events.xml"))
	if err := os.Symlink(outside, filepath.Join(dir, "events.xml")); err != nil {
		t.Skipf("cannot create a symlink here: %v", err)
	}
	if _, err := RunScenario(dir, events); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("symlinked events.xml: got %v", err)
	}
}
