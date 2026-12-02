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
