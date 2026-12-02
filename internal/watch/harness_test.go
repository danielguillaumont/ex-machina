package watch

import (
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

// TestFixtures is the CI gate for Watch (BUILD_PLAN.md §2.11, M12): every
// rule fires on its replays, stays quiet on the others, and every replay
// matches its answer key.
func TestFixtures(t *testing.T) {
	c := embedded(t)
	params, replays, err := LoadReplays(os.DirFS("../../fixtures/watch"))
	if err != nil {
		t.Fatal(err)
	}
	results, global, err := Test(c.Rules, params, replays)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range global {
		t.Error(p)
	}
	for _, r := range results {
		for _, p := range r.Problems {
			t.Errorf("%s: %s", r.Replay, p)
		}
	}
	if len(results) < 3 {
		t.Errorf("got %d replays, want at least 3", len(results))
	}
}

// The harness must catch each kind of miss; otherwise a green gate means nothing.
func TestHarnessCatchesProblems(t *testing.T) {
	rule := burstRule(2, time.Minute)
	rule.ID = "EXM-W-001"
	rule.Replays = Replays{Fires: []string{"attack"}, Quiet: []string{"benign-day", "missing"}}
	two := []Event{wipe("a", 0, "d1"), wipe("a", time.Second, "d2")}
	replays := []Replay{
		{Name: "attack", Events: two[:1], Key: AnswerKey{Alerts: []ExpectedAlert{{Rule: "EXM-W-001", Key: "a", Count: 1}}}},
		{Name: "benign-day", Events: two, Key: AnswerKey{}},
	}
	results, global, err := Test([]Rule{rule}, nil, replays)
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(global, "\n")
	for _, r := range results {
		all += "\n" + r.Replay + ": " + strings.Join(r.Problems, "\n"+r.Replay+": ")
	}
	for _, want := range []string{
		`names replay "missing"`,
		"attack: EXM-W-001 must fire on this replay",
		"attack: EXM-W-001 for a: expected 1 alerts, got 0",
		"benign-day: EXM-W-001 must stay quiet",
		"benign-day: EXM-W-001 for a: 1 unexpected alerts",
		"benign-day: benign replay raised 1 alerts",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("missing problem %q in:\n%s", want, all)
		}
	}
	if _, global, _ := Test(nil, nil, replays[:1]); len(global) != 1 || !strings.Contains(global[0], "no benign-") {
		t.Errorf("no benign replay: got %v", global)
	}
}

// docs/watch.md lists every rule, so a new rule cannot ship undocumented.
func TestDocsListEveryRule(t *testing.T) {
	raw, err := os.ReadFile("../../docs/watch.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	for _, r := range embedded(t).Rules {
		row := regexp.MustCompile(`(?m)^\| ` + r.ID + ` \| ` + regexp.QuoteMeta(r.Title) + ` \| ` + string(r.Stage) + ` \| ` + r.Severity + ` \|`)
		if !row.MatchString(doc) {
			t.Errorf("docs/watch.md has no row | %s | %s | %s | %s |", r.ID, r.Title, r.Stage, r.Severity)
		}
	}
}
