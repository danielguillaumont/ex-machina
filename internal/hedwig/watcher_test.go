package hedwig

import (
	"strings"
	"testing"
	"time"
)

var start = time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)

func at(m int) time.Time { return start.Add(time.Duration(m) * time.Minute) }

func cfg() Config {
	return Config{Canaries: []Canary{{ID: "c1", Name: "CANARY-01"}, {ID: "c2", Name: "CANARY-02"}}, Heartbeat: 10 * time.Minute, Started: start}
}

func ids(alerts []Alert) string {
	var s []string
	for _, a := range alerts {
		s = append(s, a.ID+"@"+a.Device)
	}
	return strings.Join(s, ",")
}

func TestQuietCanariesRaiseNothing(t *testing.T) {
	var polls []Poll
	for m := 0; m <= 30; m += 5 {
		polls = append(polls, Poll{Time: at(m), Device: "c1"}, Poll{Time: at(m), Device: "c2"})
	}
	got, err := Evaluate(cfg(), polls, at(34))
	if err != nil || len(got) != 0 {
		t.Fatalf("got %s, %v", ids(got), err)
	}
}

func TestWipeAlertsOnceThenGone(t *testing.T) {
	wipe := ActionResult{Name: "wipe", State: "pending", Started: at(4), Updated: at(4)}
	active := wipe
	active.State, active.Updated = "active", at(7)
	polls := []Poll{
		{Time: at(0), Device: "c1"},
		{Time: at(5), Device: "c1", Actions: []ActionResult{wipe}},
		{Time: at(8), Device: "c1", Actions: []ActionResult{active}}, // same action: no new alert
		{Time: at(9), Device: "c1", Gone: true},
		{Time: at(12), Device: "c1", Gone: true}, // still gone: no new alert
		{Time: at(5), Device: "c2"}, {Time: at(12), Device: "c2"},
	}
	got, err := Evaluate(cfg(), polls, at(14))
	if err != nil {
		t.Fatal(err)
	}
	if ids(got) != "EXM-H-001@CANARY-01,EXM-H-002@CANARY-01" {
		t.Fatalf("got %s", ids(got))
	}
	if !got[0].Time.Equal(at(5)) || !strings.Contains(got[0].Details, `remote action "wipe" pending`) {
		t.Errorf("first alert %+v", got[0])
	}
}

func TestHistoryIsNotAnAlertButEveryLiveActionIs(t *testing.T) {
	old := ActionResult{Name: "retire", State: "done", Started: start.Add(-48 * time.Hour), Updated: start.Add(-47 * time.Hour)}
	stuck := ActionResult{Name: "wipe", State: "pending", Started: start.Add(-time.Hour), Updated: start.Add(-time.Hour)}
	other := ActionResult{Name: "syncDevice", State: "pending", Started: at(1), Updated: at(1)}
	polls := []Poll{{Time: at(0), Device: "c1", Actions: []ActionResult{old, stuck, other}}, {Time: at(0), Device: "c2"}}
	got, err := Evaluate(cfg(), polls, at(5))
	if err != nil {
		t.Fatal(err)
	}
	// The finished retire is history. The wipe still pending from before we
	// started is live, so it alerts. So does the sync: a canary has no
	// legitimate remote actions, and action names are not classified.
	if ids(got) != "EXM-H-001@CANARY-01,EXM-H-001@CANARY-01" || !strings.Contains(got[0].Details+got[1].Details, `"wipe"`) || !strings.Contains(got[0].Details+got[1].Details, `"syncDevice"`) {
		t.Fatalf("got %s %+v", ids(got), got)
	}
}

func TestSilenceAlertsAtTheDeadline(t *testing.T) {
	polls := []Poll{
		{Time: at(0), Device: "c1"}, {Time: at(0), Device: "c2"},
		{Time: at(5), Device: "c1", Error: "429 throttled"}, // a failed read is not a heartbeat
		{Time: at(9), Device: "c2"},
		{Time: at(25), Device: "c1"}, // back after 25 minutes: one silence alert at 10
	}
	got, err := Evaluate(cfg(), polls, at(26))
	if err != nil {
		t.Fatal(err)
	}
	// c1 silent 0 -> 25 (deadline 10); c2 last read at 9, silent until now (deadline 19).
	if ids(got) != "EXM-H-003@CANARY-01,EXM-H-003@CANARY-02" || !got[0].Time.Equal(at(10)) || !got[1].Time.Equal(at(19)) {
		t.Fatalf("got %s %v %v", ids(got), got[0].Time, got[len(got)-1].Time)
	}
	// Exactly at the deadline counts as silent; one second before does not.
	if got, _ := Evaluate(cfg(), []Poll{{Time: at(0), Device: "c1"}, {Time: at(0), Device: "c2"}}, at(10)); len(got) != 2 {
		t.Errorf("at the deadline: got %s", ids(got))
	}
	if got, _ := Evaluate(cfg(), []Poll{{Time: at(0), Device: "c1"}, {Time: at(0), Device: "c2"}}, at(10).Add(-time.Second)); len(got) != 0 {
		t.Errorf("before the deadline: got %s", ids(got))
	}
}

func TestEvaluateRejects(t *testing.T) {
	if _, err := Evaluate(cfg(), []Poll{{Time: at(0), Device: "stranger"}}, at(1)); err == nil {
		t.Error("a poll for an unknown device must be an error")
	}
	c := cfg()
	c.Heartbeat = 0
	if _, err := Evaluate(c, nil, at(1)); err == nil {
		t.Error("a zero heartbeat must be an error")
	}
}

// Review findings: each case alerted wrongly, or not at all, before the fix.
func TestHistoryNeedsCertainty(t *testing.T) {
	for name, a := range map[string]ActionResult{
		"no last update":         {Name: "wipe", State: "done", Started: start.Add(-time.Hour)},
		"started after watching": {Name: "wipe", State: "done", Started: at(1), Updated: start.Add(-time.Hour)}, // skewed clock
		"no start time":          {Name: "wipe", State: "done", Updated: start.Add(-time.Hour)},
		"unknown state":          {Name: "wipe", State: "somethingNew", Started: start.Add(-2 * time.Hour), Updated: start.Add(-time.Hour)},
	} {
		got, err := Evaluate(cfg(), []Poll{{Time: at(2), Device: "c1", Actions: []ActionResult{a}}, {Time: at(2), Device: "c2"}}, at(3))
		if err != nil || ids(got) != "EXM-H-001@CANARY-01" {
			t.Errorf("%s: got %s %v", name, ids(got), err)
		}
	}
}

func TestCanaryGoneTwiceAlertsTwice(t *testing.T) {
	polls := []Poll{
		{Time: at(1), Device: "c1", Gone: true},
		{Time: at(3), Device: "c1"}, // back
		{Time: at(5), Device: "c1", Gone: true},
		{Time: at(5), Device: "c2"},
	}
	got, err := Evaluate(cfg(), polls, at(6))
	if err != nil || ids(got) != "EXM-H-002@CANARY-01,EXM-H-002@CANARY-01" {
		t.Fatalf("got %s %v", ids(got), err)
	}
	// Back, then silent: the silence alerts, because it is no longer gone.
	got, err = Evaluate(cfg(), []Poll{{Time: at(1), Device: "c1", Gone: true}, {Time: at(2), Device: "c1"}, {Time: at(9), Device: "c2"}}, at(13))
	if err != nil || ids(got) != "EXM-H-002@CANARY-01,EXM-H-003@CANARY-01" {
		t.Fatalf("back then silent: got %s %v", ids(got), err)
	}
}

func TestDeviceIDsIgnoreCase(t *testing.T) {
	c := Config{Canaries: []Canary{{ID: "AB-CD", Name: "CANARY-01"}}, Heartbeat: 10 * time.Minute, Started: start}
	got, err := Evaluate(c, []Poll{{Time: at(1), Device: "ab-cd", Actions: []ActionResult{{Name: "wipe", State: "pending", Started: at(1)}}}}, at(2))
	if err != nil || ids(got) != "EXM-H-001@CANARY-01" {
		t.Fatalf("got %s %v", ids(got), err)
	}
	if _, err := ParseDevice([]byte(`{"id":"`+strings.ToUpper(id1)+`"}`), id1); err != nil {
		t.Errorf("ParseDevice: %v", err)
	}
	c.Canaries = append(c.Canaries, Canary{ID: "ab-cd"})
	if _, err := Evaluate(c, nil, at(2)); err == nil {
		t.Error("a canary listed twice must be an error")
	}
}

func TestEvaluateRejectsTimesOutsideTheWatch(t *testing.T) {
	for name, tc := range map[string]struct {
		c    Config
		poll time.Time
		now  time.Time
	}{
		"zero start":        {Config{Canaries: cfg().Canaries, Heartbeat: time.Minute}, at(1), at(2)},
		"now before start":  {cfg(), at(-2), at(-1)},
		"poll before start": {cfg(), at(-120), at(5)},
		"poll after now":    {cfg(), at(9), at(5)},
	} {
		if _, err := Evaluate(tc.c, []Poll{{Time: tc.poll, Device: "c1"}}, tc.now); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

// Review finding: an action first seen as history (finished before the
// watch) that later shows up live again, with the same name and start, was
// silent because its key was already seen.
func TestHistoryThatComesBackLiveAlerts(t *testing.T) {
	start := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	began := start.Add(-24 * time.Hour)
	old := ActionResult{Name: "wipe", State: "done", Started: began, Updated: began.Add(time.Minute)}
	again := ActionResult{Name: "wipe", State: "pending", Started: began, Updated: start.Add(20 * time.Minute)}
	cfg := Config{Canaries: []Canary{{ID: "c1", Name: "CANARY-01"}}, Heartbeat: time.Hour, Started: start}
	polls := []Poll{
		{Time: start.Add(10 * time.Minute), Device: "c1", Actions: []ActionResult{old}},
		{Time: start.Add(30 * time.Minute), Device: "c1", Actions: []ActionResult{again}},
		{Time: start.Add(40 * time.Minute), Device: "c1", Actions: []ActionResult{again}},
	}
	alerts, err := Evaluate(cfg, polls, start.Add(45*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 1 || alerts[0].ID != AlertCanaryAction || !alerts[0].Time.Equal(start.Add(30*time.Minute)) {
		t.Errorf("alerts %+v, want one H-001 at the 10:30 poll", alerts)
	}
}

// Review findings: an empty canary list watched nothing without saying so,
// and two canaries with one name could not be told apart in alerts.
func TestConfigNeedsDistinctNamedCanaries(t *testing.T) {
	start := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	for name, cs := range map[string][]Canary{
		"none":       nil,
		"same name":  {{ID: "c1", Name: "CANARY"}, {ID: "c2", Name: "canary"}},
		"empty name": {{ID: "c1"}},
	} {
		cfg := Config{Canaries: cs, Heartbeat: time.Hour, Started: start}
		if _, err := Evaluate(cfg, nil, start); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}
