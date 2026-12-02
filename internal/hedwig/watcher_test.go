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
