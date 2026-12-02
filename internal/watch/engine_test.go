package watch

import (
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)

func wipe(actor string, at time.Duration, target string) Event {
	return Event{Time: t0.Add(at), Log: LogIntuneAudit, Action: "device.wipe", Actor: actor, Target: target}
}

func burstRule(count int, window time.Duration) Rule {
	return Rule{
		ID: "EXM-W-900", Log: LogIntuneAudit,
		Where:     []Cond{{Field: "action", Op: OpEquals, Value: "device.wipe"}},
		Threshold: &Threshold{Count: count, Window: Duration(window), By: "actor"},
	}
}

func TestThresholdWindowIsInclusive(t *testing.T) {
	rule := burstRule(3, 10*time.Minute)
	at := []Event{wipe("a", 0, "d1"), wipe("a", 5*time.Minute, "d2"), wipe("a", 10*time.Minute, "d3")}
	alerts, err := Run([]Rule{rule}, nil, at)
	if err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 1 || alerts[0].Count != 3 || !alerts[0].First.Equal(t0) {
		t.Fatalf("exactly one window apart: got %+v, want one alert of 3 from t0", alerts)
	}
	over := []Event{wipe("a", 0, "d1"), wipe("a", 5*time.Minute, "d2"), wipe("a", 10*time.Minute+time.Nanosecond, "d3")}
	if alerts, _ := Run([]Rule{rule}, nil, over); len(alerts) != 0 {
		t.Fatalf("1ns outside the window: got %+v, want none", alerts)
	}
}

func TestThresholdUsesEventsUpAndKeysByActor(t *testing.T) {
	rule := burstRule(2, time.Hour)
	events := []Event{
		wipe("a", 0, "d1"), wipe("B", time.Minute, "d2"), wipe("a", 2*time.Minute, "d3"), // a fires
		wipe("a", 3*time.Minute, "d4"), // one new event: not enough
		wipe("b", 4*time.Minute, "d5"), // B and b are the same key: fires
		wipe("a", 5*time.Minute, "d6"), // a fires again
	}
	alerts, err := Run([]Rule{rule}, nil, events)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, a := range alerts {
		got = append(got, a.Key)
	}
	if strings.Join(got, ",") != "a,b,a" {
		t.Fatalf("alert keys %v, want a,b,a", got)
	}
}

func TestRunSortsEventsByTime(t *testing.T) {
	rule := burstRule(2, time.Minute)
	// Out of order in the input, 30 s apart in time.
	events := []Event{wipe("a", 10*time.Minute, "d1"), wipe("a", 10*time.Minute+30*time.Second, "d2")}
	events[0], events[1] = events[1], events[0]
	if alerts, _ := Run([]Rule{rule}, nil, events); len(alerts) != 1 {
		t.Fatalf("got %d alerts, want 1", len(alerts))
	}
}

func TestConditions(t *testing.T) {
	params := &Params{Lists: map[string][]string{"canaries": {"CANARY-01"}}}
	e := Event{Time: t0, Log: LogEntraAudit, Action: "group.member.add", Actor: "Hal@Example.test", Target: "MAA-Approvers",
		Props: map[string]string{"role": "Groups Administrator"}}
	for _, tc := range []struct {
		c    Cond
		want bool
	}{
		{Cond{Field: "actor", Op: OpEquals, Value: "hal@example.test"}, true},
		{Cond{Field: "actor", Op: OpNotEquals, Value: "HAL@EXAMPLE.TEST"}, false},
		{Cond{Field: "target", Op: OpIn, Values: []string{"x", "maa-approvers"}}, true},
		{Cond{Field: "target", Op: OpNotIn, Values: []string{"x"}}, true},
		{Cond{Field: "target", Op: OpPrefix, Value: "maa-"}, true},
		{Cond{Field: "target", Op: OpPrefix, Value: "approvers"}, false},
		{Cond{Field: "target", Op: OpContains, Value: "APPROVER"}, true},
		{Cond{Field: "props.role", Op: OpEquals, Value: "groups administrator"}, true},
		{Cond{Field: "props.missing", Op: OpEquals, Value: "x"}, false},
		{Cond{Field: "target", Op: OpInList, List: "canaries"}, false},
		{Cond{Field: "target", Op: OpNotInList, List: "canaries"}, true},
		{Cond{Field: "target", Op: OpInList, List: "canaries"}, false},
	} {
		if got := tc.c.holds(e.Field(tc.c.Field), params); got != tc.want {
			t.Errorf("%+v: got %v, want %v", tc.c, got, tc.want)
		}
	}
	canary := e
	canary.Target = "canary-01"
	if !(Cond{Field: "target", Op: OpInList, List: "canaries"}).holds(canary.Field("target"), params) {
		t.Error("in_list should match case-insensitively")
	}
}

func TestRunNeedsEveryList(t *testing.T) {
	rule := burstRule(2, time.Minute)
	rule.Where = append(rule.Where, Cond{Field: "target", Op: OpInList, List: "canary_devices"})
	if _, err := Run([]Rule{rule}, &Params{}, nil); err == nil || !strings.Contains(err.Error(), "canary_devices") {
		t.Fatalf("got %v, want an error naming the missing list", err)
	}
}

// Review finding: an empty, null or padded list was accepted, and a rule
// matching on it (EXM-W-006, wipe on a canary) then never fired, while the
// KQL and Sigma exports refused the same list.
func TestParseParamsRefusesListsThatDisableRules(t *testing.T) {
	for name, in := range map[string]string{
		"null":       "lists:\n  canary_devices:\n",
		"empty":      "lists:\n  canary_devices: []\n",
		"padded":     "lists:\n  canary_devices: [\"CANARY-01 \"]\n",
		"invisible":  "lists:\n  canary_devices: [\"CANARY\\u200b-01\"]\n",
		"exm prefix": "lists:\n  exm_target: [x]\n",
	} {
		if _, err := ParseParams([]byte(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ParseParams([]byte("lists:\n  canary_devices: [CANARY-01]\n")); err != nil {
		t.Errorf("a valid list: %v", err)
	}
}
