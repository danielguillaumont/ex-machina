package bluebook

import (
	"strings"
	"testing"
)

func TestEvaluate(t *testing.T) {
	n := func(i int) *int { return &i }
	key := &AnswerKey{
		MustFind: []Expectation{
			{ID: "EXM-R-001", Principal: "a", Capability: "wipe", Devices: n(10)},
			{ID: "EXM-R-001", Principal: "b", Capability: "wipe", Devices: n(5)},
			{ID: "EXM-R-002", Principal: "c"},
		},
		MustNotFind: []Expectation{
			{ID: "EXM-R-001", Principal: "d", Capability: "wipe"},
			{ID: "EXM-R-002", Principal: "e"},
		},
	}
	got := []Expectation{
		{ID: "EXM-R-001", Principal: "a", Capability: "wipe", Devices: n(10)}, // found, pinned OK
		{ID: "EXM-R-001", Principal: "b", Capability: "wipe", Devices: n(6)},  // found, pinned wrong
		{ID: "EXM-R-001", Principal: "d", Capability: "wipe"},                 // trap tripped
		{ID: "EXM-R-005", Principal: "f"},                                     // extra
	}
	e := Evaluate([]FixtureResult{{Name: "fx", Key: key, Got: got}}, []string{"EXM-R-001", "EXM-R-002", "EXM-R-005", "EXM-F-001"})
	want := Score{Planted: 3, Found: 2, Missed: 1, Extra: 1, Traps: 2, Tripped: 1, Pinned: 2, PinnedOK: 1}
	if e.Total != want || e.ByFix["fx"] != want {
		t.Errorf("total %+v, fixture %+v, want %+v", e.Total, e.ByFix["fx"], want)
	}
	if r1 := e.ByID["EXM-R-001"]; r1 != (Score{Planted: 2, Found: 2, Traps: 1, Tripped: 1, Pinned: 2, PinnedOK: 1}) {
		t.Errorf("EXM-R-001 = %+v", r1)
	}
	if r2 := e.ByID["EXM-R-002"]; r2 != (Score{Planted: 1, Missed: 1, Traps: 1}) {
		t.Errorf("EXM-R-002 = %+v", r2)
	}
	var b strings.Builder
	if err := e.Markdown(&b); err != nil {
		t.Fatal(err)
	}
	page := b.String()
	for _, want := range []string{
		"| Planted findings reported | 2 of 3 | 66.7% |",
		"| Traps reported (false positives) | 1 of 2 | 50.0% |",
		"| [EXM-F-001](findings/EXM-F-001.md) | 0 | 0 | 0 | 0 | 0 | **no planted case** |",
		"Not tested end to end on a fixture: EXM-F-001, EXM-R-005.",
		"One planted case only: EXM-R-002.",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("page has no %q:\n%s", want, page)
		}
	}
}
