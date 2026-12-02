package bluebook

import (
	"reflect"
	"testing"
)

func TestCheck(t *testing.T) {
	n := func(v int) *int { return &v }
	key := &AnswerKey{
		MustFind: []Expectation{
			{ID: "EXM-R-001", Principal: "a", Capability: "wipe", Devices: n(10), Personal: n(2)},
			{ID: "EXM-R-005", Principal: "a", Role: "Global Administrator"},
			{ID: "EXM-R-004", Principal: "b", Personal: n(3)},
			{ID: "EXM-R-007", Principal: "e", Capability: "wipe", Detail: "(Experimental) e can wipe"},
		},
		MustNotFind: []Expectation{{ID: "EXM-R-001", Principal: "c", Capability: "wipe"}},
	}
	exact := []Expectation{
		{ID: "EXM-R-001", Principal: "a", Capability: "wipe", Devices: n(10), Personal: n(2)},
		{ID: "EXM-R-005", Principal: "a", Role: "Global Administrator"},
		{ID: "EXM-R-004", Principal: "b", Devices: n(99), Personal: n(3), Detail: "any"}, // not in the key: not compared
		{ID: "EXM-R-007", Principal: "e", Capability: "wipe", Detail: "(Experimental) e can wipe"},
	}
	if p := key.Check(exact); len(p) != 0 {
		t.Fatalf("exact match reported %v", p)
	}
	got := []Expectation{
		{ID: "EXM-R-001", Principal: "a", Capability: "wipe", Devices: n(11), Personal: n(2)},
		{ID: "EXM-R-004", Principal: "b"},
		{ID: "EXM-R-001", Principal: "c", Capability: "wipe"},
		{ID: "EXM-R-002", Principal: "d", Capability: "wipe"},
		{ID: "EXM-R-002", Principal: "d", Capability: "wipe"},
		{ID: "EXM-R-007", Principal: "e", Capability: "wipe", Detail: "e can wipe"},
	}
	want := []string{
		"EXM-R-001|a|wipe||: devices = 11, want 10",
		"EXM-R-004|b|||: personal not reported, want 3",
		`EXM-R-007|e|wipe||: detail = "e can wipe", want "(Experimental) e can wipe"`,
		"missing: EXM-R-005|a||Global Administrator|",
		"must not find: EXM-R-001|c|wipe||",
		"not in the answer key: EXM-R-002|d|wipe||",
		"reported twice: EXM-R-002|d|wipe||",
	}
	if p := key.Check(got); !reflect.DeepEqual(p, want) {
		t.Errorf("problems:\n got  %q\n want %q", p, want)
	}
}
