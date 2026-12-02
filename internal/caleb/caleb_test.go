package caleb

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func config(t *testing.T) *Config {
	t.Helper()
	c, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestFixtures is the Caleb gate (BUILD_PLAN.md §2.11, M13): each fixture's
// findings match its answer key exactly.
func TestFixtures(t *testing.T) {
	c := config(t)
	dirs, err := filepath.Glob("../../fixtures/caleb/*")
	if err != nil || len(dirs) < 2 {
		t.Fatalf("fixtures: %v %v", dirs, err)
	}
	for _, dir := range dirs {
		records, key, err := LoadFixture(dir)
		if err != nil {
			t.Fatalf("%s: %v", dir, err)
		}
		for _, p := range Verify(Analyze(c, records).Findings, key) {
			t.Errorf("%s: %s", filepath.Base(dir), p)
		}
	}
}

func TestConfigIsProposed(t *testing.T) {
	// Thresholds are the repo owner's call. Until they are agreed, every
	// result says so.
	if c := config(t); c.Status != "proposed" || Analyze(c, nil).Status != "proposed" {
		t.Fatalf("status %q: thresholds are not agreed yet", c.Status)
	}
}

var t0 = time.Date(2026, 11, 23, 10, 0, 0, 0, time.UTC) // a Monday

func approval(id, approver, requester string, at time.Time, after time.Duration, just string) Record {
	return Record{ID: id, Policy: "P", Action: "deviceWipe", Requester: requester, Created: at, Justification: just,
		Decision: Approved, Approver: approver, Decided: at.Add(after)}
}

func TestThresholdEdges(t *testing.T) {
	c := config(t)
	good := "Lost laptop, ticket INC0012345"
	var recs []Record
	// 5 approvals for 5 requesters: 2 fast (exactly 2 min counts), 3 slow.
	for i, after := range []time.Duration{2 * time.Minute, time.Minute, 2*time.Minute + time.Second, time.Hour, time.Hour} {
		recs = append(recs, approval(string(rune('a'+i)), "x", "r"+string(rune('a'+i)), t0.Add(time.Duration(i)*24*time.Hour), after, good+" "+string(rune('a'+i))))
	}
	res := Analyze(c, recs)
	if len(res.Findings) != 0 {
		t.Fatalf("2 of 5 fast is below half: got %+v", res.Findings)
	}
	recs[2].Decided = recs[2].Created.Add(90 * time.Second)
	res = Analyze(c, recs)
	if len(res.Findings) != 1 || res.Findings[0].ID != "EXM-C-001" {
		t.Fatalf("3 of 5 fast: got %+v", res.Findings)
	}
	// Below min_decisions, nothing is judged.
	if res := Analyze(c, recs[:4]); len(res.Findings) != 0 {
		t.Fatalf("4 decisions: got %+v", res.Findings)
	}
}

func TestOffHours(t *testing.T) {
	c := config(t)
	for at, want := range map[string]bool{
		"2026-11-23T06:59:59Z": true,  // Monday, before 07:00
		"2026-11-23T07:00:00Z": false, // start is inside
		"2026-11-23T18:59:59Z": false,
		"2026-11-23T19:00:00Z": true, // end is outside
		"2026-11-28T12:00:00Z": true, // Saturday
		"2026-11-29T12:00:00Z": true, // Sunday
	} {
		tm, _ := time.Parse(time.RFC3339, at)
		if got := c.offHours(tm); got != want {
			t.Errorf("%s: off-hours %v, want %v", at, got, want)
		}
	}
	// The time zone is applied: 06:30 UTC is 07:30 in Paris (winter).
	raw, err := os.ReadFile("../../catalogs/caleb/caleb.yaml")
	if err != nil {
		t.Fatal(err)
	}
	paris, err := ParseConfig([]byte(strings.Replace(string(raw), "timezone: UTC", "timezone: Europe/Paris", 1)))
	if err != nil {
		t.Fatal(err)
	}
	if paris.offHours(time.Date(2026, 11, 23, 6, 30, 0, 0, time.UTC)) {
		t.Error("06:30 UTC is 07:30 in Paris, inside work hours")
	}
}

func TestWeakJustifications(t *testing.T) {
	c := config(t)
	var recs []Record
	for i, j := range []string{
		"",                                       // empty
		"INC0012345",                             // too short
		"A long enough reason with no ticket id", // no ticket
		"Same text for every request, INC0099999",
		"Same text for every request, INC0099999",
		"Same text for every request, INC0099999", // repeated 3 times
	} {
		recs = append(recs, approval(string(rune('a'+i)), "x", "r"+string(rune('a'+i)), t0.Add(time.Duration(i)*time.Hour), time.Hour, j))
	}
	for _, s := range Analyze(c, recs).Approvers {
		if s.Weak != 6 {
			t.Fatalf("weak = %d, want 6", s.Weak)
		}
	}
	recs = recs[:5] // the text now appears twice: no longer repeated enough
	for _, s := range Analyze(c, recs).Approvers {
		if s.Weak != 3 {
			t.Fatalf("weak = %d, want 3", s.Weak)
		}
	}
}

func TestReadRecordsRejects(t *testing.T) {
	ok := `{"id":"1","policy":"P","action":"a","requester":"r","created":"2026-11-23T10:00:00Z","justification":"j","decision":"approved","approver":"x","decided":"2026-11-23T10:05:00Z"}`
	if _, err := ReadRecords(strings.NewReader(ok)); err != nil {
		t.Fatalf("good record: %v", err)
	}
	for name, tc := range map[string]struct{ from, to string }{
		"self-approval":     {`"approver":"x"`, `"approver":"R"`},
		"unknown decision":  {`"approved"`, `"maybe"`},
		"no approver":       {`,"approver":"x"`, ``},
		"expired approver":  {`"approved"`, `"expired"`},
		"decided too early": {`10:05:00Z`, `09:05:00Z`},
		"unknown key":       {`"id":"1"`, `"id":"1","extra":1`},
		"no policy":         {`"policy":"P"`, `"policy":""`},
		"blank policy":      {`"policy":"P"`, `"policy":" "`},
		"padded approver":   {`"approver":"x"`, `"approver":"r "`},
		"zero-width":        {`"approver":"x"`, `"approver":"r\u200b"`},
		"control char":      {`"requester":"r"`, `"requester":"r\u0007"`},
		"trailing value":    {`:05:00Z"}`, `:05:00Z"} {}`},
		"trailing brace":    {`:05:00Z"}`, `:05:00Z"}}`},
	} {
		bad := strings.Replace(ok, tc.from, tc.to, 1)
		if _, err := ReadRecords(strings.NewReader(bad)); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	if _, err := ReadRecords(strings.NewReader(ok + "\n" + ok)); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Errorf("duplicate id: got %v", err)
	}
}

func TestParseConfigRejects(t *testing.T) {
	raw, err := os.ReadFile("../../catalogs/caleb/caleb.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct{ from, to string }{
		"bad zone":       {"timezone: UTC", "timezone: Mars/Olympus"},
		"bad hours":      {`end: "19:00"`, `end: "07:00"`},
		"bad weekend":    {"weekend: [saturday, sunday]", "weekend: [saturday, caturday]"},
		"weekend twice":  {"weekend: [saturday, sunday]", "weekend: [saturday, Saturday]"},
		"bad clock":      {`start: "07:00"`, `start: "7am"`},
		"bad pattern":    {`ticket_pattern: '\b[A-Z]{2,}-?[0-9]{3,}\b'`, `ticket_pattern: '['`},
		"share over 1":   {"share: 0.6", "share: 1.5"},
		"missing count":  {"    count: 3\n  - id: EXM-C-003", "    severity: medium\n  - id: EXM-C-003"},
		"unknown key":    {"min_decisions: 5", "min_decisions: 5\nmax_decisions: 9"},
		"renamed id":     {"id: EXM-C-006", "id: EXM-C-099"},
		"bad severity":   {"severity: low\n    # Ten", "severity: trivial\n    # Ten"},
		"repeat count 1": {"repeat_count: 3", "repeat_count: 1"},
	} {
		bad := strings.Replace(string(raw), tc.from, tc.to, 1)
		if bad == string(raw) {
			t.Fatalf("%s: %q not found", name, tc.from)
		}
		if _, err := ParseConfig([]byte(bad)); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestVerifyReportsBothWays(t *testing.T) {
	got := []Finding{{ID: "EXM-C-001", Subject: "Ana"}, {ID: "EXM-C-002", Subject: "ben"}}
	key := &AnswerKey{Findings: []Expected{{ID: "EXM-C-001", Subject: "ana"}, {ID: "EXM-C-003", Subject: "ana"}}}
	p := strings.Join(Verify(got, key), "\n")
	if !strings.Contains(p, "missed EXM-C-003 for ana") || !strings.Contains(p, "unexpected EXM-C-002 for ben") || strings.Contains(p, "EXM-C-001") {
		t.Fatalf("problems:\n%s", p)
	}
}

// docs/caleb.md lists every finding with its severity.
func TestDocsListEveryFinding(t *testing.T) {
	raw, err := os.ReadFile("../../docs/caleb.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range config(t).Findings {
		if !regexp.MustCompile(`(?m)^\| ` + f.ID + ` \| ` + regexp.QuoteMeta(f.Title) + ` \| ` + f.Severity + ` \|`).Match(raw) {
			t.Errorf("docs/caleb.md has no row | %s | %s | %s |", f.ID, f.Title, f.Severity)
		}
	}
}
