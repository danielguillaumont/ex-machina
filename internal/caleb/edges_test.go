package caleb

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// These tests pin every threshold exactly at its boundary and one step
// below it, so that a ">=" turned into ">" fails. (Review finding: the
// fixtures' near misses were not at the boundaries.)

// clean returns n slow, ticketed, unique, work-hours approvals by x for n
// different requesters on Monday 23 November 2026: no finding fires.
func clean(n int) []Record {
	var out []Record
	for i := range n {
		out = append(out, approval(fmt.Sprintf("r%d", i), "x", fmt.Sprintf("req%d", i), t0.Add(time.Duration(i)*time.Hour), 30*time.Minute,
			fmt.Sprintf("Replace lost laptop number %d, ticket INC00123%d", i, i)))
	}
	return out
}

func ids(r Result) []string {
	var out []string
	for _, f := range r.Findings {
		out = append(out, f.ID)
	}
	return out
}

func expect(t *testing.T, name string, c *Config, recs []Record, want ...string) {
	t.Helper()
	got := ids(Analyze(c, recs))
	if !slices.Equal(got, want) {
		t.Errorf("%s: got %v, want %v", name, got, want)
	}
}

func TestBoundaries(t *testing.T) {
	c := config(t)
	expect(t, "clean", c, clean(6))

	// C-001: share 0.5 of approvals within 2 minutes.
	r := clean(6)
	for i := range 3 {
		r[i].Decided = r[i].Created.Add(2 * time.Minute)
	}
	expect(t, "C-001 at 3 of 6", c, r, "EXM-C-001")
	r[2].Decided = r[2].Created.Add(2*time.Minute + time.Second)
	expect(t, "C-001 at 2 of 6", c, r)

	// C-002: 3 weak approvals.
	r = clean(5)
	for i := range 3 {
		r[i].Justification = fmt.Sprintf("Replace lost laptop number %d, no ticket", i)
	}
	expect(t, "C-002 at 3", c, r, "EXM-C-002")
	r[2] = clean(5)[2]
	expect(t, "C-002 at 2", c, r)

	// C-003: 3 off-hours approvals, judged by when the approver decided.
	r = clean(5)
	for i := range 3 {
		r[i].Created = t0.Add(8*time.Hour + 50*time.Minute) // 18:50, inside
		r[i].Decided = t0.Add(9*time.Hour + time.Duration(i)*time.Minute)
	}
	expect(t, "C-003 at 3", c, r, "EXM-C-003")
	r[2].Created = t0.Add(-4 * time.Hour) // 06:00, outside
	r[2].Decided = t0.Add(-3 * time.Hour) // 07:00, inside
	expect(t, "C-003 at 2 (created off hours, decided inside)", c, r)

	// C-004: share 0.6 of approvals for one requester.
	r = clean(5)
	for i := range 3 {
		r[i].Requester = "same"
	}
	expect(t, "C-004 at 3 of 5", c, r, "EXM-C-004")
	r = append(clean(6), Record{})[:6]
	for i := range 3 {
		r[i].Requester = "same"
	}
	expect(t, "C-004 at 3 of 6", c, r)

	// C-006: share 0.25 of a policy's requests expired, from 4 requests.
	exp := func(id string) Record {
		return Record{ID: id, Policy: "Q", Action: "deviceWipe", Requester: "someone", Created: t0, Justification: "j",
			Decision: Expired, Decided: t0.Add(24 * time.Hour)}
	}
	q := []Record{exp("e1")}
	for i := range 3 {
		a := clean(3)[i]
		a.ID, a.Policy = fmt.Sprintf("q%d", i), "Q"
		q = append(q, a)
	}
	expect(t, "C-006 at 1 of 4", c, q, "EXM-C-006")
	five := slices.Concat(q, []Record{clean(4)[3]})
	five[4].ID, five[4].Policy = "q4", "Q"
	expect(t, "C-006 at 1 of 5", c, five)
}

// Review finding: one quick approval among many rejections raised C-001
// and C-004, because min_decisions counted rejections.
func TestApprovalSharesNeedEnoughApprovals(t *testing.T) {
	c := config(t)
	r := clean(5)
	for i := 1; i < 5; i++ {
		r[i].Decision = Rejected
	}
	r[0].Decided = r[0].Created.Add(30 * time.Second)
	expect(t, "1 fast approval, 4 rejections", c, r)
}

func TestWorkHoursShiftsAndWeekends(t *testing.T) {
	raw, err := os.ReadFile("../../catalogs/caleb/caleb.yaml")
	if err != nil {
		t.Fatal(err)
	}
	s := strings.Replace(string(raw), `work_hours: { start: "07:00", end: "19:00" }`, `work_hours: { start: "22:00", end: "06:00" }`, 1)
	s = strings.Replace(s, "weekend: [saturday, sunday]", "weekend: [friday, saturday]", 1)
	c, err := ParseConfig([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	for at, want := range map[string]bool{
		"2026-11-23T22:00:00Z": false, // Monday: start of the night shift is inside
		"2026-11-23T23:30:00Z": false,
		"2026-11-24T05:59:59Z": false,
		"2026-11-24T06:00:00Z": true, // end is outside
		"2026-11-24T12:00:00Z": true,
		"2026-11-27T23:00:00Z": true,  // Friday is a weekend day here
		"2026-11-29T23:00:00Z": false, // Sunday is not
	} {
		tm, _ := time.Parse(time.RFC3339, at)
		if got := c.offHours(tm); got != want {
			t.Errorf("%s: off-hours %v, want %v", at, got, want)
		}
	}
}

func TestVerifyCountsDuplicatesAndUnknownIDs(t *testing.T) {
	f := Finding{ID: "EXM-C-001", Subject: "ana"}
	key := &AnswerKey{Findings: []Expected{{ID: "EXM-C-001", Subject: "Ana"}}}
	if p := Verify([]Finding{f}, key); len(p) != 0 {
		t.Errorf("match: %v", p)
	}
	if p := Verify([]Finding{f, f}, key); len(p) != 1 || !strings.Contains(p[0], "expected 1, got 2") {
		t.Errorf("duplicate finding: %v", p)
	}
	key.Findings = append(key.Findings, Expected{ID: "EXM-C-099", Subject: "x"})
	if p := strings.Join(Verify([]Finding{f}, key), "\n"); !strings.Contains(p, "unknown finding EXM-C-099") {
		t.Errorf("unknown ID: %v", p)
	}
}

func TestEmptyResultHasEmptyLists(t *testing.T) {
	r := Analyze(config(t), nil)
	if r.Approvers == nil || r.Findings == nil {
		t.Error("an empty result must encode as [] and not null")
	}
}

// Review findings: request IDs differing only in case were both counted,
// and a decomposed name ("Jose" plus a combining accent) was a different
// approver from the composed one, which let it past the self-approval
// check.
func TestParseRefusesCaseDuplicatesAndDecomposedNames(t *testing.T) {
	line := func(id, approver string) string {
		return `{"id":"` + id + `","policy":"P","action":"a","requester":"r","created":"2026-11-23T10:00:00Z","justification":"j",` +
			`"decision":"approved","approver":"` + approver + `","decided":"2026-11-23T10:05:00Z"}` + "\n"
	}
	if _, err := ReadRecords(strings.NewReader(line("AB-1", "a@bluebook.test") + line("ab-1", "b@bluebook.test"))); err == nil {
		t.Error("IDs that differ only in case were both accepted")
	}
	decomposed := "jose" + string(rune(0x0301)) + "@bluebook.test"
	if _, err := ReadRecords(strings.NewReader(line("AB-2", decomposed))); err == nil || !strings.Contains(err.Error(), "NFC") {
		t.Errorf("a decomposed name: %v", err)
	}
	composed := "jos" + string(rune(0x00e9)) + "@bluebook.test"
	if _, err := ReadRecords(strings.NewReader(line("AB-3", composed))); err != nil {
		t.Errorf("a composed name was refused: %v", err)
	}
}
