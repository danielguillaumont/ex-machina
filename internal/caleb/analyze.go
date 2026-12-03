package caleb

import (
	"fmt"
	"math"
	"slices"
	"sort"
	"strings"
	"time"
)

// checkThresholds makes sure each finding has the numbers its rule reads.
func (c *Config) checkThresholds() error {
	need := map[string]func(FindingDef) bool{
		"EXM-C-001": func(f FindingDef) bool { return f.FastMinutes > 0 && f.Share > 0 },
		"EXM-C-002": func(f FindingDef) bool { return f.Count > 0 },
		"EXM-C-003": func(f FindingDef) bool { return f.Count > 0 },
		"EXM-C-004": func(f FindingDef) bool { return f.Share > 0 },
		"EXM-C-005": func(f FindingDef) bool { return f.MinDecisions > 0 },
		"EXM-C-006": func(f FindingDef) bool { return f.MinRequests > 0 && f.Share > 0 },
	}
	for _, f := range c.Findings {
		if ok := need[f.ID]; ok != nil && !ok(f) {
			return fmt.Errorf("%s: missing a threshold it needs", f.ID)
		}
	}
	return nil
}

// Finding is one Caleb result. Subject is an approver (C-001 to C-005) or
// a policy (C-006).
type Finding struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Subject  string `json:"subject"`
	Details  string `json:"details"`
}

// Stats summarizes one approver's decisions.
type Stats struct {
	Approver   string         `json:"approver"`
	Decisions  int            `json:"decisions"`
	Approved   int            `json:"approved"`
	Rejected   int            `json:"rejected"`
	MedianSecs float64        `json:"median_seconds_to_decide"`
	Fast       int            `json:"fast_approvals"`
	Weak       int            `json:"weak_justification_approvals"`
	OffHours   int            `json:"off_hours_approvals"`
	ByRequest  map[string]int `json:"approvals_by_requester"`
}

// Result is Analyze's output.
type Result struct {
	Status    string    `json:"status"` // the config's status: "proposed" until the thresholds are agreed
	Approvers []Stats   `json:"approvers"`
	Findings  []Finding `json:"findings"`
}

// offHours reports whether t falls outside work hours, or on a weekend day,
// in the configured time zone.
func (c *Config) offHours(t time.Time) bool {
	l := t.In(c.loc)
	if slices.Contains(c.weekend, l.Weekday()) {
		return true
	}
	since := time.Duration(l.Hour())*time.Hour + time.Duration(l.Minute())*time.Minute + time.Duration(l.Second())*time.Second
	if c.end < c.start { // an overnight shift: work runs from start past midnight to end
		return since < c.start && since >= c.end
	}
	return since < c.start || since >= c.end
}

func normalize(s string) string { return strings.Join(strings.Fields(strings.ToLower(s)), " ") }

// Analyze computes per-approver statistics and the findings.
func Analyze(c *Config, records []Record) Result {
	// Repeated justification text counts across every request.
	repeats := map[string]int{}
	for _, r := range records {
		if n := normalize(r.Justification); n != "" {
			repeats[n]++
		}
	}
	weak := func(j string) bool {
		n := normalize(j)
		return len([]rune(strings.TrimSpace(j))) < c.Justification.MinLength ||
			!c.ticket.MatchString(j) || repeats[n] >= c.Justification.RepeatCount
	}
	fast := time.Duration(c.def("EXM-C-001").FastMinutes * float64(time.Minute))

	by := map[string]*Stats{}
	var durations = map[string][]float64{}
	for _, r := range records {
		if r.Decision != Approved && r.Decision != Rejected {
			continue
		}
		key := strings.ToLower(r.Approver)
		s := by[key]
		if s == nil {
			s = &Stats{Approver: r.Approver, ByRequest: map[string]int{}}
			by[key] = s
		}
		s.Decisions++
		d := r.Decided.Sub(r.Created)
		durations[key] = append(durations[key], d.Seconds())
		if r.Decision == Rejected {
			s.Rejected++
			continue
		}
		s.Approved++
		s.ByRequest[strings.ToLower(r.Requester)]++
		if d <= fast {
			s.Fast++
		}
		if weak(r.Justification) {
			s.Weak++
		}
		if c.offHours(r.Decided) {
			s.OffHours++
		}
	}

	res := Result{Status: c.Status, Approvers: []Stats{}, Findings: []Finding{}}
	keys := make([]string, 0, len(by))
	for k := range by {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	add := func(id, subject, details string) {
		d := c.def(id)
		res.Findings = append(res.Findings, Finding{ID: id, Severity: d.Severity, Title: d.Title, Subject: subject, Details: details})
	}
	for _, k := range keys {
		s := by[k]
		s.MedianSecs = median(durations[k])
		res.Approvers = append(res.Approvers, *s)
		if s.Decisions < c.MinDecisions {
			continue // too little data to judge
		}
		// The shares in C-001 and C-004 are over approvals, so they need
		// min_decisions approvals, not just decisions: one quick approval
		// among many rejections says nothing.
		if d := c.def("EXM-C-001"); s.Approved >= c.MinDecisions && share(s.Fast, s.Approved) >= d.Share {
			add(d.ID, s.Approver, fmt.Sprintf("%d of %d approvals within %g minutes of the request", s.Fast, s.Approved, d.FastMinutes))
		}
		if d := c.def("EXM-C-002"); s.Weak >= d.Count {
			add(d.ID, s.Approver, fmt.Sprintf("%d approvals with a short, copied or ticketless justification", s.Weak))
		}
		if d := c.def("EXM-C-003"); s.OffHours >= d.Count {
			add(d.ID, s.Approver, fmt.Sprintf("%d approvals outside %s to %s (%s) or on %s", s.OffHours, c.WorkHours.Start, c.WorkHours.End, c.Timezone, strings.Join(c.Weekend, " or ")))
		}
		if d := c.def("EXM-C-004"); s.Approved >= c.MinDecisions {
			top, n := topRequester(s.ByRequest)
			if share(n, s.Approved) >= d.Share {
				add(d.ID, s.Approver, fmt.Sprintf("%d of %d approvals were for %s", n, s.Approved, top))
			}
		}
		if d := c.def("EXM-C-005"); s.Decisions >= d.MinDecisions && s.Rejected == 0 {
			add(d.ID, s.Approver, fmt.Sprintf("%d decisions, no rejection", s.Decisions))
		}
	}

	// C-006: per policy.
	total, expired := map[string]int{}, map[string]int{}
	names := map[string]string{}
	for _, r := range records {
		k := strings.ToLower(r.Policy)
		names[k] = r.Policy
		total[k]++
		if r.Decision == Expired {
			expired[k]++
		}
	}
	pols := make([]string, 0, len(total))
	for k := range total {
		pols = append(pols, k)
	}
	sort.Strings(pols)
	d := c.def("EXM-C-006")
	for _, k := range pols {
		if total[k] >= d.MinRequests && share(expired[k], total[k]) >= d.Share {
			add(d.ID, names[k], fmt.Sprintf("%d of %d requests expired with no decision", expired[k], total[k]))
		}
	}
	sort.SliceStable(res.Findings, func(i, j int) bool {
		if res.Findings[i].ID != res.Findings[j].ID {
			return res.Findings[i].ID < res.Findings[j].ID
		}
		return strings.ToLower(res.Findings[i].Subject) < strings.ToLower(res.Findings[j].Subject)
	})
	return res
}

func share(n, of int) float64 {
	if of == 0 {
		return 0
	}
	return float64(n) / float64(of)
}

func median(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	s := append([]float64(nil), v...)
	sort.Float64s(s)
	m := len(s) / 2
	if len(s)%2 == 1 {
		return s[m]
	}
	return math.Round((s[m-1]+s[m])/2*10) / 10
}

// topRequester returns the requester with the most approvals; ties go to
// the name that sorts first, so the result is stable.
func topRequester(m map[string]int) (string, int) {
	best, n := "", 0
	for k, v := range m {
		if v > n || (v == n && k < best) {
			best, n = k, v
		}
	}
	return best, n
}
