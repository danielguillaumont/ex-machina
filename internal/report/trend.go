package report

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"

	"github.com/danielguillaumont/ex-machina/internal/catalog"
	"github.com/danielguillaumont/ex-machina/internal/findings"
)

// TrendFormats are the output formats of exmachina trend.
var TrendFormats = []string{"terminal", "json", "md"}

// Trend is a tenant's posture over a series of snapshots, oldest first.
type Trend struct {
	Schema  string       `json:"$schema"`
	Version int          `json:"version"`
	Points  []TrendPoint `json:"points"`
}

// TrendPoint is one snapshot's headline numbers.
type TrendPoint struct {
	Snapshot    string `json:"snapshot"`
	Hash        string `json:"hash"`
	CollectedAt string `json:"collectedAt"`
	Devices     int    `json:"devices"`
	Personal    int    `json:"personal"`
	// Reach is how many principals can reach at least one device.
	Reach int `json:"reach"`
	// Widest is the most devices one principal can reach.
	Widest int `json:"widest"`
	// Unprotected is how many principals have an EXM-R-001 finding.
	Unprotected int `json:"unprotected"`
	// ForgedKey is how many EXM-F-016 findings there are.
	ForgedKey  int            `json:"forgedKey"`
	Findings   int            `json:"findings"`
	BySeverity map[string]int `json:"bySeverity"`
	Partial    bool           `json:"partial,omitempty"`
}

// TrendSchemaID is the $id of schemas/trend.v1.json.
const TrendSchemaID = "https://github.com/danielguillaumont/ex-machina/schemas/trend.v1.json"

// NewTrend summarizes reports, ordered by collection time (stable for
// equal times, so the caller's order breaks ties).
func NewTrend(rs []*Report) *Trend {
	t := &Trend{Schema: TrendSchemaID, Version: 1}
	for _, r := range rs {
		a := r.Analysis
		p := TrendPoint{Snapshot: r.Snapshot.Name, Hash: r.Snapshot.Hash, CollectedAt: r.Snapshot.CollectedAt,
			Devices: a.Fleet.Devices, Personal: a.Fleet.Personal, Reach: len(a.Doomsday), Findings: len(a.Findings),
			BySeverity: map[string]int{}, Partial: r.Partial()}
		var unprotected []string
		for _, rk := range a.Doomsday {
			p.Widest = max(p.Widest, rk.Devices)
		}
		for _, f := range a.Findings {
			p.BySeverity[f.Severity]++
			switch f.ID {
			case findings.ReachUnprotected:
				if !slices.Contains(unprotected, f.PrincipalID) {
					unprotected = append(unprotected, f.PrincipalID)
				}
			case findings.FourEyesForgedKey:
				p.ForgedKey++
			}
		}
		p.Unprotected = len(unprotected)
		for _, s := range catalog.Severities {
			p.BySeverity[s] += 0
		}
		t.Points = append(t.Points, p)
	}
	sort.SliceStable(t.Points, func(i, j int) bool { return t.Points[i].CollectedAt < t.Points[j].CollectedAt })
	return t
}

// AtOrAbove counts a point's findings at or above severity.
func (p TrendPoint) AtOrAbove(severity string) int {
	n := 0
	for s, c := range p.BySeverity {
		if SeverityRank(s) <= SeverityRank(severity) {
			n += c
		}
	}
	return n
}

// Rose reports whether the newest snapshot has more findings at or above
// severity than the oldest, and both counts.
func (t *Trend) Rose(severity string) (bool, int, int) {
	if len(t.Points) < 2 || severity == FailOnNone {
		return false, 0, 0
	}
	first, last := t.Points[0].AtOrAbove(severity), t.Points[len(t.Points)-1].AtOrAbove(severity)
	return last > first, first, last
}

// trendRows are the metrics shown, in order.
func trendRows() []struct {
	label string
	get   func(TrendPoint) int
} {
	rows := []struct {
		label string
		get   func(TrendPoint) int
	}{
		{"devices", func(p TrendPoint) int { return p.Devices }},
		{"principals with reach", func(p TrendPoint) int { return p.Reach }},
		{"widest reach", func(p TrendPoint) int { return p.Widest }},
		{"unprotected (EXM-R-001)", func(p TrendPoint) int { return p.Unprotected }},
		{"forged key (EXM-F-016)", func(p TrendPoint) int { return p.ForgedKey }},
		{"findings", func(p TrendPoint) int { return p.Findings }},
	}
	for _, s := range catalog.Severities {
		rows = append(rows, struct {
			label string
			get   func(TrendPoint) int
		}{"  " + s, func(p TrendPoint) int { return p.BySeverity[s] }})
	}
	return rows
}

// spark draws values as a one-line bar chart, scaled from 0 to the
// largest value.
func spark(vs []int) string {
	bars := []rune("\u2581\u2582\u2583\u2584\u2585\u2586\u2587\u2588")
	top := slices.Max(vs)
	var b strings.Builder
	for _, v := range vs {
		i := 0
		if top > 0 {
			i = v * (len(bars) - 1) / top
		}
		b.WriteRune(bars[i])
	}
	return b.String()
}

// RenderTrend writes t in format to w.
func RenderTrend(w io.Writer, t *Trend, format string) error {
	switch format {
	case "terminal":
		return trendTerminal(w, t)
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(t)
	case "md":
		return trendMarkdown(w, t)
	}
	return fmt.Errorf("unknown trend format %q", format)
}

func trendTerminal(w io.Writer, t *Trend) error {
	tw := &termWriter{w: w}
	tw.printf("EX MACHINA TREND  %d snapshots, oldest first\n", len(t.Points))
	for i, p := range t.Points {
		partial := ""
		if p.Partial {
			partial = "  (partial collection)"
		}
		tw.printf("  %d  %s  %s  %s%s\n", i+1, TerminalSafe(p.CollectedAt), short(p.Hash), TerminalSafe(p.Snapshot), partial)
	}
	tw.printf("\n  %-26s %8s %8s %8s  %s\n", "", "first", "last", "change", "trend")
	for _, r := range trendRows() {
		var vs []int
		for _, p := range t.Points {
			vs = append(vs, r.get(p))
		}
		first, last := vs[0], vs[len(vs)-1]
		tw.printf("  %-26s %8d %8d %8s  %s\n", r.label, first, last, signed(last-first), spark(vs))
	}
	tw.printf("\n%s\n", ReadOnlyFooter)
	return tw.err
}

func trendMarkdown(w io.Writer, t *Trend) error {
	tw := &termWriter{w: w}
	tw.printf("# Ex Machina trend\n\n| # | Collected | Snapshot | Content hash |\n|--:|---|---|---|\n")
	for i, p := range t.Points {
		tw.printf("| %d | %s | `%s` | `%s` |\n", i+1, mdCell(p.CollectedAt), mdCell(p.Snapshot), short(p.Hash))
	}
	tw.printf("\n| | First | Last | Change | Trend |\n|---|--:|--:|--:|---|\n")
	for _, r := range trendRows() {
		var vs []int
		for _, p := range t.Points {
			vs = append(vs, r.get(p))
		}
		first, last := vs[0], vs[len(vs)-1]
		tw.printf("| %s | %d | %d | %s | %s |\n", strings.TrimSpace(r.label), first, last, signed(last-first), spark(vs))
	}
	tw.printf("\n_%s_\n", ReadOnlyFooter)
	return tw.err
}
