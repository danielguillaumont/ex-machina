package report

import (
	"bytes"
	"encoding/json"
	"os"
	"slices"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/danielguillaumont/ex-machina/internal/findings"
)

// trendReports returns three points of bluebook-small: as collected, a week
// later with every EXM-R-001 fixed, and a day earlier listed last, so
// ordering by collection time is tested too.
func trendReports(t *testing.T) []*Report {
	t.Helper()
	now := fixtureReport(t, "bluebook-small")
	fixed := fixtureReport(t, "bluebook-small")
	a := *fixed.Analysis
	a.Findings = slices.DeleteFunc(slices.Clone(a.Findings), func(f findings.Finding) bool { return f.ID == findings.ReachUnprotected })
	fixed.Analysis = &a
	fixed.Snapshot.Name, fixed.Snapshot.CollectedAt = "later.exm.db", "2026-12-08T00:00:00Z"
	earlier := fixtureReport(t, "bluebook-small")
	earlier.Snapshot.Name, earlier.Snapshot.CollectedAt = "earlier.exm.db", "2026-11-30T00:00:00Z"
	return []*Report{now, fixed, earlier}
}

func TestTrend(t *testing.T) {
	tr := NewTrend(trendReports(t))
	var names []string
	for _, p := range tr.Points {
		names = append(names, p.Snapshot)
	}
	if !slices.Equal(names, []string{"earlier.exm.db", "bluebook-small.exm.db", "later.exm.db"}) {
		t.Fatalf("order = %v", names)
	}
	first, last := tr.Points[0], tr.Points[2]
	if first.Unprotected != 6 || last.Unprotected != 0 || first.Widest != 300 || first.Reach != 9 {
		t.Errorf("first %+v, last %+v", first, last)
	}
	if rose, a, b := tr.Rose("critical"); rose || a != 17 || b != 2 {
		t.Errorf("Rose(critical) = %v %d %d", rose, a, b)
	}
	// Reversed, the same series rises.
	slices.Reverse(tr.Points)
	if rose, _, _ := tr.Rose("high"); !rose {
		t.Error("a rising series did not rise")
	}
	if rose, _, _ := tr.Rose(FailOnNone); rose {
		t.Error("none rose")
	}
}

func TestTrendGolden(t *testing.T) {
	tr := NewTrend(trendReports(t))
	for _, format := range TrendFormats {
		var b bytes.Buffer
		if err := RenderTrend(&b, tr, format); err != nil {
			t.Fatal(err)
		}
		ext := map[string]string{"terminal": "terminal.txt", "json": "json", "md": "md"}[format]
		golden(t, "bluebook-small.trend."+ext, b.Bytes())
		if format == "json" {
			if err := validate(t, trendSchema(t), b.Bytes()); err != nil {
				t.Fatalf("trend does not validate against %s: %v", trendSchemaFile, err)
			}
			var back Trend
			if err := json.Unmarshal(b.Bytes(), &back); err != nil || len(back.Points) != 3 {
				t.Errorf("JSON round trip: %v %+v", err, back)
			}
		}
	}
	if err := RenderTrend(&bytes.Buffer{}, tr, "html"); err == nil {
		t.Error("unknown format accepted")
	}
}

func TestSpark(t *testing.T) {
	if got := spark([]int{0, 4, 8}); got != "\u2581\u2584\u2588" {
		t.Errorf("spark = %q", got)
	}
	if got := spark([]int{0, 0}); got != "\u2581\u2581" {
		t.Errorf("spark = %q", got)
	}
}

const trendSchemaFile = "../../schemas/trend.v1.json"

func trendSchema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	f, err := os.Open(trendSchemaFile)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	doc, err := jsonschema.UnmarshalJSON(f)
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	if err := c.AddResource(TrendSchemaID, doc); err != nil {
		t.Fatal(err)
	}
	s, err := c.Compile(TrendSchemaID)
	if err != nil {
		t.Fatal(err)
	}
	return s
}
