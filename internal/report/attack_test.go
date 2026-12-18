package report

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestAttackSummary(t *testing.T) {
	r := fixtureReport(t, "bluebook-small")
	s := Attack(r)
	if s == nil || s.Version == "" || len(s.Techniques) == 0 {
		t.Fatalf("Attack = %+v", s)
	}
	var wipe *AttackTechnique
	for i, x := range s.Techniques {
		if i > 0 && s.Techniques[i-1].ID >= x.ID {
			t.Errorf("techniques not in ID order: %s before %s", s.Techniques[i-1].ID, x.ID)
		}
		if x.ID == "T1485" {
			wipe = &s.Techniques[i]
		}
	}
	// bluebook-small has critical EXM-R-001 findings, which map to Data
	// Destruction.
	if wipe == nil || wipe.Severity != "critical" || !slices.Contains(wipe.Findings, "EXM-R-001") || wipe.Count < len(wipe.Findings) {
		t.Errorf("T1485 = %+v", wipe)
	}

	// Accepted findings drop out of the mapping.
	all := 0
	for _, x := range s.Techniques {
		all += x.Count
	}
	r.Accepted = append(r.Accepted, AcceptedFinding{Finding: r.Analysis.Findings[0]})
	a := *r.Analysis
	a.Findings = a.Findings[1:]
	r.Analysis = &a
	less := 0
	for _, x := range Attack(r).Techniques {
		less += x.Count
	}
	if less >= all {
		t.Errorf("accepting a finding left the mapped count at %d (was %d)", less, all)
	}
}

func TestNavigatorLayerGolden(t *testing.T) {
	l, err := AttackNavigatorLayer(fixtureReport(t, "bluebook-small"))
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckNavigatorLayer(l); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := RenderNavigatorLayer(&b, l); err != nil {
		t.Fatal(err)
	}
	golden(t, "bluebook-small.attack-layer.json", b.Bytes())
	var back map[string]any
	if err := json.Unmarshal(b.Bytes(), &back); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"name", "domain", "versions", "techniques", "gradient", "legendItems"} {
		if _, ok := back[k]; !ok {
			t.Errorf("layer has no %q", k)
		}
	}
}

func TestCheckNavigatorLayerRejects(t *testing.T) {
	good := func() *NavigatorLayer {
		l, err := AttackNavigatorLayer(fixtureReport(t, "bluebook-small"))
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	for name, breakIt := range map[string]func(*NavigatorLayer){
		"no name":       func(l *NavigatorLayer) { l.Name = "" },
		"domain":        func(l *NavigatorLayer) { l.Domain = "mobile" },
		"layer version": func(l *NavigatorLayer) { l.Versions.Layer = "4.4" },
		"one color":     func(l *NavigatorLayer) { l.Gradient.Colors = l.Gradient.Colors[:1] },
		"flat gradient": func(l *NavigatorLayer) { l.Gradient.MaxValue = l.Gradient.MinValue },
		"tactic id":     func(l *NavigatorLayer) { l.Techniques[0].TechniqueID = "TA0040" },
		"duplicate":     func(l *NavigatorLayer) { l.Techniques = append(l.Techniques, l.Techniques[0]) },
		"score":         func(l *NavigatorLayer) { l.Techniques[0].Score = 9 },
		"legend":        func(l *NavigatorLayer) { l.LegendItems[0].Color = "" },
	} {
		t.Run(name, func(t *testing.T) {
			l := good()
			breakIt(l)
			if CheckNavigatorLayer(l) == nil {
				t.Error("accepted")
			}
		})
	}
}

func TestSARIFAttackTags(t *testing.T) {
	var b bytes.Buffer
	if err := Render(&b, fixtureReport(t, "bluebook-small"), "sarif", false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), `"mitre-attack/T1485"`) {
		t.Error("SARIF rules carry no mitre-attack tags")
	}
}
