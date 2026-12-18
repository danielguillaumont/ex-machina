package report

import (
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/danielguillaumont/ex-machina/internal/catalog"
)

// embeddedCatalog is the catalog built into the binary. Reports use it for
// the ATT&CK mapping (catalogs/attack.yaml), which does not depend on the
// tenant.
var embeddedCatalog = sync.OnceValues(catalog.Default)

// attackFor returns the ATT&CK techniques a finding ID maps to, or nil if
// the embedded catalog does not load (its tests make sure it does).
func attackFor(id string) []catalog.Technique {
	c, err := embeddedCatalog()
	if err != nil {
		return nil
	}
	return c.AttackFor(id)
}

// AttackTechnique is one ATT&CK technique and the findings in a report that
// map to it.
type AttackTechnique struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Tactics  []string `json:"tactics"`
	URL      string   `json:"url"`
	Severity string   `json:"severity"` // the most severe finding that maps here
	Findings []string `json:"findings"` // finding IDs
	Count    int      `json:"count"`    // findings that map here
}

// AttackSummary is a report's findings seen as ATT&CK techniques.
type AttackSummary struct {
	Version    string            `json:"version"` // ATT&CK release of the mapping
	Techniques []AttackTechnique `json:"techniques"`
}

// Attack maps a report's findings (accepted risks left out) to ATT&CK
// techniques, ordered by technique ID. It returns nil when the embedded
// catalog does not load.
func Attack(r *Report) *AttackSummary {
	c, err := embeddedCatalog()
	if err != nil {
		return nil
	}
	by := map[string]*AttackTechnique{}
	for _, f := range r.Analysis.Findings {
		for _, t := range c.AttackFor(f.ID) {
			a := by[t.ID]
			if a == nil {
				a = &AttackTechnique{ID: t.ID, Name: t.Name, Tactics: t.Tactics, URL: t.URL(), Severity: f.Severity}
				by[t.ID] = a
			}
			a.Count++
			if SeverityRank(f.Severity) < SeverityRank(a.Severity) {
				a.Severity = f.Severity
			}
			if !slices.Contains(a.Findings, f.ID) {
				a.Findings = append(a.Findings, f.ID)
			}
		}
	}
	s := &AttackSummary{Version: c.Attack.Version, Techniques: []AttackTechnique{}}
	for _, a := range by {
		sort.Strings(a.Findings)
		s.Techniques = append(s.Techniques, *a)
	}
	sort.Slice(s.Techniques, func(i, j int) bool { return s.Techniques[i].ID < s.Techniques[j].ID })
	return s
}

// Navigator layer, format 4.5:
// https://github.com/mitre-attack/attack-navigator/blob/master/layers/LAYERFORMATv4_5.md
// (read 2026-12-18). The format needs navigator >= 4.9.0 and layer "4.5".
const (
	NavigatorLayerFormat = "4.5"
	NavigatorVersion     = "4.9.0"
)

// NavigatorLayer is an ATT&CK Navigator layer. Only the fields Ex Machina
// writes are modelled.
type NavigatorLayer struct {
	Name         string               `json:"name"`
	Versions     NavigatorVersions    `json:"versions"`
	Domain       string               `json:"domain"`
	Description  string               `json:"description"`
	Techniques   []NavigatorTechnique `json:"techniques"`
	Gradient     NavigatorGradient    `json:"gradient"`
	LegendItems  []NavigatorLegend    `json:"legendItems"`
	HideDisabled bool                 `json:"hideDisabled"`
	Links        []NavigatorLink      `json:"links"`
}

// NavigatorVersions is the layer's versions object.
type NavigatorVersions struct {
	Attack    string `json:"attack"`
	Navigator string `json:"navigator"`
	Layer     string `json:"layer"`
}

// NavigatorTechnique annotates one technique. Tactic is left out, so the
// annotation applies under every tactic the technique belongs to.
type NavigatorTechnique struct {
	TechniqueID string          `json:"techniqueID"`
	Score       int             `json:"score"`
	Color       string          `json:"color"`
	Comment     string          `json:"comment"`
	Enabled     bool            `json:"enabled"`
	Links       []NavigatorLink `json:"links"`
}

// NavigatorGradient maps scores to colors.
type NavigatorGradient struct {
	Colors   []string `json:"colors"`
	MinValue int      `json:"minValue"`
	MaxValue int      `json:"maxValue"`
}

// NavigatorLegend is one legend row.
type NavigatorLegend struct {
	Label string `json:"label"`
	Color string `json:"color"`
}

// NavigatorLink is a link shown on a technique or the layer.
type NavigatorLink struct {
	Label string `json:"label"`
	URL   string `json:"url"`
}

// severityScore and severityColor give each severity a Navigator score and
// color: the most severe finding on a technique decides both.
var (
	severityScore = map[string]int{"critical": 4, "high": 3, "medium": 2, "low": 1}
	severityColor = map[string]string{"critical": "#b3261e", "high": "#e8710a", "medium": "#f2c037", "low": "#8ab4f8"}
)

// AttackNavigatorLayer builds a Navigator layer for a report: each
// technique a finding maps to, scored by its most severe finding.
func AttackNavigatorLayer(r *Report) (*NavigatorLayer, error) {
	s := Attack(r)
	if s == nil {
		_, err := embeddedCatalog()
		return nil, fmt.Errorf("attack: %w", err)
	}
	major, _, _ := strings.Cut(s.Version, ".")
	l := &NavigatorLayer{
		Name:     "Ex Machina: " + r.Snapshot.Name,
		Versions: NavigatorVersions{Attack: major, Navigator: NavigatorVersion, Layer: NavigatorLayerFormat},
		Domain:   "enterprise-attack",
		Description: fmt.Sprintf("Techniques an attacker could use because of the %d findings in %s (collected %s). Score: 4 critical, 3 high, 2 medium, 1 low, from the most severe finding. Mapping: ATT&CK %s, catalogs/attack.yaml. Read-only analysis; no technique was observed.",
			len(r.Analysis.Findings), r.Snapshot.Name, r.Snapshot.CollectedAt, s.Version),
		Techniques:   []NavigatorTechnique{},
		Gradient:     NavigatorGradient{Colors: []string{"#ffffff", severityColor["critical"]}, MinValue: 0, MaxValue: 4},
		HideDisabled: false,
		Links:        []NavigatorLink{{Label: "Ex Machina ATT&CK mapping", URL: ToolURL + "/blob/main/docs/attack.md"}},
	}
	for _, sev := range catalog.Severities {
		l.LegendItems = append(l.LegendItems, NavigatorLegend{Label: sev, Color: severityColor[sev]})
	}
	for _, t := range s.Techniques {
		nt := NavigatorTechnique{TechniqueID: t.ID, Score: severityScore[t.Severity], Color: severityColor[t.Severity],
			Comment: fmt.Sprintf("%d %s: %s", t.Count, plural(t.Count, "finding", "findings"), strings.Join(t.Findings, ", ")), Enabled: true}
		for _, id := range t.Findings {
			nt.Links = append(nt.Links, NavigatorLink{Label: id, URL: FindingDocURL(id)})
		}
		l.Techniques = append(l.Techniques, nt)
	}
	return l, nil
}

// CheckNavigatorLayer checks a layer against the layer format 4.5 rules
// Ex Machina relies on. A failure is a bug in the exporter.
func CheckNavigatorLayer(l *NavigatorLayer) error {
	switch {
	case l.Name == "":
		return fmt.Errorf("layer has no name")
	case l.Domain != "enterprise-attack":
		return fmt.Errorf("domain %q", l.Domain)
	case l.Versions.Layer != NavigatorLayerFormat || l.Versions.Navigator == "":
		return fmt.Errorf("versions %+v", l.Versions)
	case len(l.Gradient.Colors) < 2 || l.Gradient.MaxValue <= l.Gradient.MinValue:
		return fmt.Errorf("gradient %+v", l.Gradient)
	}
	for _, li := range l.LegendItems {
		if li.Label == "" || li.Color == "" {
			return fmt.Errorf("legend item %+v", li)
		}
	}
	seen := map[string]bool{}
	for _, t := range l.Techniques {
		if !techniqueIDRe.MatchString(t.TechniqueID) {
			return fmt.Errorf("technique ID %q", t.TechniqueID)
		}
		if seen[t.TechniqueID] {
			return fmt.Errorf("technique %s listed twice", t.TechniqueID)
		}
		seen[t.TechniqueID] = true
		if t.Score < l.Gradient.MinValue || t.Score > l.Gradient.MaxValue {
			return fmt.Errorf("technique %s: score %d outside the gradient", t.TechniqueID, t.Score)
		}
	}
	return nil
}

var techniqueIDRe = regexp.MustCompile(`^T\d{4}(\.\d{3})?$`)

// RenderNavigatorLayer writes the layer as indented JSON.
func RenderNavigatorLayer(w io.Writer, l *NavigatorLayer) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(l)
}
