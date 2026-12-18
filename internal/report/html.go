package report

import (
	_ "embed" // the HTML template
	"fmt"
	"html/template"
	"io"
	"strings"

	"github.com/danielguillaumont/ex-machina/internal/findings"
)

// The HTML report is one self-contained file: the template, its CSS and
// everything it shows are inside it, with no scripts, fonts or images
// loaded from anywhere (BUILD_PLAN §1.13). Links to the docs are plain
// anchors.

//go:embed report.html.tmpl
var htmlTemplate string

var htmlPage = template.Must(template.New("report").Funcs(template.FuncMap{
	"path":    func(p findings.Path) string { return PathText(p, mdArrow) },
	"docURL":  FindingDocURL,
	"attack":  attackFor,
	"score":   func(f float64) string { return fmt.Sprintf("%.1f", f) },
	"percent": percent,
	"plural":  plural,
	"join":    strings.Join,
	"inc":     func(i int) int { return i + 1 },
	"anchor":  anchor,
}).Parse(htmlTemplate))

// htmlView is what the template reads.
type htmlView struct {
	*Report
	Ordered     []findings.Finding
	ByID        []IDSummary
	Severities  []findings.SeverityCount
	Forged      []findings.Finding
	Cards       []htmlCard
	Personal    []findings.Finding
	Chain       *killChain
	Graph       *attackGraph
	Partial     bool
	Methodology string
	Footer      string
}

// htmlCard is one principal's path card: its doomsday row and its
// findings.
type htmlCard struct {
	Rank     findings.Rank
	Anchor   string
	Findings []findings.Finding
}

// HTML writes the report as one self-contained HTML page.
func HTML(w io.Writer, r *Report) error {
	v := htmlView{Report: r, Ordered: r.Findings(), ByID: r.ByID(), Severities: r.Analysis.BySeverity(),
		Partial: r.Partial(), Methodology: MethodologyURL, Footer: ReadOnlyFooter}
	byPrincipal := map[string][]findings.Finding{}
	for _, f := range v.Ordered {
		switch f.ID {
		case findings.FourEyesForgedKey:
			v.Forged = append(v.Forged, f)
		case findings.ReachPersonal:
			v.Personal = append(v.Personal, f)
		}
		if f.PrincipalID != "" {
			byPrincipal[f.PrincipalID] = append(byPrincipal[f.PrincipalID], f)
		}
	}
	for _, rk := range r.Analysis.Doomsday {
		v.Cards = append(v.Cards, htmlCard{Rank: rk, Anchor: anchor(rk.PrincipalID), Findings: byPrincipal[rk.PrincipalID]})
	}
	if len(r.Analysis.Doomsday) > 0 {
		top := r.Analysis.Doomsday[0]
		v.Chain = newKillChain(top, byPrincipal[top.PrincipalID], r.Analysis.Fleet.Devices)
	}
	v.Graph = newAttackGraph(r.Analysis.Doomsday)
	return htmlPage.Execute(w, v)
}

// anchor makes an HTML id from a principal ID.
func anchor(id string) string {
	var b strings.Builder
	b.WriteString("p-")
	for _, c := range id {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' {
			b.WriteRune(c)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

// percent uses the same share format as finding details.
func percent(n, of int) string { return findings.Percent(n, of) }
