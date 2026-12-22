package plan

import (
	_ "embed" // the page template
	"html/template"
	"io"
	"strings"
)

//go:embed plan.html.tmpl
var htmlTemplate string

var htmlPage = template.Must(template.New("plan").Funcs(template.FuncMap{
	"join": strings.Join,
	"inc":  func(i int) int { return i + 1 },
}).Parse(htmlTemplate))

// htmlState is the tenant after the first N steps.
type htmlState struct {
	Metrics Metrics
	// Percent is the unprotected reach as a share of the reach before any
	// change, 0 to 100, for the bar.
	Percent int
	// Resolved are the findings the last applied step resolved.
	Resolved []string
}

// HTML writes the plan as a self-contained page with a stepper: pick how
// many changes to apply and see the measured state after them. The stepper
// is radio buttons and CSS, so the page runs no scripts.
func (p *Plan) HTML(w io.Writer, version string) error {
	states := []htmlState{{Metrics: p.Before, Percent: share(p.Before.Unprotected, p.Before.Unprotected)}}
	for _, s := range p.Steps {
		states = append(states, htmlState{Metrics: s.After, Percent: share(s.After.Unprotected, p.Before.Unprotected), Resolved: s.Resolved})
	}
	return htmlPage.Execute(w, struct {
		Plan    *Plan
		States  []htmlState
		Verdict string
		Version string
	}{p, states, p.verdict(), version})
}

// share is n as a whole percentage of of: 100 when of is zero and n is
// not, 0 when both are.
func share(n, of int) int {
	switch {
	case of > 0:
		return (100*n + of/2) / of
	case n > 0:
		return 100
	}
	return 0
}
