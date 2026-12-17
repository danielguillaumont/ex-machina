// Package report renders an analysis as terminal text, JSON, Markdown, HTML
// or SARIF (BUILD_PLAN.md §1.13). Every format reads the same Report, so they
// always agree.
package report

import (
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"

	"github.com/danielguillaumont/ex-machina/internal/catalog"
	"github.com/danielguillaumont/ex-machina/internal/findings"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

// ReadOnlyFooter ends every report.
const ReadOnlyFooter = "Read-only. No changes were made to your tenant."

// MethodologyURL is where reports link for how findings are derived.
const MethodologyURL = "https://github.com/danielguillaumont/ex-machina/blob/main/docs/methodology.md"

// FindingDocURL returns the docs page of a finding ID.
func FindingDocURL(id string) string {
	return "https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/" + id + ".md"
}

// Formats lists the report formats.
var Formats = []string{"terminal", "json", "md", "html", "sarif"}

// Snapshot describes the snapshot a report was made from.
type Snapshot struct {
	// Name is the snapshot's file name, without its directory.
	Name        string `json:"name"`
	Hash        string `json:"hash"`
	CollectedAt string `json:"collectedAt,omitempty"`
	Source      string `json:"source,omitempty"`
	TenantID    string `json:"tenantId,omitempty"`
	// APIVersions is the Microsoft Graph API version each collector used,
	// sorted by collector. Intune RBAC, scope tags, managed devices and
	// MAA exist only in beta (docs/permissions.md).
	APIVersions []APIVersion `json:"apiVersions,omitempty"`
}

// APIVersion is the Graph API version one collector used.
type APIVersion struct {
	Collector string `json:"collector"`
	Version   string `json:"version"`
}

// APIVersionsOf lists the API versions of collector runs, sorted by
// collector name.
func APIVersionsOf(runs []store.CollectorRun) []APIVersion {
	out := make([]APIVersion, 0, len(runs))
	for _, r := range runs {
		out = append(out, APIVersion{Collector: r.Name, Version: r.APIVersion})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Collector < out[j].Collector })
	return out
}

// APIVersionGroup is the collectors that used one API version.
type APIVersionGroup struct {
	Version    string
	Collectors []string
}

// APIVersionGroups groups the snapshot's collectors by API version, beta
// first, for report headers.
func (s Snapshot) APIVersionGroups() []APIVersionGroup {
	var out []APIVersionGroup
	idx := map[string]int{}
	for _, v := range s.APIVersions {
		i, ok := idx[v.Version]
		if !ok {
			i = len(out)
			idx[v.Version] = i
			out = append(out, APIVersionGroup{Version: v.Version})
		}
		out[i].Collectors = append(out[i].Collectors, v.Collector)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Version < out[j].Version })
	return out
}

// APIVersionSummary is APIVersionGroups as one line:
// "beta: devices, maa; v1.0: apps, users".
func (s Snapshot) APIVersionSummary() string {
	var parts []string
	for _, g := range s.APIVersionGroups() {
		parts = append(parts, g.Version+": "+strings.Join(g.Collectors, ", "))
	}
	return strings.Join(parts, "; ")
}

// Report is what every renderer reads.
type Report struct {
	Snapshot Snapshot
	Analysis *findings.Analysis
	// Accepted holds the findings that an accepted-risks file matched
	// (Accept). They are not in Analysis.Findings.
	Accepted []AcceptedFinding
}

// Findings returns the findings in report order: EXM-F-016 first (a
// destructive principal that can forge its own approval), then by
// severity, then in the analysis order (ID, principal, capability).
func (r *Report) Findings() []findings.Finding {
	out := slices.Clone(r.Analysis.Findings)
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if (a.ID == findings.FourEyesForgedKey) != (b.ID == findings.FourEyesForgedKey) {
			return a.ID == findings.FourEyesForgedKey
		}
		if sa, sb := SeverityRank(a.Severity), SeverityRank(b.Severity); sa != sb {
			return sa < sb
		}
		return a.ID < b.ID
	})
	return out
}

// IDSummary is one finding ID with its count, in report order.
type IDSummary struct {
	ID       string
	Title    string
	Severity string
	Count    int
}

// ByID counts findings per ID, in report order.
func (r *Report) ByID() []IDSummary {
	var out []IDSummary
	for _, f := range r.Findings() {
		if n := len(out); n > 0 && out[n-1].ID == f.ID {
			out[n-1].Count++
			continue
		}
		out = append(out, IDSummary{ID: f.ID, Title: f.Title, Severity: f.Severity, Count: 1})
	}
	return out
}

// Partial reports whether a required collector failed, so the report is
// missing data.
func (r *Report) Partial() bool {
	for _, c := range r.Analysis.Collection {
		if c.Status == "failed" {
			return true
		}
	}
	return false
}

// CatalogMismatch reports whether the catalog check failed: the catalog's
// Intune remote-task strings match none of the tenant's role definitions, so
// reach through Intune roles is under-reported (V-008).
func (r *Report) CatalogMismatch() bool {
	c := r.Analysis.CatalogCheck
	return c != nil && c.Status == findings.CatalogCheckFail
}

// SeverityRank orders severities, most severe first. Unknown severities
// sort last.
func SeverityRank(s string) int {
	if i := slices.Index(catalog.Severities, s); i >= 0 {
		return i
	}
	return len(catalog.Severities)
}

// FailOnNone never fails on findings.
const FailOnNone = "none"

// CheckFailOn validates a --fail-on value.
func CheckFailOn(s string) error {
	if s == FailOnNone || slices.Contains(catalog.Severities, s) {
		return nil
	}
	return fmt.Errorf("--fail-on %q: want %s or %s", s, FailOnNone, strings.Join(catalog.Severities, ", "))
}

// FailPolicy is what --fail-on counts.
type FailPolicy struct {
	// Severity is FailOnNone or a catalog severity.
	Severity string
	// Experimental also counts experimental findings, such as EXM-R-007
	// (--fail-on-experimental). They are skipped by default: they are
	// marked as unsettled, so they should not break a build on their own.
	Experimental bool
}

// Count returns how many of fs are at or above p.Severity, and how many
// experimental findings at or above it were skipped. Both are 0 for "none".
func (p FailPolicy) Count(fs []findings.Finding) (n, skipped int) {
	if p.Severity == FailOnNone {
		return 0, 0
	}
	limit := SeverityRank(p.Severity)
	for _, f := range fs {
		switch {
		case SeverityRank(f.Severity) > limit:
		case f.Experimental && !p.Experimental:
			skipped++
		default:
			n++
		}
	}
	return n, skipped
}

// AtOrAbove counts the findings that p fails on, and the experimental
// findings it skipped.
func (r *Report) AtOrAbove(p FailPolicy) (n, skipped int) {
	return p.Count(r.Analysis.Findings)
}

// Render writes r in format to w. Color applies to the terminal format
// only.
func Render(w io.Writer, r *Report, format string, color bool) error {
	switch format {
	case "terminal":
		return Terminal(w, r, TerminalOptions{Color: color})
	case "json":
		return JSON(w, r)
	case "md":
		return Markdown(w, r)
	case "html":
		return HTML(w, r)
	case "sarif":
		return SARIF(w, r)
	}
	return fmt.Errorf("unknown report format %q (want %s)", format, strings.Join(Formats, ", "))
}

// PathText writes a path as "A -Kind (via)-> B -Kind-> C". The via is left
// out when it repeats the next node's name. A step that does not start
// where the previous one ended (for example, adding itself to a group and
// then using the membership) starts a new segment after ", then ".
func PathText(p findings.Path, arrow func(label string) string) string {
	if len(p.Steps) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString(p.Steps[0].FromName)
	for i, s := range p.Steps {
		if i > 0 && s.From != p.Steps[i-1].To {
			b.WriteString(", then " + s.FromName)
		}
		label := s.Kind
		if s.Via != "" && s.Via != s.ToName {
			label += " (" + s.Via + ")"
		}
		b.WriteString(arrow(label))
		b.WriteString(s.ToName)
	}
	return b.String()
}

// ASCIIArrow renders a path step as " -Label-> ".
func ASCIIArrow(label string) string { return " -" + label + "-> " }
