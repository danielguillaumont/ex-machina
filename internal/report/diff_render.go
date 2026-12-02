package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/danielguillaumont/ex-machina/internal/catalog"
	"github.com/danielguillaumont/ex-machina/internal/findings"
)

// DiffFormats are the output formats of exmachina diff.
var DiffFormats = []string{"terminal", "json", "md"}

// RenderDiff writes d in format to w. Color applies to the terminal format
// only.
func RenderDiff(w io.Writer, d *Diff, format string, color bool) error {
	switch format {
	case "terminal":
		return DiffTerminal(w, d, color)
	case "json":
		return DiffJSON(w, d)
	case "md":
		return DiffMarkdown(w, d)
	}
	return fmt.Errorf("unknown diff format %q", format)
}

// noChange is printed when nothing moved.
const noChange = "No change in devices, reach, findings or Four Eyes coverage."

func signed(n int) string {
	if n > 0 {
		return fmt.Sprintf("+%d", n)
	}
	return fmt.Sprint(n)
}

// totalRows are the blast radius rows, in order.
func (d *Diff) totalRows() []struct {
	label string
	pair  Pair
} {
	t := d.Totals
	rows := []struct {
		label string
		pair  Pair
	}{
		{"managed devices", t.Devices},
		{"personal devices", t.Personal},
		{"principals that reach a device", t.PrincipalsWithReach},
		{"widest reach (devices)", t.WidestReach},
		{"findings", t.Findings},
	}
	for _, s := range catalog.Severities {
		rows = append(rows, struct {
			label string
			pair  Pair
		}{"  " + s, t.BySeverity[s]})
	}
	return rows
}

// reachText describes one side of a principal change.
func reachText(r *Reach) (devices, personal int, brake string) {
	if r == nil {
		return 0, 0, ""
	}
	return r.Devices, r.Personal, r.Brake
}

// principalText summarizes a principal change in one line, without the
// name.
func principalText(p PrincipalChange) string {
	od, op, ob := reachText(p.Old)
	nd, np, nb := reachText(p.New)
	s := fmt.Sprintf("%d -> %d devices", od, nd)
	if op != np {
		s += fmt.Sprintf(" (%d -> %d personal)", op, np)
	}
	switch {
	case p.Change == ChangeAdded:
		s += ", brake " + nb
	case p.Change == ChangeChanged && ob != nb:
		s += fmt.Sprintf(", brake %s -> %s", ob, nb)
	}
	if p.Old != nil && p.New != nil && p.Old.SecondKey != p.New.SecondKey {
		s += fmt.Sprintf(", second key %q -> %q", p.Old.SecondKey, p.New.SecondKey)
	}
	return s
}

// subject names what a finding is about, for one-line lists.
func subject(f findings.Finding) string {
	parts := []string{}
	for _, s := range []string{f.Principal, f.Capability, f.Role, f.Target} {
		if s != "" {
			parts = append(parts, s)
		}
	}
	return strings.Join(parts, " / ")
}

func countText(p *int) string {
	if p == nil {
		return "-"
	}
	return fmt.Sprint(*p)
}

// changeText says what changed in a changed finding.
func changeText(c FindingChange) string {
	var parts []string
	if c.Old.Severity != c.Finding.Severity {
		parts = append(parts, fmt.Sprintf("severity %s -> %s", c.Old.Severity, c.Finding.Severity))
	}
	if !sameCount(c.Old.Devices, c.Finding.Devices) {
		parts = append(parts, fmt.Sprintf("devices %s -> %s", countText(c.Old.Devices), countText(c.Finding.Devices)))
	}
	if !sameCount(c.Old.Personal, c.Finding.Personal) {
		parts = append(parts, fmt.Sprintf("personal %s -> %s", countText(c.Old.Personal), countText(c.Finding.Personal)))
	}
	return strings.Join(parts, ", ")
}

// DiffTerminal writes d for a terminal, 100 columns wide.
func DiffTerminal(w io.Writer, d *Diff, color bool) error {
	d = terminalCopy(d)
	t := &termWriter{w: w, color: color}
	t.printf("%s  %s\n", t.paint("EX MACHINA DIFF", ansiBold), "When your defense turns on you.")
	for _, s := range []struct {
		label string
		r     *Report
	}{{"old", d.Old}, {"new", d.New}} {
		t.printf("  %s  %s  %s  %s\n", s.label, s.r.Snapshot.Name, s.r.Snapshot.CollectedAt, short(s.r.Snapshot.Hash))
	}
	t.printf("  EXM-R-001 threshold %s%% of the fleet\n", trimFloat(d.New.Analysis.Threshold))
	if d.Partial() {
		t.printf("\n%s\n", t.paint("PARTIAL COLLECTION: a snapshot is missing data, so the diff may show false changes.", ansiBold, ansiYellow))
	}

	t.heading(fmt.Sprintf("%-34s %8s %8s %8s", "BLAST RADIUS", "old", "new", "change"))
	for _, r := range d.totalRows() {
		change := signed(r.pair.Delta())
		switch {
		case r.pair.Delta() > 0:
			change = t.paint(fmt.Sprintf("%8s", change), ansiRed)
		case r.pair.Delta() < 0:
			change = t.paint(fmt.Sprintf("%8s", change), ansiGreen)
		default:
			change = fmt.Sprintf("%8s", change)
		}
		t.printf("  %-32s %8d %8d %s\n", r.label, r.pair.Old, r.pair.New, change)
	}
	if d.Empty() {
		t.printf("\n%s\n\n%s\n", noChange, ReadOnlyFooter)
		return t.err
	}

	if len(d.Principals) > 0 {
		t.heading(fmt.Sprintf("PRINCIPALS  %d changed", len(d.Principals)))
		mark := map[string]string{ChangeAdded: "+", ChangeRemoved: "-", ChangeChanged: "~"}
		for _, p := range d.Principals {
			t.printf("  %s %-36s %-8s %s\n", mark[p.Change], clip(p.Principal, 36), p.Change, principalText(p))
		}
	}

	t.heading(fmt.Sprintf("FINDINGS  %d new, %d resolved, %d changed", len(d.NewFindings), len(d.ResolvedFindings), len(d.ChangedFindings)))
	list := func(title string, fs []findings.Finding, detail bool) {
		if len(fs) == 0 {
			return
		}
		t.printf("  %s\n", title)
		for _, f := range fs {
			t.printf("  %s %-9s %s\n", t.severity(f.Severity), f.ID, subject(f))
			if detail {
				t.printf("%s", wrap(f.Detail, strings.Repeat(" ", 21), strings.Repeat(" ", 21)))
			}
		}
	}
	list("NEW", d.NewFindings, true)
	list("RESOLVED", d.ResolvedFindings, false)
	if len(d.ChangedFindings) > 0 {
		t.printf("  CHANGED\n")
		for _, c := range d.ChangedFindings {
			t.printf("  %s %-9s %s: %s\n", t.severity(c.Finding.Severity), c.Finding.ID, subject(c.Finding), changeText(c))
		}
	}

	if len(d.Coverage) > 0 {
		t.heading(fmt.Sprintf("FOUR EYES COVERAGE  %d changed", len(d.Coverage)))
		for _, c := range d.Coverage {
			t.printf("  %-26s %s -> %s\n", c.Label, c.Old, c.New)
		}
	}
	t.printf("\n%s\n", ReadOnlyFooter)
	return t.err
}

// mdArrows turns the terminal's "->" into an arrow, so Markdown does not
// escape it.
func mdArrows(s string) string { return strings.ReplaceAll(s, " -> ", " → ") }

// DiffMarkdown writes d as GitHub-flavored Markdown, for job summaries and
// pull request comments.
func DiffMarkdown(w io.Writer, d *Diff) error {
	t := &termWriter{w: w}
	t.printf("# Ex Machina diff\n\n")
	t.printf("| | Old | New |\n|---|---|---|\n")
	t.printf("| Snapshot | `%s` | `%s` |\n", mdCell(d.Old.Snapshot.Name), mdCell(d.New.Snapshot.Name))
	t.printf("| Collected | %s | %s |\n", mdCell(d.Old.Snapshot.CollectedAt), mdCell(d.New.Snapshot.CollectedAt))
	t.printf("| Content hash | `%s` | `%s` |\n\n", short(d.Old.Snapshot.Hash), short(d.New.Snapshot.Hash))
	t.printf("EXM-R-001 threshold: %s%% of the fleet.\n\n", trimFloat(d.New.Analysis.Threshold))
	if d.Partial() {
		t.printf("> **Partial collection.** A snapshot is missing data, so the diff may show false changes.\n\n")
	}

	t.printf("## Blast radius\n\n| | Old | New | Change |\n|---|--:|--:|--:|\n")
	for _, r := range d.totalRows() {
		t.printf("| %s | %d | %d | %s |\n", strings.TrimSpace(r.label), r.pair.Old, r.pair.New, signed(r.pair.Delta()))
	}
	t.printf("\n")
	if d.Empty() {
		t.printf("%s\n\n_%s_\n", noChange, ReadOnlyFooter)
		return t.err
	}

	if len(d.Principals) > 0 {
		t.printf("## Principals (%d changed)\n\n| Principal | Change | Reach |\n|---|---|---|\n", len(d.Principals))
		for _, p := range d.Principals {
			t.printf("| %s | %s | %s |\n", mdCell(p.Principal), p.Change, mdCell(mdArrows(principalText(p))))
		}
		t.printf("\n")
	}

	t.printf("## Findings\n\n%d new, %d resolved, %d changed.\n\n", len(d.NewFindings), len(d.ResolvedFindings), len(d.ChangedFindings))
	table := func(title string, fs []findings.Finding, detail bool) {
		if len(fs) == 0 {
			return
		}
		t.printf("### %s\n\n| Severity | ID | About |", title)
		if detail {
			t.printf(" Details |\n|---|---|---|---|\n")
		} else {
			t.printf("\n|---|---|---|\n")
		}
		for _, f := range fs {
			t.printf("| %s | [%s](%s) | %s |", f.Severity, f.ID, FindingDocURL(f.ID), mdCell(subject(f)))
			if detail {
				t.printf(" %s |", mdCell(f.Detail))
			}
			t.printf("\n")
		}
		t.printf("\n")
	}
	table("New", d.NewFindings, true)
	table("Resolved", d.ResolvedFindings, false)
	if len(d.ChangedFindings) > 0 {
		t.printf("### Changed\n\n| Severity | ID | About | Change |\n|---|---|---|---|\n")
		for _, c := range d.ChangedFindings {
			t.printf("| %s | [%s](%s) | %s | %s |\n", c.Finding.Severity, c.Finding.ID, FindingDocURL(c.Finding.ID),
				mdCell(subject(c.Finding)), mdCell(mdArrows(changeText(c))))
		}
		t.printf("\n")
	}

	if len(d.Coverage) > 0 {
		t.printf("## Four Eyes coverage\n\n| Capability | Old | New |\n|---|---|---|\n")
		for _, c := range d.Coverage {
			t.printf("| %s | %s | %s |\n", mdCell(c.Label), c.Old, c.New)
		}
		t.printf("\n")
	}
	t.printf("_%s_\n", ReadOnlyFooter)
	return t.err
}
