package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/danielguillaumont/ex-machina/internal/findings"
)

// TerminalOptions tunes the terminal report.
type TerminalOptions struct {
	// Color turns on ANSI colors.
	Color bool
	// Top is how many doomsday rows to print; 0 means DefaultTop.
	Top int
	// Hint is printed before the footer, for example how to get the full
	// report.
	Hint string
}

// DefaultTop is the length of the terminal doomsday list (BUILD_PLAN §1.13).
const DefaultTop = 10

// width is the terminal report's line width.
const width = 100

// ANSI escape codes.
const (
	ansiReset  = "\x1b[0m"
	ansiBold   = "\x1b[1m"
	ansiRed    = "\x1b[31m"
	ansiGreen  = "\x1b[32m"
	ansiYellow = "\x1b[33m"
	ansiCyan   = "\x1b[36m"
)

type termWriter struct {
	w     io.Writer
	color bool
	err   error
}

func (t *termWriter) printf(format string, args ...any) {
	if t.err == nil {
		_, t.err = fmt.Fprintf(t.w, format, args...)
	}
}

// paint wraps s in codes when color is on.
func (t *termWriter) paint(s string, codes ...string) string {
	if !t.color || len(codes) == 0 {
		return s
	}
	return strings.Join(codes, "") + s + ansiReset
}

func (t *termWriter) heading(s string) {
	t.printf("\n%s\n", t.paint(s, ansiBold))
}

func (t *termWriter) severity(s string) string {
	label := fmt.Sprintf("%-8s", strings.ToUpper(s))
	switch s {
	case "critical":
		return t.paint(label, ansiBold, ansiRed)
	case "high":
		return t.paint(label, ansiRed)
	case "medium":
		return t.paint(label, ansiYellow)
	default:
		return t.paint(label, ansiCyan)
	}
}

// Terminal writes the terminal report: the forged-key summary, the
// doomsday list, the Four Eyes coverage, the findings by ID and the
// read-only footer.
func Terminal(w io.Writer, r *Report, o TerminalOptions) error {
	r = terminalCopy(r)
	t := &termWriter{w: w, color: o.Color}
	a := r.Analysis
	top := o.Top
	if top <= 0 {
		top = DefaultTop
	}

	t.printf("%s  When your defense turns on you.\n", t.paint("Ex Machina", ansiBold))
	t.printf("Snapshot %s  %s\n", short(r.Snapshot.Hash), strings.TrimSpace(r.Snapshot.Name+"  "+r.Snapshot.CollectedAt))
	t.printf("Fleet    %d devices, %d personal. EXM-R-001 threshold %s%% of the fleet.\n",
		a.Fleet.Devices, a.Fleet.Personal, trimFloat(a.Threshold))
	if v := r.Snapshot.APIVersionSummary(); v != "" {
		t.printf("%s", wrap(v, "Graph    ", "         "))
	}
	if r.Partial() {
		t.printf("%s\n", t.paint("Partial collection: some data is missing, so findings may be incomplete. See Collection below.", ansiBold, ansiYellow))
	}

	t.forgedKey(r)
	t.doomsday(a.Doomsday, top)
	t.coverage(a.Coverage)

	counts := make([]string, 0, 4)
	for _, s := range a.BySeverity() {
		counts = append(counts, fmt.Sprintf("%s %d", s.Severity, s.Count))
	}
	t.heading(fmt.Sprintf("FINDINGS  %d (%s)", len(a.Findings), strings.Join(counts, ", ")))
	for _, s := range r.ByID() {
		t.idLine(s, s.Count)
	}
	if len(r.Accepted) > 0 {
		t.heading(fmt.Sprintf("ACCEPTED RISKS  %d (not counted above)", len(r.Accepted)))
		for _, x := range r.Accepted {
			t.printf("  %s  %s  until %s, owner %s\n", x.Finding.ID, TerminalSafe(x.Finding.Principal), TerminalSafe(x.Acceptance.Expires), TerminalSafe(x.Acceptance.Owner))
			t.printf("%s", wrap(TerminalSafe(x.Acceptance.Reason), "    ", "    "))
		}
	}

	if len(a.Collection) > 0 {
		t.heading("COLLECTION")
		for _, c := range a.Collection {
			line := fmt.Sprintf("  %-18s %-8s", c.Name, c.Status)
			if c.Error != "" {
				line += " " + c.Error
			}
			t.printf("%s\n", line)
		}
	}
	if len(a.Warnings) > 0 {
		t.heading("WARNINGS")
		for _, w := range a.Warnings {
			t.printf("%s", wrap(w, "  - ", "    "))
		}
	}
	t.printf("\n")
	if o.Hint != "" {
		t.printf("%s\n", o.Hint)
	}
	t.printf("%s\n", ReadOnlyFooter)
	return t.err
}

// forgedKey prints EXM-F-016 in full and counts the other forgery
// findings.
func (t *termWriter) forgedKey(r *Report) {
	var forged []findings.Finding
	other := map[string]int{}
	for _, f := range r.Findings() {
		switch {
		case f.ID == findings.FourEyesForgedKey:
			forged = append(forged, f)
		case strings.HasPrefix(f.ID, "EXM-F-01"): // EXM-F-010 and up: forgery
			other[f.ID]++
		}
	}
	if len(forged) == 0 && len(other) == 0 {
		return
	}
	if len(forged) > 0 {
		t.heading("THE SECOND KEY CAN BE FORGED")
		for _, f := range forged {
			t.printf("  %s %s  %s\n", t.severity(f.Severity), f.ID, t.paint(f.Principal, ansiBold))
			t.printf("%s", wrap(f.Detail, "    ", "    "))
		}
		if len(other) > 0 {
			t.printf("  Other second-key weaknesses:\n")
		}
	} else {
		t.heading("SECOND-KEY WEAKNESSES")
	}
	for _, s := range r.ByID() {
		if n := other[s.ID]; n > 0 {
			t.idLine(s, n)
		}
	}
}

// idLine prints one finding ID with a count and its title, clipped to the
// line width.
func (t *termWriter) idLine(s IDSummary, n int) {
	t.printf("  %s %s %4d  %s\n", t.severity(s.Severity), s.ID, n, clip(s.Title, width-27))
}

func (t *termWriter) doomsday(rows []findings.Rank, top int) {
	shown := min(top, len(rows))
	t.heading(fmt.Sprintf("DOOMSDAY LIST  top %d of %d principals, by score", shown, len(rows)))
	if shown == 0 {
		t.printf("  No principal can reach a managed device.\n")
		return
	}
	t.printf("  %3s %5s  %-34s %7s %8s  %-9s %-7s  %s\n", "#", "SCORE", "PRINCIPAL", "DEVICES", "PERSONAL", "BRAKE", "2ND KEY", "CAN")
	for i, r := range rows[:shown] {
		brake := fmt.Sprintf("%-9s", r.Brake)
		switch r.Brake {
		case findings.BrakeMAA:
			brake = t.paint(brake, ansiGreen)
		default:
			brake = t.paint(brake, ansiRed)
		}
		key := r.SecondKey
		if key == "" {
			key = "-"
		}
		key = fmt.Sprintf("%-7s", key)
		if r.SecondKey != "" {
			key = t.paint(key, ansiRed)
		}
		t.printf("  %3d %5.1f  %-34s %7d %8d  %s %s  %s\n", i+1, r.Score, clip(r.Principal, 34), r.Devices, r.Personal,
			brake, key, capList(shortCaps(r.Capabilities), 2))
		t.printf("%s", wrap(fmt.Sprintf("top path: %s %d devices via %s", r.Best.Capability, r.Best.Devices, PathText(r.Best, ASCIIArrow)),
			"             ", "               "))
	}
	t.printf("  BRAKE: none = no MAA policy on the top path; forgeable = it can supply its own approval.\n")
	t.printf("  2ND KEY: forge = can create an approver (EXM-F-012); add = can add approvers (EXM-F-010).\n")
}

func (t *termWriter) coverage(rows []findings.CoverageRow) {
	t.heading("FOUR EYES COVERAGE  (Multi Admin Approval access policies)")
	for _, c := range rows {
		status := fmt.Sprintf("%-9s", c.Status)
		var detail string
		switch c.Status {
		case findings.CoverageCovered:
			status = t.paint(status, ansiGreen)
			detail = strings.Join(c.Policies, ", ")
			if len(c.Excluded) > 0 {
				detail += "; excluded: " + strings.Join(c.Excluded, ", ")
			}
		case findings.CoverageUnproven:
			status = t.paint(status, ansiYellow)
			detail = "not documented as covered by " + strings.Join(c.UnprovenBy, ", ")
		default:
			status = t.paint(status, ansiRed)
			detail = "no access policy"
		}
		// Wrap the detail under itself; measure without color codes.
		lead := fmt.Sprintf("  %-26s %-9s %3d %s  ", c.Label, c.Status, c.Holders, plural(c.Holders, "holder ", "holders"))
		painted := fmt.Sprintf("  %-26s %s %3d %s  ", c.Label, status, c.Holders, plural(c.Holders, "holder ", "holders"))
		text := wrap(detail, lead, strings.Repeat(" ", len([]rune(lead))))
		t.printf("%s", painted+strings.TrimPrefix(text, lead))
	}
}

// wrap breaks s into lines of at most width runes, starting with first and
// continuing with rest.
func wrap(s, first, rest string) string {
	var b strings.Builder
	line := first
	empty := true
	for _, word := range strings.Fields(s) {
		if !empty && len([]rune(line))+1+len([]rune(word)) > width {
			b.WriteString(line + "\n")
			line, empty = rest, true
		}
		if !empty {
			line += " "
		}
		line += word
		empty = false
	}
	b.WriteString(line + "\n")
	return b.String()
}

// shortCaps names capabilities briefly for the narrow CAN column.
func shortCaps(caps []string) []string {
	short := map[string]string{"run_platform_script": "script", "run_remediation": "remediate",
		"run_shell_script": "shell", "deploy_app": "app", "change_rbac": "rbac"}
	out := make([]string, len(caps))
	for i, c := range caps {
		if s, ok := short[c]; ok {
			c = s
		}
		out[i] = c
	}
	return out
}

// capListWidth is the widest the joined names may get before the rest are
// counted instead, so a row fits the terminal.
const capListWidth = 20

// capList joins up to n capabilities, fewer when the names are long, and
// counts the rest. The first is always shown.
func capList(caps []string, n int) string {
	k := min(n, len(caps))
	for k > 1 && len(strings.Join(caps[:k], ", ")) > capListWidth {
		k--
	}
	if k == len(caps) {
		return strings.Join(caps, ", ")
	}
	return fmt.Sprintf("%s +%d", strings.Join(caps[:k], ", "), len(caps)-k)
}

// clip shortens s to n runes, ending in "...".
func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-3]) + "..."
}

func short(hash string) string {
	if len(hash) > 12 {
		return hash[:12]
	}
	return hash
}

func trimFloat(f float64) string {
	return strings.TrimSuffix(strings.TrimRight(fmt.Sprintf("%.2f", f), "0"), ".")
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
