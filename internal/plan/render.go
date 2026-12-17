package plan

import (
	"fmt"
	"io"
	"strings"

	"github.com/danielguillaumont/ex-machina/internal/report"
)

// Text writes the plan for a terminal.
func (p *Plan) Text(w io.Writer) error {
	b := &strings.Builder{}
	fmt.Fprintf(b, "FIX PLAN  %d devices, threshold %.0f%%\n\n", p.Fleet, p.Threshold)
	fmt.Fprintf(b, "  before   %s\n", p.Before)
	for i, s := range p.Steps {
		fmt.Fprintf(b, "\n  %d. %s\n", i+1, report.TerminalSafe(s.Change.Summary))
		fmt.Fprintf(b, "     after  %s\n", s.After)
		fmt.Fprintf(b, "     resolves %d findings", len(s.Resolved))
		if len(s.Added) > 0 {
			fmt.Fprintf(b, ", adds %d: %s", len(s.Added), report.TerminalSafe(strings.Join(s.Added, "; ")))
		}
		b.WriteString("\n")
	}
	b.WriteString("\n")
	b.WriteString(p.verdict())
	b.WriteString("\n")
	_, err := io.WriteString(w, b.String())
	return err
}

// Markdown writes the plan as a Markdown section.
func (p *Plan) Markdown(w io.Writer) error {
	b := &strings.Builder{}
	b.WriteString("# Fix plan\n\n")
	fmt.Fprintf(b, "%d devices, threshold %.0f%%. Each step was proved by re-running the full analysis with it and every step above it applied.\n\n", p.Fleet, p.Threshold)
	b.WriteString("| Step | Change | Unprotected reach (devices, summed over EXM-R-001) | Worst identity (devices) | Critical | High | Findings resolved |\n")
	b.WriteString("|---|---|---|---|---|---|---|\n")
	fmt.Fprintf(b, "| before | | %d | %d | %d | %d | |\n", p.Before.Unprotected, p.Before.Worst, p.Before.Critical, p.Before.High)
	for i, s := range p.Steps {
		fmt.Fprintf(b, "| %d | %s | %d | %d | %d | %d | %d |\n", i+1, mdCell(s.Change.Summary), s.After.Unprotected, s.After.Worst, s.After.Critical, s.After.High, len(s.Resolved))
	}
	b.WriteString("\n")
	b.WriteString(p.verdict())
	b.WriteString("\n")
	_, err := io.WriteString(w, b.String())
	return err
}

func (p *Plan) verdict() string {
	switch {
	case len(p.Steps) == 0 && p.Before.Unprotected == 0:
		return "No identity can wipe, retire or delete devices without Multi Admin Approval. Nothing to plan."
	case p.Done:
		return fmt.Sprintf("After %d changes, no identity can wipe, retire or delete devices without Multi Admin Approval. These are proposals: nothing was changed.", len(p.Steps))
	default:
		return "The plan stops with unprotected reach left: no single remaining change reduces it. These are proposals: nothing was changed."
	}
}

// String formats metrics on one line.
func (m Metrics) String() string {
	return fmt.Sprintf("unprotected reach %d (devices summed over EXM-R-001; worst identity %d), %d critical, %d high, %d findings",
		m.Unprotected, m.Worst, m.Critical, m.High, m.Findings)
}

func mdCell(s string) string {
	return strings.NewReplacer("|", "\\|", "\n", " ").Replace(s)
}
