package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/danielguillaumont/ex-machina/internal/findings"
)

// Markdown writes the full report as GitHub-flavored Markdown: the
// forged-key findings, the whole doomsday list, the coverage matrix, every
// finding grouped by ID, the collection status and the read-only footer.
func Markdown(w io.Writer, r *Report) error {
	t := &termWriter{w: w}
	a := r.Analysis

	t.printf("# Ex Machina report\n\n")
	t.printf("> When your defense turns on you.\n\n")
	t.printf("| | |\n|---|---|\n")
	t.printf("| Snapshot | `%s` |\n", mdCell(r.Snapshot.Name))
	t.printf("| Content hash | `%s` |\n", r.Snapshot.Hash)
	if r.Snapshot.CollectedAt != "" {
		t.printf("| Collected | %s |\n", r.Snapshot.CollectedAt)
	}
	if v := r.Snapshot.APIVersionSummary(); v != "" {
		t.printf("| Graph API versions | %s |\n", mdCell(v))
	}
	t.printf("| Fleet | %d devices, %d personal |\n", a.Fleet.Devices, a.Fleet.Personal)
	t.printf("| EXM-R-001 threshold | %s%% of the fleet |\n", trimFloat(a.Threshold))
	t.printf("| Tool | exmachina %s |\n", mdCell(a.ToolVersion))
	counts := make([]string, 0, 4)
	for _, s := range a.BySeverity() {
		counts = append(counts, fmt.Sprintf("%s %d", s.Severity, s.Count))
	}
	t.printf("| Findings | %d (%s) |\n\n", len(a.Findings), strings.Join(counts, ", "))
	if r.Partial() {
		t.printf("> **Partial collection.** Some data is missing, so findings may be incomplete. See [Collection](#collection).\n\n")
	}

	var forged []findings.Finding
	for _, f := range r.Findings() {
		if f.ID == findings.FourEyesForgedKey {
			forged = append(forged, f)
		}
	}
	if len(forged) > 0 {
		t.printf("## The second key can be forged\n\n")
		for _, f := range forged {
			t.printf("- **%s** ([%s](%s)): %s\n", mdText(f.Principal), f.ID, FindingDocURL(f.ID), mdText(f.Detail))
		}
		t.printf("\n")
	}

	t.printf("## Doomsday list\n\n")
	if len(a.Doomsday) == 0 {
		t.printf("No principal can reach a managed device.\n\n")
	} else {
		t.printf("Every principal that can reach a managed device, by its highest path score. " +
			"Brake is the top path's MAA protection; 2nd key says whether it can forge (`forge`) or add (`add`) an approver.\n\n")
		t.printf("| # | Score | Principal | Devices | Personal | Brake | 2nd key | Capabilities | Top path |\n")
		t.printf("|---:|---:|---|---:|---:|---|---|---|---|\n")
		for i, row := range a.Doomsday {
			key := row.SecondKey
			if key == "" {
				key = "-"
			}
			t.printf("| %d | %.1f | %s | %d | %d | %s | %s | %s | %s: %s |\n", i+1, row.Score, mdCell(row.Principal),
				row.Devices, row.Personal, row.Brake, key, mdCell(strings.Join(row.Capabilities, ", ")),
				row.Best.Capability, mdCell(PathText(row.Best, mdArrow)))
		}
		t.printf("\n")
	}

	t.printf("## Four Eyes coverage\n\n")
	t.printf("Multi Admin Approval access policies per capability. `unproven` gets no protection credit (EXM-F-007).\n\n")
	t.printf("| Capability | Status | Holders | Policies | Not documented | Excluded apps |\n|---|---|---:|---|---|---|\n")
	for _, c := range a.Coverage {
		t.printf("| %s | %s | %d | %s | %s | %s |\n", mdCell(c.Label), c.Status, c.Holders, mdList(c.Policies),
			mdList(c.UnprovenBy), mdList(c.Excluded))
	}
	t.printf("\n")

	if h := a.Approvals; h != nil {
		t.printf("## Approval history\n\n")
		t.printf("%d Multi Admin Approval requests from %s to %s: %d approved, %d rejected, %d waiting, %d canceled or expired.\n\n",
			h.Requests, strings.SplitN(h.From, "T", 2)[0], strings.SplitN(h.To, "T", 2)[0], h.Approved, h.Rejected, h.Open, h.Other)
		t.printf("| Approver | Approved | Rejected | Share | Median time to decide | Boilerplate |\n|---|---:|---:|---:|---:|---:|\n")
		for _, s := range h.Approvers {
			t.printf("| %s | %d | %d | %.0f%% | %s | %d |\n", mdCell(s.Approver), s.Approved, s.Rejected, 100*s.Share, WaitText(s.MedianSeconds), s.Boilerplate)
		}
		t.printf("\n")
	}

	t.printf("## Findings\n\n")
	if len(a.Findings) == 0 {
		t.printf("No findings.\n\n")
	}
	fs := r.Findings()
	for _, s := range r.ByID() {
		t.printf("### %s: %s\n\n", s.ID, mdText(s.Title))
		t.printf("Severity **%s**, %d %s. [What it is and how to fix it](%s).\n\n", s.Severity, s.Count,
			plural(s.Count, "finding", "findings"), FindingDocURL(s.ID))
		for _, f := range fs {
			if f.ID != s.ID {
				continue
			}
			t.printf("- %s\n", mdText(f.Detail))
			if len(f.Paths) > 0 {
				t.printf("  - Path: %s\n", mdText(PathText(f.Paths[0], mdArrow)))
				if n := len(f.Paths) - 1; n > 0 {
					t.printf("  - %d more %s in the JSON report.\n", n, plural(n, "path", "paths"))
				}
			}
		}
		t.printf("\n")
	}

	if len(r.Accepted) > 0 {
		t.printf("## Accepted risks\n\nThese findings are not counted above. Each entry expires and is then reported again.\n\n")
		t.printf("| Finding | Principal | Reason | Owner | Expires |\n|---|---|---|---|---|\n")
		for _, x := range r.Accepted {
			t.printf("| %s | %s | %s | %s | %s |\n", x.Finding.ID, mdCell(x.Finding.Principal), mdCell(x.Acceptance.Reason),
				mdCell(x.Acceptance.Owner), mdCell(x.Acceptance.Expires))
		}
		t.printf("\n")
	}
	if len(a.Collection) > 0 {
		t.printf("## Collection\n\n| Collector | Status | Error |\n|---|---|---|\n")
		for _, c := range a.Collection {
			t.printf("| %s | %s | %s |\n", mdCell(c.Name), c.Status, mdCell(c.Error))
		}
		t.printf("\n")
	}
	if len(a.Warnings) > 0 {
		t.printf("## Warnings\n\n")
		for _, w := range a.Warnings {
			t.printf("- %s\n", mdText(w))
		}
		t.printf("\n")
	}
	t.printf("---\n\n[Methodology](%s). %s\n", MethodologyURL, ReadOnlyFooter)
	return t.err
}

// mdArrow renders a path step for Markdown.
func mdArrow(label string) string { return " → " + label + " → " }

// mdText makes s safe as Markdown inline text: no line breaks, and no
// characters that start HTML or links.
func mdText(s string) string {
	s = strings.Join(strings.Fields(TerminalSafe(s)), " ")
	// Underscores inside words do not start emphasis in GitHub-flavored
	// Markdown, and titles use code spans, so only HTML and link
	// characters are escaped. The backslash is escaped too: otherwise `\<`
	// would become `\\<`, an escaped backslash followed by a live "<".
	return strings.NewReplacer(`\`, `\\`, "<", `\<`, ">", `\>`, "[", `\[`, "]", `\]`).Replace(s)
}

// mdCell is mdText for a table cell: pipes are escaped too.
func mdCell(s string) string { return strings.ReplaceAll(mdText(s), "|", `\|`) }

func mdList(s []string) string {
	if len(s) == 0 {
		return "-"
	}
	return mdCell(strings.Join(s, ", "))
}
