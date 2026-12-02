package findings

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/bluebook"
)

var update = flag.Bool("update", false, "rewrite docs/findings-wording.md")

const wordingFile = "../../docs/findings-wording.md"

// maxExamples is how many example details the wording file shows per ID.
const maxExamples = 3

// variants are detail forms that must each have an example, beyond the
// first maxExamples, so every wording the owner approved is reviewable.
var variants = map[string][]string{
	"EXM-R-001": {"Excluded from approval:"},
	"EXM-R-007": {
		"is a Microsoft Entra agent user", "is declared as an agent in agents.yaml",
		"lists it as an exclusion.", "This is covered by MAA policy", "No Multi Admin Approval policy covers",
	},
}

// TestFindingsWording keeps docs/findings-wording.md, the review copy of
// every finding's title, severity and details, in step with the catalog
// and the code. Regenerate with:
//
//	go test ./internal/findings -run TestFindingsWording -update
func TestFindingsWording(t *testing.T) {
	got := wording(t)
	if *update {
		if err := os.WriteFile(wordingFile, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(wordingFile)
	if err != nil {
		t.Fatal(err)
	}
	if strings.ReplaceAll(string(want), "\r\n", "\n") != got {
		t.Error("docs/findings-wording.md is out of date; run: go test ./internal/findings -run TestFindingsWording -update")
	}
}

func wording(t *testing.T) string {
	t.Helper()
	cat := mustCatalog(t)
	dirs, err := bluebook.Dirs(fixturesRoot)
	if err != nil {
		t.Fatal(err)
	}
	// Examples per ID: the first finding of each fixture, then more from
	// the same fixtures, up to maxExamples, without repeating a detail.
	type example struct{ fixture, detail string }
	byID := map[string][][]example{}
	for _, dir := range dirs {
		key, err := bluebook.LoadAnswerKey(filepath.Join(dir, bluebook.AnswerKeyFile))
		if err != nil {
			t.Fatal(err)
		}
		a := Analyze(fixtureSnapshot(t, dir), cat, Options{Threshold: key.Threshold})
		per := map[string][]example{}
		for _, f := range a.Findings {
			per[f.ID] = append(per[f.ID], example{filepath.Base(dir), f.Detail})
		}
		for id, ex := range per {
			byID[id] = append(byID[id], ex)
		}
	}
	pick := func(id string) []example {
		var out []example
		seen := map[string]bool{}
		for round := 0; len(out) < maxExamples; round++ {
			added := false
			for _, ex := range byID[id] {
				if round < len(ex) && len(out) < maxExamples {
					added = true
					if !seen[ex[round].detail] {
						seen[ex[round].detail] = true
						out = append(out, ex[round])
					}
				}
			}
			if !added {
				break
			}
		}
		for _, marker := range variants[id] {
			has := func(ex example) bool { return strings.Contains(ex.detail, marker) }
			if slices.ContainsFunc(out, has) {
				continue
			}
			found := false
			for _, exs := range byID[id] {
				if i := slices.IndexFunc(exs, has); i >= 0 {
					out, found = append(out, exs[i]), true
					break
				}
			}
			if !found {
				t.Errorf("%s: no fixture raises the %q wording", id, marker)
			}
		}
		return out
	}

	var ids []string
	for id := range cat.Findings {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool {
		// Reach first, then Four Eyes, each by number.
		if ids[i][4] != ids[j][4] {
			return ids[i][4] == 'R'
		}
		return ids[i] < ids[j]
	})

	var b strings.Builder
	b.WriteString(`# Findings wording

Every finding's title, severity and details, for review. This file is
generated from ` + "`catalogs/findings.yaml`" + ` and from running the analysis on
the BlueBook fixtures, so the details are exactly what Ex Machina prints.
Do not edit it by hand. Change the catalog or ` + "`internal/findings`" + `, then run:

` + "```sh\ngo test ./internal/findings -run TestFindingsWording -update\n```" + `

CI fails when this file is out of date. Each finding shows up to
` + fmt.Sprint(maxExamples) + ` example details from different fixtures, plus one example of
each special wording, such as the excluded-app form of EXM-R-001 and the
agent-user form of EXM-R-007.
Tenant-wide findings have no principal.
`)
	section := ""
	for _, id := range ids {
		def := cat.Findings[id]
		if s := id[:5]; s != section {
			section = s
			if s == "EXM-R" {
				b.WriteString("\n## Reach\n")
			} else {
				b.WriteString("\n## Four Eyes\n")
			}
		}
		fmt.Fprintf(&b, "\n### %s\n\n", id)
		fmt.Fprintf(&b, "- **Title:** %s\n", def.Title)
		fmt.Fprintf(&b, "- **Severity:** %s\n", def.Severity)
		if def.Experimental {
			b.WriteString("- **Experimental:** yes\n")
		}
		exs := pick(id)
		if len(exs) == 0 {
			b.WriteString("- **Details:** not raised by any fixture yet.\n")
			continue
		}
		b.WriteString("- **Details:**\n")
		for _, ex := range exs {
			fmt.Fprintf(&b, "  - (%s) %s\n", ex.fixture, ex.detail)
		}
	}
	return b.String()
}
