package findings

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestFindingDocs checks that every cataloged finding has a page in
// docs/findings whose heading is "<ID>: <title>" with the catalog title,
// with the sections CLAUDE.md requires, and a row in the index.
func TestFindingDocs(t *testing.T) {
	dir := filepath.Join("..", "..", "docs", "findings")
	index, err := os.ReadFile(filepath.Join(dir, "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	sections := []string{"## What it is", "## Why it matters", "## How it is derived", "## How to fix it", "## References", "| Status |"}
	for id, def := range mustCatalog(t).Findings {
		raw, err := os.ReadFile(filepath.Join(dir, id+".md"))
		if err != nil {
			t.Errorf("%s: %v", id, err)
			continue
		}
		page := string(raw)
		if want := "# " + id + ": " + def.Title + "\n"; !strings.HasPrefix(page, want) {
			t.Errorf("%s.md must start with %q", id, want)
		}
		for _, s := range sections {
			if !strings.Contains(page, s) {
				t.Errorf("%s.md has no %q", id, s)
			}
		}
		if !strings.Contains(page, "| Severity | "+def.Severity+" |") {
			t.Errorf("%s.md severity differs from the catalog (%s)", id, def.Severity)
		}
		if strings.HasPrefix(id, "EXM-F-") && !strings.Contains(page, "| Status | modelled |") {
			t.Errorf("%s.md must have status modelled (CLAUDE.md rule 7)", id)
		}
		// "not proven" and "unproven" describe a gap (EXM-F-007's title);
		// any other "proven" is a claim Session 1 must not make.
		lower := strings.ToLower(page)
		for _, ok := range []string{"not proven", "unproven"} {
			lower = strings.ReplaceAll(lower, ok, "")
		}
		if strings.Contains(lower, "proven") {
			t.Errorf("%s.md says proven; Session 1 findings are derived or modelled (CLAUDE.md rule 7)", id)
		}
		if row := "| [" + id + "](" + id + ".md) | " + def.Severity + " | " + def.Title + " |"; !strings.Contains(string(index), row) {
			t.Errorf("README.md has no row %q", row)
		}
	}
}
