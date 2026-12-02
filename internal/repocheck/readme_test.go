package repocheck

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/catalog"
)

// TestReadmeListsEveryFinding: the README's "What it finds" table has a
// row for every finding in the catalog, linked to its page, with the
// catalog's severity, and no row for a finding that does not exist.
func TestReadmeListsEveryFinding(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(root, "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	readme := string(raw)
	cat, err := catalog.Default()
	if err != nil {
		t.Fatal(err)
	}
	for id, def := range cat.Findings {
		row := fmt.Sprintf("| [%s](docs/findings/%s.md) | %s |", id, id, def.Severity)
		if !strings.Contains(readme, row) {
			t.Errorf("README has no row starting %q", row)
		}
	}
	for _, line := range strings.Split(readme, "\n") {
		if !strings.HasPrefix(line, "| [EXM-") {
			continue
		}
		id := line[len("| [") : len("| [")+len("EXM-R-000")]
		if _, ok := cat.Findings[id]; !ok {
			t.Errorf("README lists %s, which is not in catalogs/findings.yaml", id)
		}
	}
}
