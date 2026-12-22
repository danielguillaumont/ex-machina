package detect

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/bluebook"
	"github.com/danielguillaumont/ex-machina/internal/catalog"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

var update = flag.Bool("update", false, "rewrite testdata")

func fixture(t *testing.T, name string) *store.Snapshot {
	t.Helper()
	tn, err := bluebook.Load(filepath.Join("../../fixtures", name))
	if err != nil {
		t.Fatal(err)
	}
	return tn.Snapshot()
}

func rules(t *testing.T, name string) ([]Rule, []string) {
	t.Helper()
	cat, err := catalog.Default()
	if err != nil {
		t.Fatal(err)
	}
	return Rules(fixture(t, name), cat, Options{})
}

// TestSamples: on every fixture, every rule fires on its fire log and stays
// quiet on its quiet log.
func TestSamples(t *testing.T) {
	for _, name := range []string{"bluebook-small", "bluebook-scoped", "bluebook-forged-key", "bluebook-agents", "bluebook-stryker"} {
		rs, _ := rules(t, name)
		if len(rs) == 0 {
			t.Errorf("%s: no rules", name)
		}
		for _, r := range rs {
			fire, quiet := r.Samples()
			if got := r.Match(fire); len(got) == 0 {
				t.Errorf("%s %s: fire log raised no alert", name, r.ID)
			}
			if got := r.Match(quiet); len(got) != 0 {
				t.Errorf("%s %s: quiet log raised %+v", name, r.ID, got)
			}
		}
	}
}

func TestForgedKeyRules(t *testing.T) {
	rs, skipped := rules(t, "bluebook-forged-key")
	byID := map[string]Rule{}
	for _, r := range rs {
		byID[r.ID] = r
	}
	if len(rs) != 8 || len(skipped) != 0 {
		t.Fatalf("got %d rules, skipped %v; want all 8", len(rs), skipped)
	}
	want := map[string][]string{
		"EXM-D-001": {"BlueBook Autopatch", "hal@forged.bluebook.test", "nathan@forged.bluebook.test"},
		"EXM-D-002": {"BlueBook Autopatch"},
		"EXM-D-003": {"App-Approvers", "MAA-Approvers"},
		// hal wipes through Ops-Wipe; Autopatch and nathan through roles.
		"EXM-D-007": {"Ops-Wipe"},
		"EXM-D-008": {"Global Administrator", "Intune Administrator"},
	}
	for id, names := range want {
		got := strings.Join(byID[id].Watching, ", ")
		for _, n := range names {
			if !strings.Contains(got, n) {
				t.Errorf("%s watches %q, want %s in it", id, got, n)
			}
		}
	}
	for _, n := range []string{"ana@forged.bluebook.test", "ben@forged.bluebook.test", "carl@forged.bluebook.test"} {
		if !strings.Contains(strings.Join(byID["EXM-D-004"].Watching, ","), n) {
			t.Errorf("EXM-D-004 does not watch approver %s", n)
		}
	}
}

func TestSkipped(t *testing.T) {
	_, skipped := Rules(&store.Snapshot{}, mustCatalog(t), Options{})
	if len(skipped) != 8 {
		t.Errorf("empty tenant: skipped %v, want all 8", skipped)
	}
}

func mustCatalog(t *testing.T) *catalog.Catalog {
	t.Helper()
	c, err := catalog.Default()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestKQLGolden pins the rendered rules and their test queries for
// bluebook-forged-key.
func TestKQLGolden(t *testing.T) {
	rs, _ := rules(t, "bluebook-forged-key")
	var b strings.Builder
	for _, r := range rs {
		fire, quiet := r.Samples()
		b.WriteString(KQL(r) + "\n// ---- fire\n" + KQLTest(r, fire) + "\n// ---- quiet\n" + KQLTest(r, quiet) + "\n")
	}
	path := filepath.Join("testdata", "bluebook-forged-key.kql")
	if *update {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(want) != b.String() {
		t.Errorf("%s differs; run go test ./internal/detect -update and review the diff", path)
	}
}

func TestQuote(t *testing.T) {
	if got := quote(`a "b" \c`); got != `"a \"b\" \\c"` {
		t.Errorf("quote = %s", got)
	}
}
