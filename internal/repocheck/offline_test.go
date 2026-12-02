package repocheck

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// goFiles walks the module's Go files, skipping the site, test data and
// hidden directories.
func goFiles(t *testing.T, visit func(path string, src string)) {
	t.Helper()
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			n := d.Name()
			if path != root && (n == "node_modules" || n == "site" || n == "dist" || n == "testdata" || strings.HasPrefix(n, ".")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		visit(path, string(b))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestEveryTestPackageGuardsTheNetwork: each directory with tests has a
// TestMain that calls nonet.Run, so a test that dials fails (hard rule 4).
func TestEveryTestPackageGuardsTheNetwork(t *testing.T) {
	hasTests := map[string]bool{}
	guarded := map[string]bool{}
	goFiles(t, func(path, src string) {
		if !strings.HasSuffix(path, "_test.go") {
			return
		}
		dir := filepath.Dir(path)
		hasTests[dir] = true
		if strings.Contains(src, "func TestMain(") && (strings.Contains(src, "nonet.Run(m)") || strings.Contains(src, "os.Exit(Run(m))")) {
			guarded[dir] = true
		}
	})
	if len(hasTests) < 10 {
		t.Fatalf("found tests in only %d directories; the walk is broken", len(hasTests))
	}
	for dir := range hasTests {
		if !guarded[dir] {
			t.Errorf("%s has tests but no TestMain calling nonet.Run; add testmain_test.go", dir)
		}
	}
}

// TestNonetOnlyInTests: the guard swaps http.DefaultTransport, so no
// program code may import it.
func TestNonetOnlyInTests(t *testing.T) {
	const imp = `"github.com/danielguillaumont/ex-machina/internal/nonet"`
	goFiles(t, func(path, src string) {
		if !strings.HasSuffix(path, "_test.go") && strings.Contains(src, imp) {
			t.Errorf("%s imports internal/nonet; only test files may", path)
		}
	})
}

// TestMacOSOnlyOnReleases: macOS runners cost the most, so they run only
// for releases (a v* tag or a manual release check), never on pull
// requests or branch pushes (decision, 2026-12-02).
func TestMacOSOnlyOnReleases(t *testing.T) {
	for _, f := range actionFiles(t) {
		if filepath.Base(f) == "action.yml" {
			continue
		}
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if !usesMacOS(string(raw)) {
			continue
		}
		var wf struct {
			On map[string]yaml.Node `yaml:"on"`
		}
		if err := yaml.Unmarshal(raw, &wf); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		for event, node := range wf.On {
			switch event {
			case "workflow_dispatch":
			case "push":
				var push struct {
					Tags     []string `yaml:"tags"`
					Branches []string `yaml:"branches"`
				}
				if err := node.Decode(&push); err != nil || len(push.Tags) == 0 || len(push.Branches) > 0 {
					t.Errorf("%s runs macOS on push without being limited to release tags", filepath.Base(f))
				}
			default:
				t.Errorf("%s runs macOS on %q; macOS runs only for releases", filepath.Base(f), event)
			}
		}
	}
}

// usesMacOS reports whether a workflow names a macOS runner outside a comment.
func usesMacOS(src string) bool {
	return slices.ContainsFunc(strings.Split(src, "\n"), func(line string) bool {
		line, _, _ = strings.Cut(line, "#")
		return strings.Contains(strings.ToLower(line), "macos-")
	})
}

func TestUsesMacOS(t *testing.T) {
	if !usesMacOS("    runs-on: macos-latest\n") || !usesMacOS("        os: [ubuntu-latest, macos-15-intel]\n") {
		t.Error("missed a macOS runner")
	}
	if usesMacOS("# Linux, Windows and macOS-latest\nruns-on: ubuntu-latest\n") {
		t.Error("counted a comment")
	}
}
