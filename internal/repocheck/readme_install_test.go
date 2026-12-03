package repocheck

import (
	"strings"
	"testing"
)

// readmeBlock returns the code block after the "<!-- readme-check: kind"
// marker, as scripts/readme_check.py finds it.
func readmeBlock(t *testing.T, readme, kind string) []string {
	t.Helper()
	lines := strings.Split(readme, "\n")
	marker := "<!-- readme-check: " + kind
	var at []int
	for i, l := range lines {
		if strings.HasPrefix(l, marker) {
			at = append(at, i)
		}
	}
	if len(at) != 1 {
		t.Fatalf("README.md: want one %q marker, found %d", marker, len(at))
	}
	i := at[0] + 1
	if i >= len(lines) || !strings.HasPrefix(lines[i], "```") {
		t.Fatalf("README.md: %q is not followed by a code fence", marker)
	}
	for j := i + 1; j < len(lines); j++ {
		if strings.HasPrefix(lines[j], "```") {
			return lines[i+1 : j]
		}
	}
	t.Fatalf("README.md: unterminated block after %q", marker)
	return nil
}

func countPrefix(lines []string, p string) int {
	n := 0
	for _, l := range lines {
		if strings.HasPrefix(l, p) {
			n++
		}
	}
	return n
}

func countSuffix(lines []string, s string) int {
	n := 0
	for _, l := range lines {
		if strings.HasSuffix(strings.TrimRight(l, " "), s) {
			n++
		}
	}
	return n
}

// TestReadmeInstallBlocksKeepTheirAnchors: the readme-check workflow runs
// the README's install blocks on fresh runners. scripts/readme_check.py
// changes only the lines checked here, so a README edit that moves them
// fails in CI on the pull request, not only when the check is run by hand.
func TestReadmeInstallBlocksKeepTheirAnchors(t *testing.T) {
	readme := read(t, "README.md")

	unix := readmeBlock(t, readme, "unix")
	for p, want := range map[string]int{"VERSION=": 1, "OS=": 1, "cosign verify-blob": 1, "tar -xzf": 1, "./exmachina stryker-test --replay": 1} {
		if got := countPrefix(unix, p); got != want {
			t.Errorf("unix block: %d lines start with %q, want %d", got, p, want)
		}
	}
	for _, s := range []string{"# Linux", "# macOS"} {
		if got := countSuffix(unix, s); got != 1 {
			t.Errorf("unix block: %d lines end with %q, want 1", got, s)
		}
	}

	win := readmeBlock(t, readme, "windows")
	for p, want := range map[string]int{"$VERSION = ": 1, "$ARCH = ": 1, "cosign verify-blob": 1, "Expand-Archive": 1, `.\exmachina\exmachina.exe stryker-test --replay`: 1} {
		if got := countPrefix(win, p); got != want {
			t.Errorf("windows block: %d lines start with %q, want %d", got, p, want)
		}
	}
	if countPrefix(win, "if ($want -and $got -ieq $want)") != 1 {
		t.Error("windows block: the checksum comparison line changed; update scripts/readme_check.py")
	}
}
