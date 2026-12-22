package plan

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the golden files in testdata")

// The fix page is self-contained and script-free, has one state per step
// plus the starting state, and only the starting state is selected.
func TestHTML(t *testing.T) {
	p, err := Make(fixture(t, "bluebook-forged-key"), defaultCatalog(t), Options{Threshold: 10})
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := p.HTML(&b, "test"); err != nil {
		t.Fatal(err)
	}
	page := b.String()
	for _, bad := range []string{"<script", "http://", "https://", "@import", "url("} {
		if strings.Contains(page, bad) {
			t.Errorf("page contains %q", bad)
		}
	}
	states := len(regexp.MustCompile(`class="state state-\d+"`).FindAllString(page, -1))
	radios := len(regexp.MustCompile(`<input type="radio"`).FindAllString(page, -1))
	if states != len(p.Steps)+1 || radios != states || strings.Count(page, " checked>") != 1 {
		t.Errorf("states %d, radios %d, checked %d; want %d, %d, 1", states, radios, strings.Count(page, " checked>"), len(p.Steps)+1, len(p.Steps)+1)
	}
	if !strings.Contains(page, `id="step-0" value="0" checked>`) {
		t.Error("the starting state is not the one selected")
	}
	golden := filepath.Join("testdata", "bluebook-forged-key.plan.html")
	if *update {
		if err := os.MkdirAll("testdata", 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(golden, b.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("%v (run go test ./internal/plan -run TestHTML -update)", err)
	}
	if !bytes.Equal(want, b.Bytes()) {
		t.Errorf("%s differs; run go test ./internal/plan -run TestHTML -update and review the diff", golden)
	}
}

func TestShare(t *testing.T) {
	for _, tt := range []struct{ n, of, want int }{{0, 0, 0}, {5, 0, 100}, {300, 540, 56}, {0, 540, 0}, {540, 540, 100}} {
		if got := share(tt.n, tt.of); got != tt.want {
			t.Errorf("share(%d, %d) = %d, want %d", tt.n, tt.of, got, tt.want)
		}
	}
}
