package opengraph

import (
	"encoding/json"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/bluebook"
)

const (
	guideFile = "../../docs/bloodhound.md"
	iconsFile = "../../docs/bloodhound-icons.json"
)

// iconSet is the body of BloodHound's POST /api/v2/custom-nodes
// (docs/bloodhound.md, Icons; checked live in the V-027 lab).
type iconSet struct {
	CustomTypes map[string]struct {
		Icon struct {
			Type  string `json:"type"`
			Name  string `json:"name"`
			Color string `json:"color"`
		} `json:"icon"`
	} `json:"custom_types"`
}

// guideNodeKinds returns the EXM_ kinds named in the first column of the
// guide's node kinds table, including second kinds in the "What" column
// such as EXM_ApproverGroup.
func guideNodeKinds(t *testing.T) map[string]bool {
	t.Helper()
	raw, err := os.ReadFile(guideFile)
	if err != nil {
		t.Fatal(err)
	}
	doc := strings.ReplaceAll(string(raw), "\r\n", "\n")
	start := strings.Index(doc, "## Node kinds\n")
	end := strings.Index(doc, "## Edge kinds\n")
	if start < 0 || end < start {
		t.Fatal("docs/bloodhound.md has no Node kinds section before Edge kinds")
	}
	kind := regexp.MustCompile("`(EXM_[A-Za-z]+)`")
	second := regexp.MustCompile("second kind `(EXM_[A-Za-z]+)`")
	kinds := map[string]bool{}
	for _, line := range strings.Split(doc[start:end], "\n") {
		cells := strings.Split(line, "|")
		if len(cells) < 3 {
			continue
		}
		for _, m := range kind.FindAllStringSubmatch(cells[1], -1) {
			kinds[m[1]] = true
		}
		for _, m := range second.FindAllStringSubmatch(cells[2], -1) {
			kinds[m[1]] = true
		}
	}
	return kinds
}

// TestIconsCoverEveryNodeKind keeps docs/bloodhound-icons.json in step with
// the node kinds the guide documents and the kinds the exporter writes.
func TestIconsCoverEveryNodeKind(t *testing.T) {
	raw, err := os.ReadFile(iconsFile)
	if err != nil {
		t.Fatal(err)
	}
	var icons iconSet
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&icons); err != nil {
		t.Fatalf("%s: %v", iconsFile, err)
	}
	color := regexp.MustCompile(`^#([0-9A-Fa-f]{3}|[0-9A-Fa-f]{6})$`)
	for kind, c := range icons.CustomTypes {
		if c.Icon.Type != "font-awesome" || c.Icon.Name == "" || strings.HasPrefix(c.Icon.Name, "fa-") {
			t.Errorf("%s: icon %+v: want type font-awesome and a name without the fa- prefix", kind, c.Icon)
		}
		if c.Icon.Color != "" && !color.MatchString(c.Icon.Color) {
			t.Errorf("%s: color %q is not #RGB or #RRGGBB", kind, c.Icon.Color)
		}
	}

	documented := guideNodeKinds(t)
	exported := map[string]bool{}
	dirs, err := bluebook.Dirs(fixturesRoot)
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range dirs {
		for _, n := range exportFixture(t, dir).Graph.Graph.Nodes {
			for _, k := range n.Kinds {
				exported[k] = true
			}
		}
	}
	for _, set := range []struct {
		name  string
		kinds map[string]bool
	}{{"documented in docs/bloodhound.md", documented}, {"exported by a BlueBook fixture", exported}} {
		for _, k := range sorted(set.kinds) {
			if _, ok := icons.CustomTypes[k]; !ok {
				t.Errorf("%s is %s but has no icon in %s", k, set.name, iconsFile)
			}
		}
	}
	for k := range icons.CustomTypes {
		if !documented[k] {
			t.Errorf("%s has an icon but is not in the node kinds table of %s", k, guideFile)
		}
	}
}

func sorted(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
