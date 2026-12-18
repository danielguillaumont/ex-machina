package report

import (
	"bytes"
	"strings"
	"testing"

	"golang.org/x/net/html"

	"github.com/danielguillaumont/ex-machina/internal/findings"
)

func renderHTML(t *testing.T, r *Report) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := Render(&b, r, "html", false); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestHTMLGolden(t *testing.T) {
	for _, name := range fixtureNames(t) {
		t.Run(name, func(t *testing.T) {
			out := renderHTML(t, fixtureReport(t, name))
			checkSelfContained(t, out)
			golden(t, name+".html", out)
		})
	}
}

// checkSelfContained parses the page and checks that it opens offline: no
// element loads anything, every link is an in-page anchor that exists or
// a link to the project's docs or an ATT&CK technique page, and it ends with the read-only footer.
func checkSelfContained(t *testing.T, page []byte) {
	t.Helper()
	doc, err := html.Parse(bytes.NewReader(page))
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	var hrefs []string
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode {
			switch n.Data {
			case "script", "link", "img", "iframe", "object", "embed", "video", "audio", "source", "base":
				t.Errorf("<%s> element: the report must not load or run anything", n.Data)
			}
			for _, a := range n.Attr {
				switch a.Key {
				case "id":
					if ids[a.Val] {
						t.Errorf("duplicate id %q", a.Val)
					}
					ids[a.Val] = true
				case "href":
					hrefs = append(hrefs, a.Val)
				case "src", "srcset", "action", "formaction", "poster", "data":
					t.Errorf("%s=%q on <%s>", a.Key, a.Val, n.Data)
				}
				if strings.HasPrefix(a.Key, "on") {
					t.Errorf("event handler %s on <%s>", a.Key, n.Data)
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	for _, h := range hrefs {
		switch {
		case strings.HasPrefix(h, "#"):
			if !ids[h[1:]] {
				t.Errorf("link to missing anchor %s", h)
			}
		case strings.HasPrefix(h, ToolURL+"/"):
		case strings.HasPrefix(h, "https://attack.mitre.org/techniques/T"):
		default:
			t.Errorf("unexpected link %q", h)
		}
	}
	s := string(page)
	for _, bad := range []string{"@import", "url(", "http://"} {
		if strings.Contains(s, bad) {
			t.Errorf("page contains %q", bad)
		}
	}
	if !strings.Contains(s, ReadOnlyFooter) || !strings.Contains(s, "<!doctype html>") {
		t.Error("no doctype or read-only footer")
	}
}

func TestHTMLSections(t *testing.T) {
	r := fixtureReport(t, "bluebook-forged-key")
	s := string(renderHTML(t, r))
	order := []string{`id="forged"`, `id="doomsday"`, `id="paths"`, `id="coverage"`, `id="personal"`, `id="findings"`}
	last := -1
	for _, id := range order {
		i := strings.Index(s, id)
		if i < 0 || i < last {
			t.Errorf("section %s missing or out of order", id)
		}
		last = i
	}
	for _, want := range []string{r.Snapshot.Hash, MethodologyURL, "hal@forged.bluebook.test", `<span class="warn">unproven</span>`,
		`<span class="bad">BlueBook Autopatch</span>`} {
		if !strings.Contains(s, want) {
			t.Errorf("page has no %q", want)
		}
	}
	// One path card per doomsday row.
	if got := strings.Count(s, `<details id="p-`); got != len(r.Analysis.Doomsday) {
		t.Errorf("%d path cards for %d principals", got, len(r.Analysis.Doomsday))
	}
}

func TestHTMLEscapesTenantData(t *testing.T) {
	evil := `<script>alert(1)</script>`
	r := &Report{Snapshot: Snapshot{Name: evil + ".exm.db", Hash: strings.Repeat("a", 64)},
		Analysis: &findings.Analysis{Threshold: 10, Fleet: findings.Fleet{Devices: 1},
			Findings: []findings.Finding{{ID: "EXM-R-001", Title: "t", Severity: "critical", Principal: evil, PrincipalID: `"x" onclick="y`, Detail: evil,
				Paths: []findings.Path{{Capability: "wipe", Steps: []findings.Step{{Kind: "MemberOf", FromName: evil, ToName: evil}}}}}},
			Doomsday: []findings.Rank{{Principal: evil, PrincipalID: `"x" onclick="y`, Score: 50, Devices: 1, Capabilities: []string{"wipe"},
				Brake: "none", Best: findings.Path{Capability: "wipe", Steps: []findings.Step{{Kind: "MemberOf", FromName: evil, ToName: evil, Via: evil}}}}},
			Warnings: []string{evil}},
	}
	page := renderHTML(t, r)
	if bytes.Contains(page, []byte("<script>")) {
		t.Error("tenant data was not escaped")
	}
	checkSelfContained(t, page)
}

func TestHTMLEmptyAndPartial(t *testing.T) {
	r := &Report{Snapshot: Snapshot{Name: "e.exm.db", Hash: strings.Repeat("0", 64)}, Analysis: &findings.Analysis{
		Collection: []findings.CollectorStatus{{Name: "groups", Status: "failed", Error: "403"}}}}
	page := renderHTML(t, r)
	checkSelfContained(t, page)
	for _, want := range []string{"Partial collection", "No principal can reach a managed device", "No findings.", `id="collection"`} {
		if !bytes.Contains(page, []byte(want)) {
			t.Errorf("no %q", want)
		}
	}
}

func TestAnchor(t *testing.T) {
	if got := anchor(`ab-9"<x>`); got != "p-ab-9__x_" {
		t.Errorf("anchor = %q", got)
	}
}
