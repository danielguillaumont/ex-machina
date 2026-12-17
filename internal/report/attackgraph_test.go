package report

import (
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/findings"
)

func TestAttackGraph(t *testing.T) {
	step := func(from, to string) findings.Step {
		return findings.Step{Kind: "MemberOf", From: from, FromName: from, To: to, ToName: to}
	}
	ranks := []findings.Rank{
		{Principal: "ann", PrincipalID: "ann", Best: findings.Path{Capability: "wipe", Devices: 10, Steps: []findings.Step{step("ann", "g1"), step("g1", "role")}}},
		{Principal: "bob", PrincipalID: "bob", Best: findings.Path{Capability: "wipe", Devices: 30, Steps: []findings.Step{step("bob", "role")}}},
		{Principal: "app", PrincipalID: "app", Best: findings.Path{Capability: "retire", Devices: 5, Steps: []findings.Step{step("app", "perm")}}},
		{Principal: "none", PrincipalID: "none"}, // no path: left out
	}
	g := newAttackGraph(ranks)
	if g == nil {
		t.Fatal("no graph")
	}
	byTitle := map[string]graphNode{}
	for _, n := range g.Nodes {
		byTitle[n.Title] = n
	}
	if len(g.Nodes) != 8 || len(g.Edges) != 6 {
		t.Fatalf("%d nodes, %d edges: %+v", len(g.Nodes), len(g.Edges), g.Nodes)
	}
	// "role" is reached at depth 1 and 2: it sits at the deeper column.
	if byTitle["role"].X <= byTitle["g1"].X {
		t.Errorf("role at x %d, g1 at %d", byTitle["role"].X, byTitle["g1"].X)
	}
	wipe, retire := byTitle["wipe \u00b7 30 devices"], byTitle["retire \u00b7 5 devices"]
	if wipe.Kind != "sink" || wipe.X != retire.X || wipe.X <= byTitle["role"].X {
		t.Errorf("sinks: %+v %+v", wipe, retire)
	}
	if byTitle["ann"].Href != "#p-ann" || byTitle["g1"].Href != "" {
		t.Errorf("links: %q %q", byTitle["ann"].Href, byTitle["g1"].Href)
	}
	if _, ok := byTitle["none"]; ok {
		t.Error("a principal with no path is drawn")
	}
	for i, a := range g.Nodes {
		if a.X+a.W > g.Width || a.Y+a.H > g.Height {
			t.Errorf("%s outside the canvas", a.Title)
		}
		for _, b := range g.Nodes[i+1:] {
			if a.X < b.X+b.W && b.X < a.X+a.W && a.Y < b.Y+b.H && b.Y < a.Y+a.H {
				t.Errorf("%s overlaps %s", a.Title, b.Title)
			}
		}
	}
	if newAttackGraph(nil) != nil {
		t.Error("graph with no ranks")
	}
}

func TestShorten(t *testing.T) {
	if got := shorten("abcdef", 4); got != "abc\u2026" {
		t.Errorf("shorten = %q", got)
	}
	if got := shorten("abc", 4); got != "abc" {
		t.Errorf("shorten = %q", got)
	}
}
