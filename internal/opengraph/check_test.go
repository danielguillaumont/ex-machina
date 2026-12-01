package opengraph

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// bloodhoundSchemas compiles the node, edge and metadata schemas BloodHound
// v9.10.1 validates each payload element against (testdata/bloodhound,
// Apache-2.0; see its README).
func bloodhoundSchemas(t *testing.T) map[string]*jsonschema.Schema {
	t.Helper()
	c := jsonschema.NewCompiler()
	out := map[string]*jsonschema.Schema{}
	for _, name := range []string{"node", "edge", "metadata"} {
		f, err := os.Open(filepath.Join("testdata", "bloodhound", name+".json"))
		if err != nil {
			t.Fatal(err)
		}
		doc, err := jsonschema.UnmarshalJSON(f)
		_ = f.Close()
		if err != nil {
			t.Fatal(err)
		}
		url := "https://bloodhound.test/" + name + ".json"
		if err := c.AddResource(url, doc); err != nil {
			t.Fatal(err)
		}
		if out[name], err = c.Compile(url); err != nil {
			t.Fatal(err)
		}
	}
	return out
}

// validate checks raw the way BloodHound's ingest validator does: metadata,
// then each node and edge on its own (docs/research/opengraph.md section 1).
func validate(t *testing.T, schemas map[string]*jsonschema.Schema, raw []byte) {
	t.Helper()
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	top := doc.(map[string]any)
	for k := range top {
		if k != "metadata" && k != "graph" {
			t.Errorf("unexpected top-level key %q", k)
		}
	}
	if m, ok := top["metadata"]; ok {
		if err := schemas["metadata"].Validate(m); err != nil {
			t.Errorf("metadata: %v", err)
		}
	}
	graph := top["graph"].(map[string]any)
	for _, part := range []string{"nodes", "edges"} {
		items, ok := graph[part].([]any)
		if !ok {
			t.Fatalf("graph.%s is missing or not an array", part)
		}
		for i, item := range items {
			if err := schemas[strings.TrimSuffix(part, "s")].Validate(item); err != nil {
				t.Errorf("%s[%d]: %v", part, i, err)
			}
		}
	}
}

func encode(t *testing.T, p *Payload) []byte {
	t.Helper()
	raw, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(raw, '\n')
}

// checkedPayload is a small payload that Check accepts.
func checkedPayload() *Payload {
	return &Payload{Metadata: &Metadata{SourceKind: SourceKind}, Graph: Graph{
		Nodes: []Node{
			{ID: "EXM.A", Kinds: []string{"EXM_User"}, Properties: map[string]any{"name": "A"}},
			{ID: "EXM.B", Kinds: []string{"EXM_Group", "EXM_ApproverGroup"}, Properties: map[string]any{}},
		},
		Edges: []Edge{{Kind: "EXM_MemberOf", Start: Endpoint{"id", "EXM.A"}, End: Endpoint{"id", "EXM.B"}, Properties: map[string]any{}}},
	}}
}

// TestCheckedPayloadValidates: what Check accepts, BloodHound's schemas
// accept too.
func TestCheckedPayloadValidates(t *testing.T) {
	validate(t, bloodhoundSchemas(t), encode(t, checkedPayload()))
}

func TestCheckRejects(t *testing.T) {
	good := checkedPayload
	if err := Check(good(), true); err != nil {
		t.Fatalf("good payload: %v", err)
	}
	cases := map[string]func(p *Payload){
		"colon in ID":       func(p *Payload) { p.Graph.Nodes[0].ID = "EXM.A:1" },
		"lowercase ID":      func(p *Payload) { p.Graph.Nodes[0].ID = "EXM.a" },
		"no kinds":          func(p *Payload) { p.Graph.Nodes[0].Kinds = nil },
		"too many kinds":    func(p *Payload) { p.Graph.Nodes[1].Kinds = append(p.Graph.Nodes[1].Kinds, "EXM_Other") },
		"tag kind":          func(p *Payload) { p.Graph.Nodes[0].Kinds = []string{"Tag_User"} },
		"objectid":          func(p *Payload) { p.Graph.Nodes[0].Properties["objectid"] = "x" },
		"null property":     func(p *Payload) { p.Graph.Nodes[0].Properties["x"] = nil },
		"nested property":   func(p *Payload) { p.Graph.Nodes[0].Properties["x"] = map[string]any{} },
		"uppercase key":     func(p *Payload) { p.Graph.Nodes[0].Properties["Name"] = "x" },
		"edge kind":         func(p *Payload) { p.Graph.Edges[0].Kind = "EXM-MemberOf" },
		"tag edge":          func(p *Payload) { p.Graph.Edges[0].Kind = "tag_MemberOf" },
		"dangling edge":     func(p *Payload) { p.Graph.Edges[0].End.Value = "EXM.C" },
		"match by name":     func(p *Payload) { p.Graph.Edges[0].Start.MatchBy = "name" },
		"null properties":   func(p *Payload) { p.Graph.Edges[0].Properties = nil },
		"duplicate node":    func(p *Payload) { p.Graph.Nodes[1].ID = "EXM.A" },
		"missing edges":     func(p *Payload) { p.Graph.Edges = nil },
		"empty source kind": func(p *Payload) { p.Metadata.SourceKind = "" },
	}
	for name, breakIt := range cases {
		p := good()
		breakIt(p)
		if Check(p, true) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestSchemasReject proves the vendored schemas are wired in: they reject
// what BloodHound rejects.
func TestSchemasReject(t *testing.T) {
	s := bloodhoundSchemas(t)
	bad := map[string]any{
		"node":     map[string]any{"id": "x", "kinds": []any{"A", "B", "C", "D"}},
		"edge":     map[string]any{"kind": "has-dash", "start": map[string]any{"value": "a"}, "end": map[string]any{"value": "b"}},
		"metadata": map[string]any{"source_kind": "X", "extra": true},
	}
	for name, v := range bad {
		if s[name].Validate(v) == nil {
			t.Errorf("%s schema accepted %v", name, v)
		}
	}
	if s["node"].Validate(map[string]any{"id": "x", "kinds": []any{"A"}, "properties": map[string]any{"objectid": "x"}}) == nil {
		t.Error("node schema accepted objectid")
	}
}
