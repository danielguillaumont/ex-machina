package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/opengraph"
	"github.com/danielguillaumont/ex-machina/internal/report"
)

func TestExportOpenGraph(t *testing.T) {
	path, _ := collected(t)
	dir := t.TempDir()
	out := filepath.Join(dir, "tenant.json")
	code, stdout, stderr := runCLI(t, "export", "opengraph", path, "--out", out)
	if code != exitOK {
		t.Fatalf("export: exit %d: %s", code, stderr)
	}
	links := filepath.Join(dir, "tenant.az-links.json")
	for _, p := range []string{out, links} {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		var payload opengraph.Payload
		if err := json.Unmarshal(raw, &payload); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		if len(payload.Graph.Edges) == 0 {
			t.Errorf("%s has no edges", p)
		}
		if !strings.Contains(stdout, "wrote "+p) {
			t.Errorf("stdout does not name %s:\n%s", p, stdout)
		}
		if (p == out) != (payload.Metadata != nil && payload.Metadata.SourceKind == opengraph.SourceKind) {
			t.Errorf("%s: metadata %+v; only the graph payload has a source kind", p, payload.Metadata)
		}
	}
}

func TestExportNoLinksAndRefusals(t *testing.T) {
	path, _ := collected(t)
	dir := t.TempDir()
	out := filepath.Join(dir, "g.json")
	if code, _, stderr := runCLI(t, "export", "opengraph", path, "--out", out, "--no-az-links"); code != exitOK {
		t.Fatalf("export: %s", stderr)
	}
	if _, err := os.Stat(filepath.Join(dir, "g.az-links.json")); !os.IsNotExist(err) {
		t.Errorf("links written with --no-az-links: %v", err)
	}
	for _, args := range [][]string{
		{"--out", filepath.Join(dir, "x.exm.db")},
		{"--out", out, "--az-links", out},
	} {
		if code, _, _ := runCLI(t, append([]string{"export", "opengraph", path}, args...)...); code != exitUsage {
			t.Errorf("%v: exit %d, want %d", args, code, exitUsage)
		}
	}
}

func TestExportAttackNavigator(t *testing.T) {
	path, _ := collected(t)
	out := filepath.Join(t.TempDir(), "layer.json")
	code, stdout, stderr := runCLI(t, "export", "attack-navigator", path, "--out", out)
	if code != exitOK {
		t.Fatalf("export: exit %d: %s", code, stderr)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var l report.NavigatorLayer
	if err := json.Unmarshal(raw, &l); err != nil {
		t.Fatal(err)
	}
	if err := report.CheckNavigatorLayer(&l); err != nil || len(l.Techniques) == 0 {
		t.Errorf("layer: %v, %d techniques", err, len(l.Techniques))
	}
	if !strings.Contains(stdout, "wrote "+out) {
		t.Errorf("stdout: %s", stdout)
	}
	if code, _, _ := runCLI(t, "export", "attack-navigator", path, "--out", filepath.Join(t.TempDir(), "x.exm.db")); code != exitUsage {
		t.Errorf("snapshot path as --out: exit %d, want %d", code, exitUsage)
	}
}
