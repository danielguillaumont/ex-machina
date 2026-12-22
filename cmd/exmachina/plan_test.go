package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/plan"
)

func TestPlanCommand(t *testing.T) {
	out := t.TempDir()
	snap := filepath.Join(out, "s.exm.db")
	if code, _, stderr := runCLI(t, "collect", "--replay", smallFixture, "--out", snap); code != exitOK {
		t.Fatalf("collect: exit %d: %s", code, stderr)
	}
	before, err := os.ReadFile(snap)
	if err != nil {
		t.Fatal(err)
	}

	code, stdout, stderr := runCLI(t, "plan", snap)
	if code != exitOK {
		t.Fatalf("plan: exit %d: %s", code, stderr)
	}
	for _, want := range []string{"FIX PLAN", "1. Add a Multi Admin Approval access policy", "nothing was changed", readOnlyFooter} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout has no %q:\n%s", want, stdout)
		}
	}

	code, stdout, stderr = runCLI(t, "plan", snap, "--format", "json")
	if code != exitOK {
		t.Fatalf("plan json: exit %d: %s", code, stderr)
	}
	var p plan.Plan
	if err := json.Unmarshal([]byte(stdout), &p); err != nil || !p.Done || len(p.Steps) == 0 {
		t.Fatalf("json plan %+v, err %v", p, err)
	}

	code, stdout, stderr = runCLI(t, "plan", snap, "--format", "html")
	if code != exitOK || !strings.HasPrefix(stdout, "<!DOCTYPE html>") || !strings.Contains(stdout, "Fix it live") || strings.Contains(stdout, "<script") {
		t.Fatalf("plan html: exit %d, stderr %s, page starts %.80q", code, stderr, stdout)
	}

	// What-if with the plan's first change gives the plan's first numbers.
	changes := filepath.Join(out, "changes.yaml")
	c := p.Steps[0].Change
	body := "changes:\n  - {kind: " + c.Kind + ", id: " + c.ID + ", approver_group_id: " + c.ApproverGroupID + "}\n"
	if err := os.WriteFile(changes, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr = runCLI(t, "plan", snap, "--changes", changes, "--format", "json")
	if code != exitOK {
		t.Fatalf("what-if: exit %d: %s", code, stderr)
	}
	var w plan.Plan
	if err := json.Unmarshal([]byte(stdout), &w); err != nil || len(w.Steps) != 1 || w.Steps[0].After != p.Steps[0].After {
		t.Fatalf("what-if %+v, want first step %+v (err %v)", w, p.Steps[0], err)
	}

	after, err := os.ReadFile(snap)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Error("plan changed the snapshot file")
	}
}

func TestPlanCommandErrors(t *testing.T) {
	out := t.TempDir()
	snap := filepath.Join(out, "s.exm.db")
	if code, _, stderr := runCLI(t, "collect", "--replay", smallFixture, "--out", snap); code != exitOK {
		t.Fatalf("collect: exit %d: %s", code, stderr)
	}
	bad := filepath.Join(out, "bad.yaml")
	for name, body := range map[string]string{
		"unknown record": "changes:\n  - {kind: remove_app_permission, id: nope}\n",
		"unknown field":  "changes:\n  - {kind: remove_app_permission, idd: nope}\n",
		"empty":          "changes: []\n",
	} {
		if err := os.WriteFile(bad, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if code, _, _ := runCLI(t, "plan", snap, "--changes", bad); code != exitUsage {
			t.Errorf("%s: exit %d, want %d", name, code, exitUsage)
		}
	}
	if code, _, _ := runCLI(t, "plan", snap, "--format", "xml"); code != exitUsage {
		t.Errorf("--format xml: exit %d", code)
	}
}
