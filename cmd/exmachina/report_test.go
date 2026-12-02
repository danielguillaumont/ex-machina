package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/store"
)

const (
	forgedFixture = "../../fixtures/bluebook-forged-key"
	agentsFixture = "../../fixtures/bluebook-agents"
)

func TestReportTerminal(t *testing.T) {
	path, _ := collected(t)
	// Not analyzed yet: report analyzes first.
	code, stdout, stderr := runCLI(t, "report", path)
	if code != exitOK {
		t.Fatalf("report: exit %d: %s", code, stderr)
	}
	for _, want := range []string{"DOOMSDAY LIST  top 8 of 8 principals", "FOUR EYES COVERAGE", "FINDINGS  38 (critical 15",
		"Each finding ID has a page", readOnlyFooter} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout has no %q:\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout, "\x1b[") {
		t.Error("color codes written to a non-terminal")
	}
	if !strings.HasSuffix(stdout, readOnlyFooter+"\n") {
		t.Error("report does not end with the read-only footer")
	}
}

func TestReportUsesStoredAnalysisUnlessThresholdChanges(t *testing.T) {
	path, _ := collected(t)
	if code, _, stderr := runCLI(t, "analyze", path, "--threshold", "50"); code != exitOK {
		t.Fatalf("analyze: %s", stderr)
	}
	// Without --threshold, the stored analysis (threshold 50) is used.
	_, stdout, _ := runCLI(t, "report", path)
	if !strings.Contains(stdout, "threshold 50% of the fleet") {
		t.Errorf("stored analysis not used:\n%s", stdout)
	}
	// With a different --threshold, the snapshot is analyzed again.
	_, stdout, _ = runCLI(t, "report", path, "--threshold", "10")
	if !strings.Contains(stdout, "threshold 10% of the fleet") || !strings.Contains(stdout, "EXM-R-001   15") {
		t.Errorf("not analyzed again with --threshold 10:\n%s", stdout)
	}

	ctx := context.Background()
	st, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	if a, err := storedAnalysis(ctx, st); err != nil || a == nil || a.Threshold != 10 {
		t.Fatalf("stored analysis after report: %+v, %v", a, err)
	}
	// An analysis from another build is not reused.
	if err := st.SetAnalysis(ctx, store.AnalysisKey, []byte(`{"version":1,"toolVersion":"other"}`)); err != nil {
		t.Fatal(err)
	}
	if a, err := storedAnalysis(ctx, st); err != nil || a != nil {
		t.Errorf("analysis from another build reused: %+v, %v", a, err)
	}
	if err := st.SetAnalysis(ctx, store.AnalysisKey, []byte(`not json`)); err != nil {
		t.Fatal(err)
	}
	if a, err := storedAnalysis(ctx, st); err != nil || a != nil {
		t.Errorf("unreadable analysis: %+v, %v", a, err)
	}
}

func TestReportFailOn(t *testing.T) {
	path, _ := collected(t)
	tests := []struct {
		failOn string
		code   int
		stderr string
	}{
		{"none", exitOK, ""},
		{"critical", exitFindings, "15 findings at or above critical (--fail-on)"},
		{"low", exitFindings, "38 findings at or above low"},
		{"info", exitUsage, `--fail-on "info"`},
	}
	for _, tt := range tests {
		code, _, stderr := runCLI(t, "report", path, "--fail-on", tt.failOn)
		if code != tt.code || !strings.Contains(stderr, tt.stderr) {
			t.Errorf("--fail-on %s: exit %d, stderr %q; want %d, %q", tt.failOn, code, stderr, tt.code, tt.stderr)
		}
	}
}

func TestReportOutAndFormat(t *testing.T) {
	path, _ := collected(t)
	dir := t.TempDir()
	out := filepath.Join(dir, "report.txt")
	code, stdout, stderr := runCLI(t, "report", path, "--out", out)
	if code != exitOK || stdout != "" {
		t.Fatalf("--out: exit %d, stdout %q, stderr %s", code, stdout, stderr)
	}
	raw, err := os.ReadFile(out)
	if err != nil || !strings.HasSuffix(string(raw), readOnlyFooter+"\n") {
		t.Errorf("report file: %v\n%s", err, raw)
	}
	for _, args := range [][]string{
		{"report", path, "--out", filepath.Join(dir, "other.exm.db")},
		{"report", path, "--format", "pdf"},
		{"report", filepath.Join(dir, "missing.exm.db")},
	} {
		if code, _, _ := runCLI(t, args...); code != exitUsage {
			t.Errorf("%v: exit %d, want %d", args, code, exitUsage)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "other.exm.db")); err == nil {
		t.Error("report wrote over a snapshot path")
	}
}

func TestStrykerTestReplay(t *testing.T) {
	dir := t.TempDir()
	snap := filepath.Join(dir, "st.exm.db")
	code, stdout, stderr := runCLI(t, "stryker-test", "--replay", forgedFixture, "--out", snap, "--report-dir", dir)
	if code != exitOK {
		t.Fatalf("stryker-test: exit %d: %s", code, stderr)
	}
	for _, want := range []string{"THE SECOND KEY CAN BE FORGED", "CRITICAL EXM-F-016  hal@forged.bluebook.test",
		"DOOMSDAY LIST", "Remediations               unproven", "Snapshot " + snap, readOnlyFooter} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout has no %q:\n%s", want, stdout)
		}
	}
	if _, err := os.Stat(snap); err != nil {
		t.Errorf("snapshot not kept: %v", err)
	}
	// HTML is written by default (BUILD_PLAN: terminal + html in one shot).
	if raw, err := os.ReadFile(filepath.Join(dir, "exmachina-report.html")); err != nil || !strings.Contains(string(raw), readOnlyFooter) {
		t.Errorf("default HTML report: %v", err)
	}
	// The snapshot is analyzed, so report reads it back.
	if code, out, _ := runCLI(t, "report", snap); code != exitOK || !strings.Contains(out, "EXM-F-016") {
		t.Errorf("report of the stryker-test snapshot: exit %d", code)
	}
	// Never overwritten.
	if code, _, _ := runCLI(t, "stryker-test", "--replay", forgedFixture, "--out", snap, "--report-dir", dir); code != exitUsage {
		t.Errorf("second run over the same snapshot: exit %d, want %d", code, exitUsage)
	}
	code, _, stderr = runCLI(t, "stryker-test", "--replay", forgedFixture, "--out", filepath.Join(dir, "b.exm.db"), "--report-dir", dir, "--fail-on", "critical")
	if code != exitFindings || !strings.Contains(stderr, "at or above critical") {
		t.Errorf("--fail-on critical: exit %d, %s", code, stderr)
	}
	for _, args := range [][]string{
		{"--format", "terminal"},
		{"--format", "pdf"},
		{"--fail-on", "urgent"},
		{"--out", filepath.Join(dir, "x.db")},
	} {
		args = append([]string{"stryker-test", "--replay", forgedFixture, "--report-dir", dir}, args...)
		if code, _, _ := runCLI(t, args...); code != exitUsage {
			t.Errorf("%v: exit %d, want %d", args, code, exitUsage)
		}
	}
}

func TestStrykerTestPartial(t *testing.T) {
	dir, out := copyFixture(t), t.TempDir()
	denied := `[{"request":{"method":"GET","url":"/beta/deviceManagement/roleScopeTags"},` +
		`"response":{"status":403,"body":{"error":{"code":"Forbidden","message":"denied"}}}}]`
	if err := os.WriteFile(filepath.Join(dir, "graph", "beta-deviceManagement-roleScopeTags.json"), []byte(denied), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := runCLI(t, "stryker-test", "--replay", dir, "--out", filepath.Join(out, "p.exm.db"), "--report-dir", out, "--fail-on", "low")
	if code != exitPartial {
		t.Fatalf("exit %d, want %d (partial wins over --fail-on): %s", code, exitPartial, stderr)
	}
	for _, want := range []string{"Partial collection", "COLLECTION", "scope_tags         failed", readOnlyFooter} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout has no %q:\n%s", want, stdout)
		}
	}
}

func TestReportJSON(t *testing.T) {
	path, _ := collected(t)
	code, stdout, stderr := runCLI(t, "report", path, "--format", "json")
	if code != exitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	var r struct {
		Version  int `json:"version"`
		Snapshot struct {
			Name        string `json:"name"`
			APIVersions []struct {
				Collector string `json:"collector"`
				Version   string `json:"version"`
			} `json:"apiVersions"`
		} `json:"snapshot"`
		Findings []struct {
			ID string `json:"id"`
		} `json:"findings"`
		Notice string `json:"notice"`
	}
	if err := json.Unmarshal([]byte(stdout), &r); err != nil {
		t.Fatalf("stdout is not JSON: %v\n%s", err, stdout)
	}
	if r.Version != 1 || r.Snapshot.Name != "small.exm.db" || len(r.Findings) != 38 || r.Notice != readOnlyFooter {
		t.Errorf("report = %+v", r)
	}
	// The API versions come from the snapshot's collector status records.
	versions := map[string]string{}
	for _, v := range r.Snapshot.APIVersions {
		versions[v.Collector] = v.Version
	}
	if len(versions) != 13 || versions["maa"] != "beta" || versions["users"] != "v1.0" {
		t.Errorf("apiVersions = %v", versions)
	}
}

func TestStrykerTestWritesReportFiles(t *testing.T) {
	dir := t.TempDir()
	code, stdout, stderr := runCLI(t, "stryker-test", "--replay", forgedFixture, "--out", filepath.Join(dir, "s.exm.db"),
		"--report-dir", dir, "--format", "json,md,sarif")
	if code != exitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	out := filepath.Join(dir, "exmachina-report.json")
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid(raw) || !strings.Contains(stdout, "Wrote "+out) {
		t.Errorf("report file not written or not announced:\n%s", stdout)
	}
	for _, name := range []string{"exmachina-report.md", "exmachina-report.sarif"} {
		p := filepath.Join(dir, name)
		if _, err := os.Stat(p); err != nil || !strings.Contains(stdout, "Wrote "+p) {
			t.Errorf("%s not written or not announced: %v", name, err)
		}
	}
}
