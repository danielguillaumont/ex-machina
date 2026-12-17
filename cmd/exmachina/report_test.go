package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/danielguillaumont/ex-machina/internal/store"
	"github.com/danielguillaumont/ex-machina/internal/version"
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
	for _, want := range []string{"DOOMSDAY LIST  top 9 of 9 principals", "FOUR EYES COVERAGE", "FINDINGS  46 (critical 17",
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

// asRelease runs the test as a release build: only those reuse a stored
// analysis.
func asRelease(t *testing.T) {
	t.Helper()
	old := version.Version
	version.Version = "9.9.9-test"
	t.Cleanup(func() { version.Version = old })
}

func TestReportUsesStoredAnalysisUnlessThresholdChanges(t *testing.T) {
	asRelease(t)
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
		{"critical", exitFindings, "17 findings at or above critical (--fail-on)"},
		{"low", exitFindings, "46 findings at or above low"},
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
	if r.Version != 1 || r.Snapshot.Name != "small.exm.db" || len(r.Findings) != 46 || r.Notice != readOnlyFooter {
		t.Errorf("report = %+v", r)
	}
	// The API versions come from the snapshot's collector status records.
	versions := map[string]string{}
	for _, v := range r.Snapshot.APIVersions {
		versions[v.Collector] = v.Version
	}
	if len(versions) != 16 || versions["maa"] != "beta" || versions["users"] != "v1.0" {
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

// TestStoredAnalysisIsSealed: an edited stored analysis is not reused (the
// snapshot is analyzed again), and a stored analysis does not vouch for
// collected data that changed after the seal.
func TestStoredAnalysisIsSealed(t *testing.T) {
	asRelease(t)
	path, _ := collected(t)
	_, want, _ := runCLI(t, "report", path, "--format", "json")
	ctx := context.Background()
	st, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := st.Analysis(ctx, store.AnalysisKey)
	if err != nil {
		t.Fatal(err)
	}
	var a map[string]any
	if err := json.Unmarshal(raw, &a); err != nil {
		t.Fatal(err)
	}
	a["findings"] = []any{}
	edited, _ := json.Marshal(a)
	_ = st.Close()
	// Write the edited analysis without its seal, as sqlite3 would.
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE analysis SET value = ? WHERE key = ?`, edited, store.AnalysisKey); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	code, got, stderr := runCLI(t, "report", path, "--format", "json", "--fail-on", "low")
	if n, m := findingCount(t, got), findingCount(t, want); code != exitFindings || n != m || n == 0 {
		t.Errorf("edited analysis reused: exit %d, %d findings, want %d: %s", code, n, m, stderr)
	}

	// Change collected data after the seal: report refuses, like analyze.
	st, err = store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Insert(ctx, store.User{ID: "added-later", UserPrincipalName: "x@t.test"}); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	for _, args := range [][]string{{"report", path}, {"export", "opengraph", path, "--out", filepath.Join(t.TempDir(), "g.json")}} {
		code, _, stderr := runCLI(t, args...)
		if code != exitUsage || !strings.Contains(stderr, "changed after collection") {
			t.Errorf("%v: exit %d, stderr %q", args, code, stderr)
		}
	}
}

// TestDevBuildsDoNotReuseAnalysis: every development build reports
// version "dev", so an analysis it stored may come from other code.
func TestDevBuildsDoNotReuseAnalysis(t *testing.T) {
	old := version.Version
	version.Version = "dev"
	t.Cleanup(func() { version.Version = old })
	path, _ := collected(t)
	if code, _, stderr := runCLI(t, "analyze", path, "--threshold", "50"); code != exitOK {
		t.Fatalf("analyze: %s", stderr)
	}
	_, stdout, _ := runCLI(t, "report", path)
	if !strings.Contains(stdout, "threshold 10% of the fleet") {
		t.Errorf("a dev build reused the stored analysis:\n%s", stdout)
	}
}

func findingCount(t *testing.T, reportJSON string) int {
	t.Helper()
	var r struct {
		Findings []json.RawMessage `json:"findings"`
	}
	if err := json.Unmarshal([]byte(reportJSON), &r); err != nil {
		t.Fatalf("report JSON: %v", err)
	}
	return len(r.Findings)
}

// Accepting every critical finding lets --fail-on critical pass, and a file
// that runs past a year is refused before anything is collected.
func TestStrykerTestAcceptedRisks(t *testing.T) {
	out := t.TempDir()
	exp := time.Now().UTC().AddDate(0, 6, 0).Format(time.DateOnly)
	accepted := filepath.Join(out, "accepted.yaml")
	body := "version: 1\naccepted:\n  - {finding: EXM-R-001, principal: \"*\", reason: test, owner: test, expires: " + exp + "}\n" +
		"  - {finding: EXM-R-011, principal: \"*\", reason: test, owner: test, expires: " + exp + "}\n" +
		"  - {finding: EXM-R-012, principal: \"*\", reason: test, owner: test, expires: " + exp + "}\n"
	if err := os.WriteFile(accepted, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := runCLI(t, "stryker-test", "--replay", smallFixture, "--out", filepath.Join(out, "a.exm.db"),
		"--report-dir", out, "--fail-on", "critical", "--accepted-risks", accepted)
	if code != exitOK {
		t.Fatalf("exit %d, want %d: %s", code, exitOK, stderr)
	}
	if !strings.Contains(stdout, "ACCEPTED RISKS  18") {
		t.Errorf("stdout has no accepted risks section:\n%s", stdout)
	}

	late := time.Now().UTC().AddDate(2, 0, 0).Format(time.DateOnly)
	if err := os.WriteFile(accepted, []byte(strings.ReplaceAll(body, exp, late)), 0o600); err != nil {
		t.Fatal(err)
	}
	snap := filepath.Join(out, "b.exm.db")
	code, _, stderr = runCLI(t, "stryker-test", "--replay", smallFixture, "--out", snap, "--report-dir", out, "--accepted-risks", accepted)
	if code != exitUsage || !strings.Contains(stderr, "more than a year") {
		t.Fatalf("exit %d, want %d with a clear error: %s", code, exitUsage, stderr)
	}
	if _, err := os.Stat(snap); err == nil {
		t.Error("a snapshot was collected before the file was refused")
	}
}

// A tenant whose built-in Intune roles use none of the catalog's remote-task
// strings exits 3 with a warning, instead of reporting a clean tenant (V-008).
func TestStrykerTestCatalogMismatch(t *testing.T) {
	dir, out := copyFixture(t), t.TempDir()
	path := filepath.Join(dir, "graph", "beta-deviceManagement-roleDefinitions.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s := strings.NewReplacer(
		"Microsoft.Intune_RemoteTasks_", "Microsoft.Intune_Renamed_",
		"Microsoft.Intune_ManagedDevices_Delete", "Microsoft.Intune_Renamed_Delete",
		`"isBuiltIn": false`, `"isBuiltIn": true`,
	).Replace(string(raw))
	if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := runCLI(t, "stryker-test", "--replay", dir, "--out", filepath.Join(out, "c.exm.db"), "--report-dir", out)
	if code != exitPartial {
		t.Fatalf("exit %d, want %d: %s", code, exitPartial, stderr)
	}
	for _, want := range []string{"catalog check failed", "V-008"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr has no %q:\n%s", want, stderr)
		}
	}
	if !strings.Contains(stdout, readOnlyFooter) {
		t.Errorf("stdout has no report:\n%s", stdout)
	}
}
