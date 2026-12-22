package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/findings"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

// collected collects the small fixture into a new snapshot and returns its
// path and content hash.
func collected(t *testing.T) (string, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "small.exm.db")
	code, stdout, stderr := runCLI(t, "collect", "--replay", smallFixture, "--out", path)
	m := hashLine.FindStringSubmatch(stdout)
	if code != exitOK || m == nil {
		t.Fatalf("collect: exit %d: %s", code, stderr)
	}
	return path, m[1]
}

func TestAnalyzeStoresFindingsAndKeepsHash(t *testing.T) {
	path, hash := collected(t)
	code, stdout, stderr := runCLI(t, "analyze", path)
	if code != exitOK {
		t.Fatalf("analyze: exit %d: %s", code, stderr)
	}
	for _, want := range []string{"fleet:    300 devices, 20 personal", "findings: 54 (critical 17, high 29, medium 8, low 0)",
		"EXM-R-001   15  Principal can wipe", readOnlyFooter} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout has no %q:\n%s", want, stdout)
		}
	}

	ctx := context.Background()
	st, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	raw, err := st.Analysis(ctx, store.AnalysisKey)
	if err != nil {
		t.Fatal(err)
	}
	var a findings.Analysis
	if err := json.Unmarshal(raw, &a); err != nil {
		t.Fatal(err)
	}
	if a.Version != findings.AnalysisVersion || a.SnapshotHash != hash || len(a.Findings) != 54 || a.Threshold != 10 || a.AnalyzedAt == "" {
		t.Errorf("stored analysis: version %d, hash %s, %d findings, threshold %v, at %q", a.Version, a.SnapshotHash, len(a.Findings), a.Threshold, a.AnalyzedAt)
	}
	if after, err := st.Hash(ctx); err != nil || after != hash {
		t.Errorf("content hash after analyze = %s (%v), want %s", after, err, hash)
	}
}

func TestAnalyzeThresholdFlag(t *testing.T) {
	path, _ := collected(t)
	// Only the four principals that reach every device (300) stay above 50%:
	// nathan, kyoko and ava (wipe, retire, delete) and Autopatch (wipe, retire).
	code, stdout, _ := runCLI(t, "--threshold", "50", "analyze", path)
	if code != exitOK || !strings.Contains(stdout, "EXM-R-001   11") {
		t.Errorf("exit %d:\n%s", code, stdout)
	}
}

func TestAnalyzeRefusesChangedSnapshot(t *testing.T) {
	path, _ := collected(t)
	ctx := context.Background()
	st, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Insert(ctx, store.User{ID: "added-later", UserPrincipalName: "x@t.test"}); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	code, _, stderr := runCLI(t, "analyze", path)
	if code != exitUsage || !strings.Contains(stderr, "changed after collection") {
		t.Errorf("exit %d, stderr %q", code, stderr)
	}
}

func TestAnalyzeRefusesUnsealedSnapshot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "open.exm.db")
	st, err := store.Create(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	code, _, stderr := runCLI(t, "analyze", path)
	if code != exitUsage || !strings.Contains(stderr, "not sealed") {
		t.Errorf("exit %d, stderr %q", code, stderr)
	}
	if code, _, _ := runCLI(t, "analyze", filepath.Join(t.TempDir(), "missing.exm.db")); code != exitUsage {
		t.Errorf("missing file: exit %d", code)
	}
}

// TestVerifyAll is the M4 gate through the CLI.
func TestVerifyAll(t *testing.T) {
	code, stdout, stderr := runCLI(t, "fixtures", "verify", "--all", "--root", "../../fixtures")
	if code != exitOK {
		t.Fatalf("exit %d:\n%s\n%s", code, stdout, stderr)
	}
	for _, want := range []string{"PASS bluebook-small (54 findings)", "PASS bluebook-scoped (29 findings)", "PASS bluebook-forged-key (49 findings)"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout has no %q:\n%s", want, stdout)
		}
	}
}

func TestVerifyFailsOnWrongAnswerKey(t *testing.T) {
	dir := copyFixture(t)
	keyPath := filepath.Join(dir, "answer-key.yaml")
	raw, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	key := strings.Replace(string(raw), "principal: jay@bluebook.test, capability: wipe, devices: 95", "principal: jay@bluebook.test, capability: wipe, devices: 94", 1)
	key = strings.Replace(key, "  - { id: EXM-R-005, principal: kyoko@bluebook.test, role: Intune Administrator }\n", "", 1)
	if key == string(raw) {
		t.Fatal("answer key edit did not apply")
	}
	if err := os.WriteFile(keyPath, []byte(key), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, _ := runCLI(t, "fixtures", "verify", "--root", filepath.Dir(dir), filepath.Base(dir))
	if code != exitFindings {
		t.Errorf("exit %d, want %d", code, exitFindings)
	}
	for _, want := range []string{"FAIL", "EXM-R-001|jay@bluebook.test|wipe||: devices = 95, want 94",
		"not in the answer key: EXM-R-005|kyoko@bluebook.test||Intune Administrator|"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout has no %q:\n%s", want, stdout)
		}
	}
}

// TestEvaluationDocIsCurrent fails when docs/evaluation.md no longer
// matches what the fixtures give.
func TestEvaluationDocIsCurrent(t *testing.T) {
	out := filepath.Join(t.TempDir(), "evaluation.md")
	if code, _, stderr := runCLI(t, "fixtures", "evaluate", "--all", "--root", filepath.Join("..", "..", "fixtures"), "--out", out); code != exitOK {
		t.Fatalf("evaluate: exit %d: %s", code, stderr)
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(filepath.Join("..", "..", "docs", "evaluation.md"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Error("docs/evaluation.md is stale; run: go run ./cmd/exmachina fixtures evaluate --all --out docs/evaluation.md")
	}
}
