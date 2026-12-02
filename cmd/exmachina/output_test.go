package main

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func sameBytes(t *testing.T, path string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s changed (%d bytes, was %d)", path, len(got), len(want))
	}
}

// TestOutputNeverOverwritesASnapshot: report, diff and export refuse an
// --out that is a snapshot under another letter case, with a trailing dot
// (Windows drops it), or under any name at all (an existing SQLite file).
func TestOutputNeverOverwritesASnapshot(t *testing.T) {
	snap, _ := collected(t)
	// Store the analysis first: report and export store it on first use,
	// which is the one write they make to a snapshot.
	if code, _, stderr := runCLI(t, "analyze", snap); code != exitOK && code != exitFindings {
		t.Fatalf("analyze: exit %d: %s", code, stderr)
	}
	orig, err := os.ReadFile(snap)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(snap)
	renamed := filepath.Join(dir, "renamed.json")
	if err := os.WriteFile(renamed, orig, 0o600); err != nil {
		t.Fatal(err)
	}
	outs := []string{
		filepath.Join(dir, "SMALL.EXM.DB"),
		filepath.Join(dir, "small.exm.db."),
		renamed,
	}
	for _, out := range outs {
		for _, args := range [][]string{
			{"report", snap, "--format", "json", "--out", out},
			{"diff", snap, snap, "--format", "md", "--out", out},
			{"export", "opengraph", snap, "--out", out, "--no-az-links"},
		} {
			code, _, stderr := runCLI(t, args...)
			if code != exitUsage || !strings.Contains(stderr, "refusing to write over a snapshot") {
				t.Errorf("%v: exit %d, stderr %q; want a refusal", args, code, stderr)
			}
		}
	}
	sameBytes(t, snap, orig)
	sameBytes(t, renamed, orig)
}

func TestExportLinksPathMustDiffer(t *testing.T) {
	snap, _ := collected(t)
	dir := t.TempDir()
	out := filepath.Join(dir, "a.json")
	code, _, stderr := runCLI(t, "export", "opengraph", snap, "--out", out, "--az-links", filepath.Join(dir, "A.JSON"))
	if code != exitUsage || !strings.Contains(stderr, "are both") {
		t.Errorf("exit %d, stderr %q; want a refusal", code, stderr)
	}
}

// TestReportFilesAreOwnerOnly: reports describe attack paths, so they are
// written 0600 like snapshots, and replace an existing file whole.
func TestReportFilesAreOwnerOnly(t *testing.T) {
	snap, _ := collected(t)
	out := filepath.Join(t.TempDir(), "r.json")
	if err := os.WriteFile(out, []byte("old content that is longer than nothing"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := runCLI(t, "report", snap, "--format", "json", "--out", out); code != exitOK && code != exitFindings {
		t.Fatalf("report: exit %d: %s", code, stderr)
	}
	raw, err := os.ReadFile(out)
	if err != nil || !bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{")) {
		t.Fatalf("report not written: %v %q", err, raw)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(out)
		if err != nil {
			t.Fatal(err)
		}
		if perm := fi.Mode().Perm(); perm != 0o600 {
			t.Errorf("report mode %o, want 600", perm)
		}
	}
	left, _ := filepath.Glob(filepath.Join(filepath.Dir(out), ".exmachina-*.tmp"))
	if len(left) != 0 {
		t.Errorf("temporary files left behind: %v", left)
	}
}

// TestSnapshotPathRefusesURIChars: "#", "?" and "%" would make SQLite
// write somewhere else.
func TestSnapshotPathRefusesURIChars(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"a#.exm.db", "p%41.exm.db"} {
		out := filepath.Join(dir, name)
		code, _, stderr := runCLI(t, "collect", "--replay", smallFixture, "--out", out)
		if code != exitUsage || !strings.Contains(stderr, "misread") {
			t.Errorf("%s: exit %d, stderr %q", name, code, stderr)
		}
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 0 {
		t.Errorf("files were created: %v", entries)
	}
}

// TestCollectChecksOutBeforeRecording: an existing --out fails before the
// recording directory is touched (and, live, before sign-in).
func TestCollectChecksOutBeforeRecording(t *testing.T) {
	snap, _ := collected(t)
	rec := filepath.Join(t.TempDir(), "rec")
	code, _, stderr := runCLI(t, "collect", "--replay", smallFixture, "--out", snap, "--record", rec)
	if code != exitUsage || !strings.Contains(stderr, "already exists") {
		t.Errorf("exit %d, stderr %q", code, stderr)
	}
	if _, err := os.Stat(rec); !os.IsNotExist(err) {
		t.Errorf("the recording directory was created: %v", err)
	}
}

func TestStrykerTestChecksReportDirFirst(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "s.exm.db")
	code, _, stderr := runCLI(t, "stryker-test", "--replay", smallFixture, "--out", out, "--report-dir", filepath.Join(dir, "missing"))
	if code != exitUsage || !strings.Contains(stderr, "not an existing directory") {
		t.Errorf("exit %d, stderr %q", code, stderr)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Errorf("a snapshot was collected before the check: %v", err)
	}
}
