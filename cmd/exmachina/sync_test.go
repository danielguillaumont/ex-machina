package main

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/store"
)

// Review finding: the final sync of a new snapshot (ADR-018) runs in Close,
// and its error was discarded, so a snapshot that never reached the disk
// was reported as a success. A failed sync must fail the command before
// any success is printed.
func TestFailedSnapshotSyncFailsTheCommand(t *testing.T) {
	orig := closeStore
	t.Cleanup(func() { closeStore = orig })
	closeStore = func(st *store.Store) error {
		_ = st.Close()
		return errors.New("store: sync: input/output error")
	}

	out := filepath.Join(t.TempDir(), "t.exm.db")
	code, stdout, stderr := runCLI(t, "collect", "--replay", smallFixture, "--out", out)
	if code == exitOK || !strings.Contains(stderr, "input/output error") || hashLine.MatchString(stdout) {
		t.Errorf("collect: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}

	dir := t.TempDir()
	code, stdout, stderr = runCLI(t, "stryker-test", "--replay", forgedFixture, "--out", filepath.Join(dir, "s.exm.db"), "--report-dir", dir)
	if code == exitOK || code == exitFindings || !strings.Contains(stderr, "input/output error") || strings.Contains(stdout, "Snapshot ") {
		t.Errorf("stryker-test: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}
