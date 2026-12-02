package repocheck

import (
	"io/fs"
	"path/filepath"
	"testing"
)

// TestNoUnsanitizedRecording fails if a `collect --record` directory is
// anywhere in the repository tree. Every recording holds an UNSANITIZED.txt
// marker (cmd/exmachina/record.go); a recording of a real tenant must be
// sanitized before it becomes a fixture (CLAUDE.md hard rule 5).
func TestNoUnsanitizedRecording(t *testing.T) {
	skip := map[string]bool{".git": true, "node_modules": true, "dist": true}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && skip[d.Name()] {
			return filepath.SkipDir
		}
		if !d.IsDir() && d.Name() == "UNSANITIZED.txt" {
			t.Errorf("unsanitized recording in the repository: %s", filepath.Dir(path))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
