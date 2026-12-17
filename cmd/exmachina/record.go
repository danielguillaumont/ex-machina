package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/danielguillaumont/ex-machina/internal/auth"
	"github.com/danielguillaumont/ex-machina/internal/bluebook"
	"github.com/danielguillaumont/ex-machina/internal/graphhttp"
)

// UnsanitizedMarker is written into every recording. A repository test
// fails if a file with this name is ever committed (CLAUDE.md hard rule 5).
const UnsanitizedMarker = "UNSANITIZED.txt"

const unsanitizedText = `This directory is an Ex Machina recording (collect --record).
It holds real tenant data: object IDs, names, user principal names and the
tenant ID. Do not commit it, share it or upload it.

To turn it into a fixture, sanitize it first (docs/m11-lab-run.md).
`

// prepareRecording creates dir for a recording. It refuses a directory that
// already has files, so one recording never mixes with another.
func prepareRecording(dir string) error {
	entries, err := os.ReadDir(dir)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return fmt.Errorf("record: %w", err)
	case len(entries) > 0:
		return fmt.Errorf("record: %s is not empty; use a new directory", dir)
	}
	if err := os.MkdirAll(filepath.Join(dir, bluebook.GraphDir), 0o700); err != nil {
		return fmt.Errorf("record: %w", err)
	}
	if err := os.WriteFile(filepath.Join(dir, UnsanitizedMarker), []byte(unsanitizedText), 0o600); err != nil {
		return fmt.Errorf("record: %w", err)
	}
	return nil
}

// recording wraps next so that responses are also written to
// <dir>/graph, the layout --replay reads. With no dir it returns next.
func recording(next http.RoundTripper, dir string) http.RoundTripper {
	if dir == "" {
		return next
	}
	return &graphhttp.RecordingTransport{Next: next, Dir: filepath.Join(dir, bluebook.GraphDir)}
}

// writeRecordingClock fixes the collection clock and saves it as as-of.txt,
// so a replay of the recording measures sign-in ages from the same time.
func writeRecordingClock(dir string, src *source) error {
	at := time.Now().UTC().Truncate(time.Second)
	if src.now != nil {
		at = src.now().UTC()
	}
	src.now = func() time.Time { return at }
	if err := os.WriteFile(filepath.Join(dir, bluebook.AsOfFile), []byte(at.Format(time.RFC3339)+"\n"), 0o600); err != nil {
		return fmt.Errorf("record: %s: %w", bluebook.AsOfFile, err)
	}
	return nil
}

// writeRecordingAudit saves the token self-audit next to the responses, so a
// replay of the recording reports the same collecting identity and
// permissions (EXM-R-008). It holds claims, never the token.
func writeRecordingAudit(dir string, a auth.Audit) error {
	b, err := json.MarshalIndent(a, "", "  ")
	if err != nil {
		return fmt.Errorf("record: token audit: %w", err)
	}
	if err := os.WriteFile(filepath.Join(dir, bluebook.TokenAuditFile), append(b, '\n'), 0o600); err != nil {
		return fmt.Errorf("record: token audit: %w", err)
	}
	return nil
}
