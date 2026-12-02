package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// sqliteHeader starts every SQLite database file, so every snapshot.
var sqliteHeader = []byte("SQLite format 3\x00")

// looksLikeSnapshotName reports whether path would name a snapshot on a
// case-insensitive file system (Windows, macOS by default), where
// "SNAP.EXM.DB" is "snap.exm.db" and Windows drops trailing dots and
// spaces ("snap.exm.db.").
func looksLikeSnapshotName(path string) bool {
	base := strings.TrimRight(filepath.Base(path), ". ")
	return strings.HasSuffix(strings.ToLower(base), ".exm.db")
}

// isSQLiteFile reports whether path is an existing file that starts with
// the SQLite header.
func isSQLiteFile(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	head := make([]byte, len(sqliteHeader))
	n, _ := io.ReadFull(f, head)
	return bytes.Equal(head[:n], sqliteHeader)
}

// checkOutputPath refuses an output path that could overwrite a snapshot:
// a snapshot name in any letter case, or an existing SQLite file under any
// name (a hard link, a renamed snapshot).
func checkOutputPath(what, out string) error {
	if looksLikeSnapshotName(out) || isSQLiteFile(out) {
		return withCode(exitUsage, fmt.Errorf("%s %s: refusing to write over a snapshot", what, out))
	}
	return nil
}

// samePath reports whether a and b name the same file, comparing cleaned
// absolute paths without regard to case (safe on every OS: it can only
// refuse more).
func samePath(a, b string) bool {
	aa, err1 := filepath.Abs(a)
	bb, err2 := filepath.Abs(b)
	if err1 != nil || err2 != nil {
		return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
	}
	if strings.EqualFold(strings.TrimRight(aa, ". "), strings.TrimRight(bb, ". ")) {
		return true
	}
	ia, errA := os.Stat(a)
	ib, errB := os.Stat(b)
	return errA == nil && errB == nil && os.SameFile(ia, ib)
}

// writeOutput writes a report or export to out, readable by its owner
// only (0600 where the file system has Unix permissions): reports describe
// attack paths. It writes a temporary file in the same directory and
// renames it over out, so a failed render never leaves half a file. An
// existing out that is not a regular file (a pipe, /dev/stdout) is written
// in place.
func writeOutput(out string, render func(io.Writer) error) error {
	if fi, err := os.Stat(out); err == nil && !fi.Mode().IsRegular() {
		f, err := os.OpenFile(out, os.O_WRONLY|os.O_TRUNC, 0)
		if err != nil {
			return withCode(exitUsage, err)
		}
		if err := render(f); err != nil {
			_ = f.Close()
			return err
		}
		return f.Close()
	}
	tmp, err := os.CreateTemp(filepath.Dir(out), ".exmachina-*.tmp")
	if err != nil {
		return withCode(exitUsage, err)
	}
	// os.CreateTemp creates the file with mode 0600.
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }() // no-op after a successful rename
	if err := render(tmp); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, out); err != nil {
		return withCode(exitUsage, err)
	}
	return nil
}
