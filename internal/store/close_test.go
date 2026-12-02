package store

import (
	"context"
	"testing"
)

// The CLI closes a new snapshot explicitly, to check the final sync, and
// keeps a deferred Close as a fallback. A second Close must be harmless.
func TestCloseIsIdempotent(t *testing.T) {
	ctx := context.Background()
	path := tempPath(t)
	s, err := Create(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("first close: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
	o, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("reopen after close: %v", err)
	}
	if err := o.Close(); err != nil {
		t.Fatal(err)
	}
}
