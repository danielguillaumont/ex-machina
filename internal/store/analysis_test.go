package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
)

func TestAnalysisIsOutsideTheContentHash(t *testing.T) {
	ctx := context.Background()
	st, err := Create(ctx, filepath.Join(t.TempDir(), "a.exm.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	if err := st.Insert(ctx, User{ID: "u1", UserPrincipalName: "u1@t.test"}); err != nil {
		t.Fatal(err)
	}
	before, err := st.Seal(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Analysis(ctx, AnalysisKey); !errors.Is(err, ErrNoAnalysis) {
		t.Fatalf("unanalyzed snapshot: err = %v, want ErrNoAnalysis", err)
	}
	for _, v := range []string{`{"findings":1}`, `{"findings":2}`} {
		if err := st.SetAnalysis(ctx, AnalysisKey, []byte(v)); err != nil {
			t.Fatal(err)
		}
	}
	got, err := st.Analysis(ctx, AnalysisKey)
	if err != nil || string(got) != `{"findings":2}` {
		t.Fatalf("analysis = %q, %v", got, err)
	}
	after, err := st.Hash(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Errorf("writing an analysis changed the content hash: %s -> %s", before, after)
	}
}

func TestEditedAnalysisIsRefused(t *testing.T) {
	ctx := context.Background()
	st, err := Create(ctx, filepath.Join(t.TempDir(), "a.exm.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	if err := st.SetAnalysis(ctx, AnalysisKey, []byte(`{"findings":2}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.ExecContext(ctx, `UPDATE analysis SET value = '{"findings":0}' WHERE key = ?`, AnalysisKey); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Analysis(ctx, AnalysisKey); !errors.Is(err, ErrAnalysisChanged) {
		t.Errorf("edited analysis: err = %v, want ErrAnalysisChanged", err)
	}
}

// An analysis whose hash row was deleted counts as edited too.
func TestAnalysisWithoutHashIsRefused(t *testing.T) {
	ctx := context.Background()
	st, err := Create(ctx, filepath.Join(t.TempDir(), "a.exm.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	if err := st.SetAnalysis(ctx, AnalysisKey, []byte(`{"findings":2}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.ExecContext(ctx, `DELETE FROM meta WHERE key = ?`, analysisHashKey(AnalysisKey)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Analysis(ctx, AnalysisKey); !errors.Is(err, ErrAnalysisChanged) {
		t.Errorf("analysis without its hash: err = %v, want ErrAnalysisChanged", err)
	}
}
