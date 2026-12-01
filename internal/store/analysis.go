package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// AnalysisKey is the analysis entry written by `exmachina analyze`.
const AnalysisKey = "analysis"

// ErrNoAnalysis is returned when a snapshot has not been analyzed.
var ErrNoAnalysis = errors.New("store: snapshot has not been analyzed; run exmachina analyze")

// The analysis table holds results derived from the snapshot, such as
// findings. It is not part of Snapshot, so it never changes the content
// hash: analyzing a snapshot again, or with a newer version, leaves the
// collected data and its hash as they were (ADR-007).
const createAnalysis = `CREATE TABLE IF NOT EXISTS analysis (key TEXT NOT NULL PRIMARY KEY, value BLOB NOT NULL)`

// SetAnalysis stores value under key, replacing any earlier value.
func (s *Store) SetAnalysis(ctx context.Context, key string, value []byte) error {
	if _, err := s.db.ExecContext(ctx, createAnalysis); err != nil {
		return fmt.Errorf("store: create analysis table: %w", err)
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO analysis (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	if err != nil {
		return fmt.Errorf("store: write analysis %s: %w", key, err)
	}
	return nil
}

// Analysis returns the value stored under key, or ErrNoAnalysis.
func (s *Store) Analysis(ctx context.Context, key string) ([]byte, error) {
	if _, err := s.db.ExecContext(ctx, createAnalysis); err != nil {
		return nil, fmt.Errorf("store: create analysis table: %w", err)
	}
	var v []byte
	err := s.db.QueryRowContext(ctx, `SELECT value FROM analysis WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNoAnalysis
	}
	if err != nil {
		return nil, fmt.Errorf("store: read analysis %s: %w", key, err)
	}
	return v, nil
}
