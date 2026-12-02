package caleb

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Fixture files, in one directory per fixture under fixtures/caleb.
const (
	RecordsFile   = "approvals.jsonl"
	AnswerKeyFile = "answer-key.yaml"
)

// Expected is one line of an answer key.
type Expected struct {
	ID      string `yaml:"id"`
	Subject string `yaml:"subject"`
}

// AnswerKey lists every finding a fixture must produce, and no others.
type AnswerKey struct {
	Findings []Expected `yaml:"findings"`
}

// LoadFixture reads a fixture directory.
func LoadFixture(dir string) ([]Record, *AnswerKey, error) {
	f, err := os.Open(filepath.Join(dir, RecordsFile))
	if err != nil {
		return nil, nil, err
	}
	records, err := ReadRecords(f)
	_ = f.Close()
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", RecordsFile, err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, AnswerKeyFile))
	if err != nil {
		return nil, nil, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	var key AnswerKey
	if err := dec.Decode(&key); err != nil {
		return nil, nil, fmt.Errorf("%s: %w", AnswerKeyFile, err)
	}
	return records, &key, nil
}

// Verify compares findings with an answer key, both ways, counting
// duplicates: a finding raised twice, or listed twice in the key, is a
// problem. Subjects compare without regard to case. Unknown finding IDs in
// the key are problems too.
func Verify(got []Finding, key *AnswerKey) []string {
	type k struct{ id, subject string }
	var problems []string
	want := map[k]int{}
	for _, e := range key.Findings {
		if !slices.Contains(findingIDs, e.ID) {
			problems = append(problems, fmt.Sprintf("answer key names unknown finding %s", e.ID))
		}
		want[k{e.ID, strings.ToLower(e.Subject)}]++
	}
	have := map[k]int{}
	for _, f := range got {
		have[k{f.ID, strings.ToLower(f.Subject)}]++
	}
	for w, n := range want {
		switch {
		case have[w] == 0:
			problems = append(problems, fmt.Sprintf("missed %s for %s", w.id, w.subject))
		case have[w] != n:
			problems = append(problems, fmt.Sprintf("%s for %s: expected %d, got %d", w.id, w.subject, n, have[w]))
		}
	}
	for h := range have {
		if want[h] == 0 {
			problems = append(problems, fmt.Sprintf("unexpected %s for %s", h.id, h.subject))
		}
	}
	sort.Strings(problems)
	return problems
}
