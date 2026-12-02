package caleb

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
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

// Verify compares findings with an answer key, both ways. Subjects compare
// without regard to case.
func Verify(got []Finding, key *AnswerKey) []string {
	type k struct{ id, subject string }
	want := map[k]bool{}
	for _, e := range key.Findings {
		want[k{e.ID, strings.ToLower(e.Subject)}] = true
	}
	have := map[k]bool{}
	for _, f := range got {
		have[k{f.ID, strings.ToLower(f.Subject)}] = true
	}
	var problems []string
	for w := range want {
		if !have[w] {
			problems = append(problems, fmt.Sprintf("missed %s for %s", w.id, w.subject))
		}
	}
	for h := range have {
		if !want[h] {
			problems = append(problems, fmt.Sprintf("unexpected %s for %s", h.id, h.subject))
		}
	}
	sort.Strings(problems)
	return problems
}
