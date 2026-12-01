package bluebook

import (
	"bytes"
	"fmt"
	"os"
	"regexp"

	"go.yaml.in/yaml/v3"
)

// AnswerKey lists what analysis must and must not report for a fixture.
// Must-find is exhaustive: any finding not listed is a false positive.
type AnswerKey struct {
	Fixture string `yaml:"fixture"`
	// Threshold is the EXM-R-001 fleet share in percent (default 10).
	Threshold float64 `yaml:"threshold"`
	Fleet     struct {
		Devices  int `yaml:"devices"`
		Personal int `yaml:"personal"`
	} `yaml:"fleet"`
	MustFind    []Expectation `yaml:"must_find"`
	MustNotFind []Expectation `yaml:"must_not_find"`
}

// Expectation identifies one finding. ID and Principal are required; the
// other identity fields (Capability, Role, Assignment) are set when the
// finding type uses them. Devices and Personal, when set, must match exactly.
type Expectation struct {
	ID         string `yaml:"id"`
	Principal  string `yaml:"principal"`
	Capability string `yaml:"capability,omitempty"`
	Role       string `yaml:"role,omitempty"`
	Devices    *int   `yaml:"devices,omitempty"`
	Personal   *int   `yaml:"personal,omitempty"`
	Note       string `yaml:"note,omitempty"`
}

// Key returns the identity of the expected finding.
func (e Expectation) Key() string {
	return e.ID + "|" + e.Principal + "|" + e.Capability + "|" + e.Role
}

var findingIDRe = regexp.MustCompile(`^EXM-[RF]-\d{3}$`)

// LoadAnswerKey reads and checks an answer-key.yaml.
func LoadAnswerKey(path string) (*AnswerKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("bluebook: read answer key: %w", err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	var k AnswerKey
	if err := dec.Decode(&k); err != nil {
		return nil, fmt.Errorf("bluebook: parse answer key %s: %w", path, err)
	}
	if k.Threshold == 0 {
		k.Threshold = 10
	}
	seen := map[string]bool{}
	for _, list := range [][]Expectation{k.MustFind, k.MustNotFind} {
		for _, e := range list {
			if !findingIDRe.MatchString(e.ID) || e.Principal == "" {
				return nil, fmt.Errorf("bluebook: %s: bad expectation %+v", path, e)
			}
			if seen[e.Key()] {
				return nil, fmt.Errorf("bluebook: %s: %s listed twice", path, e.Key())
			}
			seen[e.Key()] = true
		}
	}
	return &k, nil
}
