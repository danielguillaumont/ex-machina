package bluebook

import (
	"bytes"
	"fmt"
	"os"
	"regexp"
	"slices"
	"sort"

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

// Expectation identifies one finding. ID is required; the identity fields
// (Principal, Capability, Role, Target) are set when the finding type uses
// them. A tenant-wide finding such as EXM-F-005 has none. Devices,
// Personal and Detail, when set, must match exactly. Detail pins the
// approved public wording of a finding.
type Expectation struct {
	ID         string `yaml:"id"`
	Principal  string `yaml:"principal"`
	Capability string `yaml:"capability,omitempty"`
	Role       string `yaml:"role,omitempty"`
	Target     string `yaml:"target,omitempty"`
	Devices    *int   `yaml:"devices,omitempty"`
	Personal   *int   `yaml:"personal,omitempty"`
	Detail     string `yaml:"detail,omitempty"`
	Note       string `yaml:"note,omitempty"`
}

// Key returns the identity of the expected finding.
func (e Expectation) Key() string {
	return e.ID + "|" + e.Principal + "|" + e.Capability + "|" + e.Role + "|" + e.Target
}

var findingIDRe = regexp.MustCompile(`^EXM-[RF]-\d{3}$`)

// LoadAnswerKey reads and checks an answer-key.yaml.
func LoadAnswerKey(path string) (*AnswerKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("bluebook: read answer key: %w", err)
	}
	return ParseAnswerKey(raw, path)
}

// ParseAnswerKey parses and checks answer-key YAML; name labels errors.
func ParseAnswerKey(raw []byte, name string) (*AnswerKey, error) {
	path := name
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
			if !findingIDRe.MatchString(e.ID) {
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

// Check compares what an analysis found with the answer key. It returns one
// line per problem: a must-find entry that is missing or has the wrong
// counts, a finding that is not in must-find (a false positive), a
// must-not-find entry that was found, or a finding reported twice. An empty
// result means the analysis matches the key exactly.
func (k *AnswerKey) Check(got []Expectation) []string {
	var problems []string
	found := map[string]Expectation{}
	for _, g := range got {
		if _, dup := found[g.Key()]; dup {
			problems = append(problems, "reported twice: "+g.Key())
		}
		found[g.Key()] = g
	}
	want := map[string]bool{}
	for _, e := range k.MustFind {
		want[e.Key()] = true
		g, ok := found[e.Key()]
		if !ok {
			problems = append(problems, "missing: "+e.Key())
			continue
		}
		if c := countMismatch("devices", e.Devices, g.Devices); c != "" {
			problems = append(problems, e.Key()+": "+c)
		}
		if c := countMismatch("personal", e.Personal, g.Personal); c != "" {
			problems = append(problems, e.Key()+": "+c)
		}
		if e.Detail != "" && e.Detail != g.Detail {
			problems = append(problems, fmt.Sprintf("%s: detail = %q, want %q", e.Key(), g.Detail, e.Detail))
		}
	}
	for _, e := range k.MustNotFind {
		if _, ok := found[e.Key()]; ok {
			problems = append(problems, "must not find: "+e.Key())
		}
	}
	for _, g := range got {
		if !want[g.Key()] && !slices.ContainsFunc(k.MustNotFind, func(e Expectation) bool { return e.Key() == g.Key() }) {
			problems = append(problems, "not in the answer key: "+g.Key())
		}
	}
	sort.Strings(problems)
	return slices.Compact(problems)
}

func countMismatch(what string, want, got *int) string {
	switch {
	case want == nil:
		return ""
	case got == nil:
		return fmt.Sprintf("%s not reported, want %d", what, *want)
	case *got != *want:
		return fmt.Sprintf("%s = %d, want %d", what, *got, *want)
	}
	return ""
}
