package watch

import (
	"fmt"
	"io/fs"
	"path"
	"slices"
	"sort"
	"strings"
)

// Fixture layout, in one directory (fixtures/watch):
//
//	params.yaml               lists the rules refer to
//	<replay>.jsonl            a synthetic event stream
//	<replay>.expected.yaml    its answer key: every alert, by rule and key
//
// A replay whose name starts with "benign-" must raise no alert at all.
const (
	ParamsFile     = "params.yaml"
	replayExt      = ".jsonl"
	expectedExt    = ".expected.yaml"
	benignPrefix   = "benign-"
	answerKeyLimit = 10_000
)

// ExpectedAlert is one line of an answer key. Count is how many alerts the
// rule raises for that key in the replay.
type ExpectedAlert struct {
	Rule  string `yaml:"rule"`
	Key   string `yaml:"key"`
	Count int    `yaml:"count"`
}

// AnswerKey is a replay's expected alerts.
type AnswerKey struct {
	Alerts []ExpectedAlert `yaml:"alerts"`
}

// Replay is one event stream and its answer key.
type Replay struct {
	Name   string
	Events []Event
	Key    AnswerKey
}

// LoadReplays reads params.yaml and every replay in fsys, sorted by name.
func LoadReplays(fsys fs.FS) (*Params, []Replay, error) {
	raw, err := fs.ReadFile(fsys, ParamsFile)
	if err != nil {
		return nil, nil, fmt.Errorf("load params: %w", err)
	}
	params, err := ParseParams(raw)
	if err != nil {
		return nil, nil, err
	}
	names, err := fs.Glob(fsys, "*"+replayExt)
	if err != nil {
		return nil, nil, err
	}
	sort.Strings(names)
	var out []Replay
	for _, n := range names {
		name := strings.TrimSuffix(path.Base(n), replayExt)
		f, err := fsys.Open(n)
		if err != nil {
			return nil, nil, err
		}
		events, err := ReadEvents(f)
		_ = f.Close()
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", n, err)
		}
		r := Replay{Name: name, Events: events}
		raw, err := fs.ReadFile(fsys, name+expectedExt)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: every replay needs %s%s: %w", n, name, expectedExt, err)
		}
		if err := decodeStrict(raw, &r.Key); err != nil {
			return nil, nil, fmt.Errorf("%s%s: %w", name, expectedExt, err)
		}
		if len(r.Key.Alerts) > answerKeyLimit {
			return nil, nil, fmt.Errorf("%s%s: more than %d alerts", name, expectedExt, answerKeyLimit)
		}
		out = append(out, r)
	}
	return params, out, nil
}

// Result is the harness outcome for one replay.
type Result struct {
	Replay   string
	Alerts   int
	Problems []string
}

// Test runs every rule over every replay and checks:
//   - each replay's alerts match its answer key exactly (rule, key, count);
//   - each rule fires on every replay listed under fires, and stays quiet on
//     every replay listed under quiet;
//   - every replay a rule names exists;
//   - a "benign-" replay raises no alert, and at least one exists.
//
// It returns one Result per replay and a list of problems that belong to no
// single replay (such as a missing replay).
func Test(rules []Rule, params *Params, replays []Replay) ([]Result, []string, error) {
	var global []string
	byName := map[string]bool{}
	benign := 0
	for _, r := range replays {
		byName[r.Name] = true
		if strings.HasPrefix(r.Name, benignPrefix) {
			benign++
		}
	}
	if benign == 0 {
		global = append(global, "no benign- replay: every rule must be shown quiet on ordinary activity")
	}
	for _, rule := range rules {
		for _, n := range append(slices.Clone(rule.Replays.Fires), rule.Replays.Quiet...) {
			if !byName[n] {
				global = append(global, fmt.Sprintf("%s names replay %q, which does not exist", rule.ID, n))
			}
		}
	}

	var results []Result
	for _, rp := range replays {
		alerts, err := Run(rules, params, rp.Events)
		if err != nil {
			return nil, nil, fmt.Errorf("replay %s: %w", rp.Name, err)
		}
		res := Result{Replay: rp.Name, Alerts: len(alerts)}
		got := map[[2]string]int{}
		fired := map[string]bool{}
		for _, a := range alerts {
			got[[2]string{a.Rule, strings.ToLower(a.Key)}]++
			fired[a.Rule] = true
		}
		want := map[[2]string]int{}
		for _, e := range rp.Key.Alerts {
			want[[2]string{e.Rule, strings.ToLower(e.Key)}] += e.Count
		}
		for _, k := range sortedKeys(want) {
			if got[k] != want[k] {
				res.Problems = append(res.Problems, fmt.Sprintf("%s for %s: expected %d alerts, got %d", k[0], k[1], want[k], got[k]))
			}
		}
		for _, k := range sortedKeys(got) {
			if _, ok := want[k]; !ok {
				res.Problems = append(res.Problems, fmt.Sprintf("%s for %s: %d unexpected alerts", k[0], k[1], got[k]))
			}
		}
		for _, rule := range rules {
			if slices.Contains(rule.Replays.Fires, rp.Name) && !fired[rule.ID] {
				res.Problems = append(res.Problems, fmt.Sprintf("%s must fire on this replay, and did not", rule.ID))
			}
			if slices.Contains(rule.Replays.Quiet, rp.Name) && fired[rule.ID] {
				res.Problems = append(res.Problems, fmt.Sprintf("%s must stay quiet on this replay, and fired", rule.ID))
			}
		}
		if strings.HasPrefix(rp.Name, benignPrefix) && len(alerts) > 0 {
			res.Problems = append(res.Problems, fmt.Sprintf("benign replay raised %d alerts", len(alerts)))
		}
		results = append(results, res)
	}
	return results, global, nil
}

func sortedKeys(m map[[2]string]int) [][2]string {
	keys := make([][2]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i][0] != keys[j][0] {
			return keys[i][0] < keys[j][0]
		}
		return keys[i][1] < keys[j][1]
	})
	return keys
}
