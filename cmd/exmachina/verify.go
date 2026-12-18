package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/danielguillaumont/ex-machina/internal/bluebook"
	"github.com/danielguillaumont/ex-machina/internal/catalog"
	"github.com/danielguillaumont/ex-machina/internal/findings"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

// runVerify checks each fixture against its answer key through the same
// path a real run takes: replay into a snapshot, seal it, analyze it, and
// read the findings back. Any miss, extra finding or count mismatch fails
// (BUILD_PLAN.md §1.14).
func runVerify(ctx context.Context, opts *globalOptions, dirs []string) error {
	ew := &errWriter{w: opts.stdout}
	failed := 0
	for _, dir := range dirs {
		r, err := verifyFixture(ctx, opts, dir)
		problems, n := r.problems, len(r.got)
		if err != nil {
			return fmt.Errorf("verify %s: %w", dir, err)
		}
		if len(problems) == 0 {
			ew.printf("PASS %s (%d findings)\n", filepath.Base(dir), n)
			continue
		}
		failed++
		ew.printf("FAIL %s (%d problems)\n", filepath.Base(dir), len(problems))
		for _, p := range problems {
			ew.printf("  %s\n", p)
		}
	}
	if ew.err != nil {
		return ew.err
	}
	if failed > 0 {
		return withCode(exitFindings, fmt.Errorf("%d of %d fixtures do not match their answer keys", failed, len(dirs)))
	}
	return nil
}

// fixtureRun is one fixture's analysis next to its answer key.
type fixtureRun struct {
	key      *bluebook.AnswerKey
	got      []bluebook.Expectation
	problems []string
}

func verifyFixture(ctx context.Context, opts *globalOptions, dir string) (fixtureRun, error) {
	var problems []string
	key, err := bluebook.LoadAnswerKey(filepath.Join(dir, bluebook.AnswerKeyFile))
	if err != nil {
		return fixtureRun{}, err
	}
	tmp, err := os.MkdirTemp("", "exmachina-verify-")
	if err != nil {
		return fixtureRun{}, err
	}
	defer func() { _ = os.RemoveAll(tmp) }()

	src, err := openReplay(dir, "")
	if err != nil {
		return fixtureRun{}, err
	}
	if err := src.loadFiles("", "", dir); err != nil {
		return fixtureRun{}, err
	}
	st, err := store.Create(ctx, filepath.Join(tmp, "fixture"+store.Extension))
	if err != nil {
		return fixtureRun{}, err
	}
	defer func() { _ = st.Close() }()
	res, _, err := collectInto(ctx, opts, src, st)
	if err != nil {
		return fixtureRun{}, err
	}
	if res.Partial() {
		problems = append(problems, "partial collection: "+strings.Join(res.Failed(), ", ")+" failed")
	}
	a, err := analyzeSnapshot(ctx, st, key.Threshold)
	if err != nil {
		return fixtureRun{}, err
	}
	if a.Fleet.Devices != key.Fleet.Devices || a.Fleet.Personal != key.Fleet.Personal {
		problems = append(problems, fmt.Sprintf("fleet: %d devices (%d personal), answer key %d (%d)",
			a.Fleet.Devices, a.Fleet.Personal, key.Fleet.Devices, key.Fleet.Personal))
	}
	got := expectations(a.Findings)
	return fixtureRun{key: key, got: got, problems: append(problems, key.Check(got)...)}, nil
}

func expectations(fs []findings.Finding) []bluebook.Expectation {
	out := make([]bluebook.Expectation, 0, len(fs))
	for _, f := range fs {
		out = append(out, bluebook.Expectation{ID: f.ID, Principal: f.Principal, Capability: f.Capability, Role: f.Role, Target: f.Target,
			Devices: f.Devices, Personal: f.Personal, Detail: f.Detail})
	}
	return out
}

// evaluateFixtures analyzes each fixture and scores it against its answer
// key. failed counts fixtures that do not match their key.
func evaluateFixtures(ctx context.Context, opts *globalOptions, dirs []string) (*bluebook.Evaluation, int, error) {
	cat, err := catalog.Default()
	if err != nil {
		return nil, 0, err
	}
	ids := make([]string, 0, len(cat.Findings))
	for id := range cat.Findings {
		ids = append(ids, id)
	}
	var results []bluebook.FixtureResult
	failed := 0
	for _, dir := range dirs {
		r, err := verifyFixture(ctx, opts, dir)
		if err != nil {
			return nil, 0, fmt.Errorf("evaluate %s: %w", dir, err)
		}
		if len(r.problems) > 0 {
			failed++
		}
		results = append(results, bluebook.FixtureResult{Name: filepath.Base(dir), Key: r.key, Got: r.got})
	}
	return bluebook.Evaluate(results, ids), failed, nil
}
