package findings

// Metamorphic and sensitivity tests over the BlueBook fixtures. They need no
// answer key: see internal/reach/metamorphic_test.go.

import (
	"fmt"
	"math"
	"math/rand/v2"
	"slices"
	"sort"
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/bluebook"
	"github.com/danielguillaumont/ex-machina/internal/catalog"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

func fixtureDirsT(t *testing.T) []string {
	t.Helper()
	dirs, err := bluebook.Dirs(fixturesRoot)
	if err != nil {
		t.Fatal(err)
	}
	return dirs
}

func count(fs []Finding, id string) int {
	n := 0
	for _, f := range fs {
		if f.ID == id {
			n++
		}
	}
	return n
}

// Adding an MAA access policy is a brake. Whatever its type and approver
// group, it never adds an unprotected-reach finding (EXM-R-001) and never
// raises a principal's score. It may add Four Eyes findings about the new
// policy's approvers; that is expected.
func TestMetamorphicMAAPolicyIsABrake(t *testing.T) {
	cat := mustCatalog(t)
	var types []string
	for k := range cat.MAAPolicyTypes {
		types = append(types, k)
	}
	sort.Strings(types)
	for _, dir := range fixtureDirsT(t) {
		base := fixtureSnapshot(t, dir)
		before := Analyze(base, cat, Options{Threshold: 0.1})
		scores := map[string]float64{}
		for _, r := range before.Doomsday {
			scores[r.PrincipalID] = r.Score
		}
		for i, typ := range types {
			s := *base
			s.MAAPolicies = append(slices.Clone(base.MAAPolicies), store.MAAPolicy{
				ID: fmt.Sprintf("metamorphic-maa-%d", i), DisplayName: "New policy", PolicyType: typ, ApproverGroupIDs: approverGroup(base)})
			after := Analyze(&s, cat, Options{Threshold: 0.1})
			if b, a := count(before.Findings, ReachUnprotected), count(after.Findings, ReachUnprotected); a > b {
				t.Errorf("%s: a %s policy raised %s from %d to %d", dir, typ, ReachUnprotected, b, a)
			}
			for _, r := range after.Doomsday {
				if r.Score > scores[r.PrincipalID]+1e-9 {
					t.Errorf("%s: a %s policy raised %s's score from %.1f to %.1f", dir, typ, r.Principal, scores[r.PrincipalID], r.Score)
				}
			}
		}
	}
}

func approverGroup(s *store.Snapshot) []string {
	if len(s.Groups) == 0 {
		return []string{"metamorphic-approvers"}
	}
	return []string{s.Groups[0].ID}
}

// Scoring sensitivity (docs/methodology.md section 5). The weights in
// catalogs/scoring.yaml are a judgement, not a measurement, so the ranking
// must not hang on their exact values. Each weight is scaled by a random
// factor between 0.8 and 1.2, the set is renormalized to sum to 1, and the
// doomsday list is ranked again, 200 times per fixture.
//
// Two properties must hold, and the measured margins are logged:
//   - The top 3 never change (ties at the cut may swap).
//   - Two principals swap places only if their scores were close: the
//     largest gap ever overturned is at most maxOverturn points out of 100.
//     Near-ties further down the list do swap, and the report says so.
func TestScoringSensitivity(t *testing.T) {
	const runs, top, spread, maxOverturn = 200, 3, 0.2, 5.0
	cat := mustCatalog(t)
	for _, dir := range fixtureDirsT(t) {
		snap := fixtureSnapshot(t, dir)
		base := Analyze(snap, cat, Options{Threshold: 0.1})
		want := topSet(base.Doomsday, top)
		worstTau, worstGap := 1.0, 0.0
		for seed := range uint64(runs) {
			rng := rand.New(rand.NewPCG(seed, 3))
			c := *cat
			c.Weights = perturb(rng, cat.Weights, spread)
			got := Analyze(snap, &c, Options{Threshold: 0.1})
			if !sameTop(want, got.Doomsday, top) {
				t.Fatalf("%s, seed %d, weights %+v: the top %d changed from %v to %v",
					dir, seed, c.Weights, top, keys(want), ids(got.Doomsday, top))
			}
			worstTau = math.Min(worstTau, kendallTau(base.Doomsday, got.Doomsday))
			worstGap = math.Max(worstGap, overturnedGap(base.Doomsday, got.Doomsday))
		}
		t.Logf("%s: %d principals; top %d stable in %d runs; largest gap overturned %.1f points; lowest Kendall tau %.3f",
			dir, len(base.Doomsday), top, runs, worstGap, worstTau)
		if worstGap > maxOverturn {
			t.Errorf("%s: a %.1f-point lead was overturned by a ±%.0f%% weight change (limit %.1f)", dir, worstGap, spread*100, maxOverturn)
		}
	}
}

// overturnedGap returns the largest score gap in a whose order b reverses.
func overturnedGap(a, b []Rank) float64 {
	pos := map[string]float64{}
	for _, r := range b {
		pos[r.PrincipalID] = r.Score
	}
	worst := 0.0
	for i := range a {
		for j := i + 1; j < len(a); j++ {
			if gap := a[i].Score - a[j].Score; gap > 1e-9 && pos[a[i].PrincipalID] < pos[a[j].PrincipalID]-1e-9 {
				worst = math.Max(worst, gap)
			}
		}
	}
	return worst
}

func perturb(rng *rand.Rand, w catalog.Weights, spread float64) catalog.Weights {
	f := func(x float64) float64 { return x * (1 - spread + 2*spread*rng.Float64()) }
	p := catalog.Weights{BlastShare: f(w.BlastShare), Personal: f(w.Personal), NoBrake: f(w.NoBrake),
		Standing: f(w.Standing), AppOnly: f(w.AppOnly), Closeness: f(w.Closeness)}
	sum := p.BlastShare + p.Personal + p.NoBrake + p.Standing + p.AppOnly + p.Closeness
	return catalog.Weights{BlastShare: p.BlastShare / sum, Personal: p.Personal / sum, NoBrake: p.NoBrake / sum,
		Standing: p.Standing / sum, AppOnly: p.AppOnly / sum, Closeness: p.Closeness / sum}
}

// topSet returns the principals that rank in the top n, widened to include
// every principal tied with the n-th score.
func topSet(rs []Rank, n int) map[string]bool {
	out := map[string]bool{}
	if len(rs) == 0 {
		return out
	}
	n = min(n, len(rs))
	cut := rs[n-1].Score
	for _, r := range rs {
		if r.Score >= cut-1e-9 {
			out[r.PrincipalID] = true
		}
	}
	return out
}

// sameTop reports whether the top n of rs are all in want, allowing ties
// at the cut.
func sameTop(want map[string]bool, rs []Rank, n int) bool {
	got := topSet(rs, n)
	for id := range got {
		if !want[id] {
			// A principal tied at the cut in the new ranking may be one
			// that was just below it; only a strict top-n entry counts.
			if i := slices.IndexFunc(rs, func(r Rank) bool { return r.PrincipalID == id }); i < n && rs[i].Score > rs[min(n, len(rs))-1].Score+1e-9 {
				return false
			}
		}
	}
	for id := range want {
		if !got[id] && len(want) <= n {
			return false
		}
	}
	return true
}

// kendallTau compares two rankings of the same principals: 1 means the
// same order, 0 unrelated, -1 reversed. Pairs tied in either ranking are
// skipped.
func kendallTau(a, b []Rank) float64 {
	pos := map[string]float64{}
	for _, r := range b {
		pos[r.PrincipalID] = r.Score
	}
	var concordant, discordant float64
	for i := range a {
		for j := i + 1; j < len(a); j++ {
			da := a[i].Score - a[j].Score
			db := pos[a[i].PrincipalID] - pos[a[j].PrincipalID]
			switch {
			case math.Abs(da) < 1e-9 || math.Abs(db) < 1e-9:
			case (da > 0) == (db > 0):
				concordant++
			default:
				discordant++
			}
		}
	}
	if concordant+discordant == 0 {
		return 1
	}
	return (concordant - discordant) / (concordant + discordant)
}

func keys(m map[string]bool) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func ids(rs []Rank, n int) []string {
	var out []string
	for i := 0; i < n && i < len(rs); i++ {
		out = append(out, rs[i].PrincipalID)
	}
	return out
}
