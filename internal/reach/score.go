package reach

import (
	"math"

	"github.com/danielguillaumont/ex-machina/internal/catalog"
)

// Score rates a path from 0 to 100 with the weights in catalogs/scoring.yaml
// (BUILD_PLAN.md §1.9, docs/methodology.md section 5). It is rounded to one
// decimal place so reports are stable across platforms.
func Score(w catalog.Weights, p Path, fleet int) float64 {
	blast := 0.0
	if fleet > 0 {
		blast = math.Log10(1+float64(p.DeviceCount)) / math.Log10(1+float64(fleet))
	}
	steps := max(len(p.Steps), 1)
	x := w.BlastShare*blast +
		w.Personal*b2f(p.Personal > 0) +
		w.NoBrake*b2f(len(p.ProtectedBy) == 0) +
		w.Standing*b2f(p.Standing) +
		w.AppOnly*b2f(!p.RequiresHumanSignIn) +
		w.Closeness/float64(steps)
	x = min(max(x, 0), 1)
	return math.Round(1000*x) / 10
}

func b2f(b bool) float64 {
	if b {
		return 1
	}
	return 0
}
