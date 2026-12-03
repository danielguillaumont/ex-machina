package reach

import (
	"math/rand/v2"
	"testing"
)

func setOf(idx ...int) Set {
	var s Set
	for _, i := range idx {
		s.Add(i)
	}
	return s
}

// TestUnionWithMatchesUnion: the in-place union gives the same set as
// Union, and never writes into the set it reads from.
func TestUnionWithMatchesUnion(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for n := 0; n < 200; n++ {
		var a, b []int
		for i := r.IntN(20); i > 0; i-- {
			a = append(a, r.IntN(500))
		}
		for i := r.IntN(20); i > 0; i-- {
			b = append(b, r.IntN(500))
		}
		sa, sb := setOf(a...), setOf(b...)
		want := sa.Union(sb)
		got := setOf(a...)
		got.UnionWith(sb)
		if got.Len() != want.Len() || got.Intersect(want).Len() != want.Len() {
			t.Fatalf("UnionWith(%v, %v) = %d devices, Union = %d", a, b, got.Len(), want.Len())
		}
		before := sb.Len()
		got.Add(999)
		if sb.Has(999) || sb.Len() != before {
			t.Fatal("UnionWith shares memory with its argument")
		}
		var empty Set
		empty.UnionWith(sb)
		empty.Add(1000)
		if sb.Has(1000) {
			t.Fatal("UnionWith into an empty set shares memory with its argument")
		}
	}
}
