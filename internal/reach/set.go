// Package reach answers "who can destroy how many devices, and how?".
//
// It turns a snapshot into device sets per role assignment, grants per
// holder (principal or group), escalation edges, and bounded paths from every
// principal to every capability, each with device counts and a score.
// BUILD_PLAN.md §1.9; the rules are written out in docs/methodology.md.
package reach

import "math/bits"

// Set is a set of devices, as indexes into a Fleet. The zero value is empty.
type Set struct{ w []uint64 }

func (s *Set) grow(n int) {
	if len(s.w) < n {
		s.w = append(s.w, make([]uint64, n-len(s.w))...)
	}
}

// Add inserts device i.
func (s *Set) Add(i int) {
	s.grow(i/64 + 1)
	s.w[i/64] |= 1 << (uint(i) % 64)
}

// Has reports whether device i is in the set.
func (s Set) Has(i int) bool {
	return i/64 < len(s.w) && s.w[i/64]&(1<<(uint(i)%64)) != 0
}

// Union returns s ∪ o.
func (s Set) Union(o Set) Set {
	n := max(len(s.w), len(o.w))
	out := Set{w: make([]uint64, n)}
	copy(out.w, s.w)
	for i, x := range o.w {
		out.w[i] |= x
	}
	return out
}

// UnionWith adds every device of o to s, in place. s never shares memory
// with o afterwards.
func (s *Set) UnionWith(o Set) {
	s.grow(len(o.w))
	for i, x := range o.w {
		s.w[i] |= x
	}
}

// Intersect returns s ∩ o.
func (s Set) Intersect(o Set) Set {
	n := min(len(s.w), len(o.w))
	out := Set{w: make([]uint64, n)}
	for i := 0; i < n; i++ {
		out.w[i] = s.w[i] & o.w[i]
	}
	return out
}

// Len returns the number of devices in the set.
func (s Set) Len() int {
	n := 0
	for _, x := range s.w {
		n += bits.OnesCount64(x)
	}
	return n
}

// Each calls fn for every device index in ascending order.
func (s Set) Each(fn func(int)) {
	for wi, x := range s.w {
		for x != 0 {
			b := bits.TrailingZeros64(x)
			fn(wi*64 + b)
			x &= x - 1
		}
	}
}

// Equal reports whether both sets hold the same devices.
func (s Set) Equal(o Set) bool {
	n := max(len(s.w), len(o.w))
	for i := 0; i < n; i++ {
		var a, b uint64
		if i < len(s.w) {
			a = s.w[i]
		}
		if i < len(o.w) {
			b = o.w[i]
		}
		if a != b {
			return false
		}
	}
	return true
}
