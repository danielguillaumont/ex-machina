package bluebook

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Seeds come from the committed fixtures, so every fuzz run starts from
// real shapes.
func seedFixtures(f *testing.F, file string) {
	f.Helper()
	dirs, _ := filepath.Glob(filepath.Join("..", "..", "fixtures", "bluebook-*"))
	for _, d := range dirs {
		if raw, err := os.ReadFile(filepath.Join(d, file)); err == nil {
			f.Add(raw)
		}
	}
}

// FuzzSpec: tenant.yaml of any shape. Parsing, resolving and rendering
// never panic; a spec that resolves renders deterministically.
func FuzzSpec(f *testing.F) {
	seedFixtures(f, SpecFile)
	f.Add([]byte("name: x\ndomain: x.test\nusers: [{key: \"u{1..3}\"}]\n"))
	f.Add([]byte("name: x\ndomain: x.test\ndevices: [{names: \"D-{0001..0000}\"}]\n"))
	f.Add([]byte("name: x\ndomain: x.test\ngroups: [{key: g, members: [g]}]\n"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		s, err := ParseSpec(raw)
		if err != nil {
			return
		}
		if expansionTooLarge(s) {
			t.Skip() // a valid spec for a huge tenant: not a parser bug
		}
		tn, err := Resolve(s)
		if err != nil {
			return
		}
		a, err := tn.Render()
		if err != nil {
			return
		}
		b, err := tn.Render()
		if err != nil || len(a) != len(b) {
			t.Fatalf("render is not deterministic: %v", err)
		}
		for k, v := range a {
			if string(b[k]) != string(v) {
				t.Fatalf("render of %s is not deterministic", k)
			}
		}
	})
}

// expansionTooLarge bounds what one fuzz input may ask the generator to
// build, so the fuzzer explores parsing rather than allocating. It reads the
// ranges without expanding them.
func expansionTooLarge(s *Spec) bool {
	var patterns []string
	for _, d := range s.Devices {
		patterns = append(patterns, d.Names)
	}
	for _, u := range s.Users {
		patterns = append(patterns, u.Key)
	}
	n := 0
	for _, p := range patterns {
		m := rangeRe.FindStringSubmatch(p)
		if m == nil {
			n++
			continue
		}
		lo, err1 := strconv.Atoi(m[1])
		hi, err2 := strconv.Atoi(m[2])
		if err1 != nil || err2 != nil || hi-lo > 5000 || hi-lo < 0 {
			return true
		}
		n += hi - lo + 1
	}
	return n > 5000
}

// FuzzAnswerKey: answer-key.yaml of any shape.
func FuzzAnswerKey(f *testing.F) {
	seedFixtures(f, "answer-key.yaml")
	f.Add([]byte("fixture: x\nmust_find:\n  - { id: EXM-R-001, principal: a }\n  - { id: EXM-R-001, principal: a }\n"))
	f.Add([]byte("fixture: x\nmust_find:\n  - { id: EXM-X-1 }\n"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		k, err := ParseAnswerKey(raw, "fuzz")
		if err != nil {
			return
		}
		// Checking the key against its own must-find list never panics, and
		// reports nothing missing.
		for _, p := range k.Check(k.MustFind) {
			if strings.HasPrefix(p, "missing") {
				t.Fatalf("a key misses its own expectation: %s", p)
			}
		}
	})
}
