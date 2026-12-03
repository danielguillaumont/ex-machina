package hedwig

import (
	"bytes"
	"testing"
)

// The agent's event export and Graph's device body are untrusted input.
// Neither parser may panic, and what they accept must be well formed.

func FuzzParseEvents(f *testing.F) {
	f.Add([]byte(ev("400")))
	f.Add([]byte(`<?xml version="1.0"?><!-- x -->` + ev("1") + ev("2")))
	f.Add([]byte(`<Event><System/></Event>`))
	f.Add([]byte(`<!DOCTYPE e [<!ENTITY a "aaaa">]><Event/>`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		evs, err := ParseEvents(bytes.NewReader(raw))
		if err != nil {
			return
		}
		for _, e := range evs {
			if e.Provider == "" || e.Channel == "" || e.Time.IsZero() || e.Data == nil {
				t.Fatalf("accepted an incomplete event: %+v", e)
			}
		}
	})
}

func FuzzParseDevice(f *testing.F) {
	f.Add([]byte(device1))
	f.Add([]byte(`{"id":"` + id1 + `"}`))
	f.Add([]byte(`{"id":"` + id1 + `","deviceActionResults":null}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		got, err := ParseDevice(raw, id1)
		if err != nil {
			return
		}
		for _, a := range got {
			if a.Name == "" || a.Started.IsZero() {
				t.Fatalf("accepted an incomplete action: %+v", a)
			}
		}
	})
}
