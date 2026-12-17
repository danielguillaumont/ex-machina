package detect

import (
	"fmt"
	"time"
)

// SampleStart is when every sample log begins: the hour the Stryker wipes
// started, as reported (05:00 UTC, 11 Mar 2026).
var SampleStart = time.Date(2026, 3, 11, 5, 0, 0, 0, time.UTC)

// Unwatched is an object ID that no rule watches.
const Unwatched = "00000000-0000-4000-8000-000000000bad"

// Samples returns a synthetic log that must fire r and one that must not.
// The quiet log holds the near misses: an unwatched actor or target, a
// failed action, another operation and, for threshold rules, one device
// short in one bin and the full count split across two bins.
func (r Rule) Samples() (fire, quiet []Event) {
	op := r.sampleOp()
	at := func(m int) time.Time { return SampleStart.Add(time.Duration(m) * time.Minute) }
	ev := func(m int, actor, target string) Event {
		return Event{Time: at(m), Table: r.Table, Operation: op, Success: true, ActorID: actor, Targets: []string{target}}
	}
	actor, target := Unwatched, Unwatched
	if len(r.Actors) > 0 {
		actor = r.Actors[0]
	}
	if len(r.Targets) > 0 {
		target = r.Targets[0]
	}
	if r.Threshold > 0 {
		for i := range r.Threshold {
			fire = append(fire, ev(i%int(Window/time.Minute), actor, deviceID(i)))
		}
		for i := range r.Threshold - 1 {
			quiet = append(quiet, ev(10, actor, deviceID(i)))
		}
		// Half before a bin edge, half after: two bins, neither full.
		for i := range r.Threshold {
			quiet = append(quiet, ev(19+2*(i%2), actor, deviceID(i)))
		}
	} else {
		fire = append(fire, ev(0, actor, target))
	}
	off := ev(30, Unwatched, target)
	if len(r.Actors) == 0 {
		off = ev(30, actor, Unwatched)
	}
	failed := ev(31, actor, target)
	failed.Success = false
	other := ev(32, actor, target)
	other.Operation = "Update user"
	if r.Table == IntuneAudit {
		other.Operation = "syncDevice ManagedDevice"
	}
	quiet = append(quiet, off, failed, other)
	for i := range r.Threshold {
		quiet = append(quiet, ev(33, Unwatched, deviceID(i)))
	}
	return fire, quiet
}

func (r Rule) sampleOp() string {
	if len(r.Operations) > 0 {
		return r.Operations[0]
	}
	// The en dash form reported in logs (V-031).
	return "Update application \u2013 " + r.OperationContains
}

func deviceID(i int) string {
	return fmt.Sprintf("00000000-0000-4000-8000-%012d", i)
}
