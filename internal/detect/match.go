package detect

import (
	"slices"
	"sort"
	"strings"
	"time"
)

// Event is one audit record, normalized across tables.
type Event struct {
	Time      time.Time `json:"time"`
	Table     Table     `json:"table"`
	Operation string    `json:"operation"`
	Success   bool      `json:"success"`
	// ActorID is the acting user's or service principal's object ID;
	// ActorAppID the acting app's application ID, when an app acted.
	ActorID    string   `json:"actorId,omitempty"`
	ActorAppID string   `json:"actorAppId,omitempty"`
	ActorName  string   `json:"actorName,omitempty"`
	Targets    []string `json:"targets"`
}

// Alert is one firing of a rule.
type Alert struct {
	Rule    string    `json:"rule"`
	Actor   string    `json:"actor"`
	Start   time.Time `json:"start"`
	Targets int       `json:"targets"`
}

func (r Rule) matches(e Event) bool {
	if e.Table != r.Table || !e.Success {
		return false
	}
	if !slices.Contains(r.Operations, e.Operation) && (r.OperationContains == "" || !strings.Contains(e.Operation, r.OperationContains)) {
		return false
	}
	if len(r.Actors) > 0 && !slices.Contains(r.Actors, e.ActorID) && !slices.Contains(r.Actors, e.ActorAppID) {
		return false
	}
	if len(r.Targets) > 0 && !slices.ContainsFunc(e.Targets, func(t string) bool { return slices.Contains(r.Targets, t) }) {
		return false
	}
	return true
}

func actor(e Event) string {
	if e.ActorID != "" {
		return e.ActorID
	}
	return e.ActorAppID
}

// Match evaluates r over events the way its KQL does: every matching event
// alerts, or with a threshold, the targets are summed per actor in each
// Window bin (bins start at whole multiples of Window, like KQL's bin()).
func (r Rule) Match(events []Event) []Alert {
	var out []Alert
	type key struct {
		actor string
		bin   time.Time
	}
	sums := map[key]int{}
	for _, e := range events {
		if !r.matches(e) {
			continue
		}
		if r.Threshold == 0 {
			out = append(out, Alert{Rule: r.ID, Actor: actor(e), Start: e.Time, Targets: len(e.Targets)})
			continue
		}
		sums[key{actor(e), e.Time.UTC().Truncate(Window)}] += len(e.Targets)
	}
	for k, n := range sums {
		if n >= r.Threshold {
			out = append(out, Alert{Rule: r.ID, Actor: k.actor, Start: k.bin, Targets: n})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Start.Equal(out[j].Start) {
			return out[i].Start.Before(out[j].Start)
		}
		return out[i].Actor < out[j].Actor
	})
	return out
}
