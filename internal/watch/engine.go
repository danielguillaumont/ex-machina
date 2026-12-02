package watch

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
)

// Params holds the tenant-specific lists rules refer to, such as the MAA
// approver groups or the canary devices. Later they can come from a
// snapshot; for now they are a YAML file.
type Params struct {
	Lists map[string][]string `yaml:"lists"`
}

// ParseParams reads a params file. Unknown keys are an error.
func ParseParams(raw []byte) (*Params, error) {
	var p Params
	if err := decodeStrict(raw, &p); err != nil {
		return nil, fmt.Errorf("params: %w", err)
	}
	for name, vals := range p.Lists {
		if !listName.MatchString(name) {
			return nil, fmt.Errorf("params: list name %q", name)
		}
		if slices.Contains(vals, "") {
			return nil, fmt.Errorf("params: list %s has an empty value", name)
		}
	}
	return &p, nil
}

// Alert is one firing of a rule.
type Alert struct {
	Rule string `json:"rule"`
	// Time is the time of the event that fired the rule.
	Time time.Time `json:"time"`
	// Key is the actor for a single-event rule, or the threshold's By value.
	Key string `json:"key"`
	// Count is the number of events behind the alert: 1, or the threshold.
	Count int `json:"count"`
	// First is the time of the earliest of those events.
	First time.Time `json:"first"`
}

// Run evaluates every rule over events and returns the alerts in time order,
// then by rule ID. Events are sorted by time first (stable, so events with
// the same time keep their order).
//
// A threshold rule fires when Count matching events with the same By value
// fall within Window of each other (both ends inclusive). Those events are
// then used up: the next alert for that key needs Count new events.
func Run(rules []Rule, params *Params, events []Event) ([]Alert, error) {
	if params == nil {
		params = &Params{}
	}
	for _, r := range rules {
		for _, l := range r.Lists() {
			if _, ok := params.Lists[l]; !ok {
				return nil, fmt.Errorf("rule %s needs list %q, which the params file does not define", r.ID, l)
			}
		}
	}
	sorted := slices.Clone(events)
	slices.SortStableFunc(sorted, func(a, b Event) int { return a.Time.Compare(b.Time) })

	var out []Alert
	for _, r := range rules {
		windows := map[string][]time.Time{}
		for _, e := range sorted {
			if e.Log != r.Log || !r.matches(e, params) {
				continue
			}
			if r.Threshold == nil {
				out = append(out, Alert{Rule: r.ID, Time: e.Time, Key: e.Actor, Count: 1, First: e.Time})
				continue
			}
			key := strings.ToLower(e.Field(r.Threshold.By))
			windows[key] = append(windows[key], e.Time)
			w := windows[key]
			// Drop events older than the window, measured back from this one.
			start := e.Time.Add(-time.Duration(r.Threshold.Window))
			for len(w) > 0 && w[0].Before(start) {
				w = w[1:]
			}
			if len(w) >= r.Threshold.Count {
				out = append(out, Alert{Rule: r.ID, Time: e.Time, Key: e.Field(r.Threshold.By), Count: len(w), First: w[0]})
				w = nil
			}
			windows[key] = w
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if !out[i].Time.Equal(out[j].Time) {
			return out[i].Time.Before(out[j].Time)
		}
		return out[i].Rule < out[j].Rule
	})
	return out, nil
}

func (r *Rule) matches(e Event, p *Params) bool {
	for _, c := range r.Where {
		if !c.holds(e.Field(c.Field), p) {
			return false
		}
	}
	return true
}

func (c Cond) holds(v string, p *Params) bool {
	in := func(vals []string) bool {
		return slices.ContainsFunc(vals, func(x string) bool { return strings.EqualFold(x, v) })
	}
	switch c.Op {
	case OpEquals:
		return strings.EqualFold(v, c.Value)
	case OpNotEquals:
		return !strings.EqualFold(v, c.Value)
	case OpIn:
		return in(c.Values)
	case OpNotIn:
		return !in(c.Values)
	case OpPrefix:
		return strings.HasPrefix(strings.ToLower(v), strings.ToLower(c.Value))
	case OpContains:
		return strings.Contains(strings.ToLower(v), strings.ToLower(c.Value))
	case OpInList:
		return in(p.Lists[c.List])
	case OpNotInList:
		return !in(p.Lists[c.List])
	}
	return false
}
