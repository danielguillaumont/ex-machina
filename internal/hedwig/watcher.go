// Package hedwig is Session 2's canary watcher (BUILD_PLAN.md §2.6), the
// read-only half only:
//   - the cloud watcher reads canary devices' remote-action state from
//     Microsoft Graph (GET only, through internal/graphhttp) and raises an
//     alert when any remote action appears on a canary, when a canary
//     disappears, or when the watcher itself goes quiet;
//   - the agent half parses Windows event log exports for MDM activity.
//
// Creating canaries, enrolling devices and anything else that writes is out
// of scope here; it belongs to exmachina-lab under ADR-019 to ADR-021.
package hedwig

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
)

// Action states, from Graph's actionState enum (Microsoft Learn, v1.0 and
// beta, page dated 2024-08-01): none, pending, canceled, active, done,
// failed and notSupported.
//
// Only states that are documented as finished make an old action history.
// Anything else, including a value Graph adds later, counts as live.
var finishedStates = []string{"none", "canceled", "done", "failed", "notSupported"}

// ActionResult is one remote action as Graph reports it on a device
// (deviceActionResult: actionName, actionState, startDateTime,
// lastUpdatedDateTime).
//
// The watcher does not classify Name. Graph documents actionName as a free
// string with no list of values, so which names mean wipe, retire or delete
// is not known (docs/verify-list.md V2-002). A canary has no legitimate
// remote actions, so every new action on one is an alert, and the alert
// quotes the name.
type ActionResult struct {
	Name    string    `json:"name"`
	State   string    `json:"state"`
	Started time.Time `json:"started"`
	Updated time.Time `json:"updated"`
}

// Poll is one read of one canary.
type Poll struct {
	Time   time.Time `json:"time"`
	Device string    `json:"device"` // canary device ID
	// Gone is true when Graph answered 404: the device record is deleted.
	Gone bool `json:"gone,omitempty"`
	// Error is a failed read (throttling, network). It does not count as a
	// heartbeat.
	Error   string         `json:"error,omitempty"`
	Actions []ActionResult `json:"actions,omitempty"`
}

// Canary is one watched device.
type Canary struct {
	ID   string `yaml:"id" json:"id"`
	Name string `yaml:"name" json:"name"`
}

// Config is the watcher's input: the canaries and how often each must be
// read successfully.
type Config struct {
	Canaries  []Canary      `yaml:"canaries"`
	Heartbeat time.Duration `yaml:"-"`
	// Started is when watching began. Destructive actions that finished
	// before it are the canary's history, not an alert.
	Started time.Time `yaml:"-"`
}

// Alert IDs.
const (
	AlertCanaryAction   = "EXM-H-001" // any remote action on a canary, such as a wipe
	AlertCanaryGone     = "EXM-H-002" // the canary's device record was deleted
	AlertWatcherSilent  = "EXM-H-003" // no successful read within the heartbeat
	AlertAgentSawAction = "EXM-H-004" // the on-device agent logged MDM wipe or reset activity
)

// Alert is one watcher or agent alert.
type Alert struct {
	ID      string    `json:"id"`
	Time    time.Time `json:"time"`
	Device  string    `json:"device"`
	Details string    `json:"details"`
}

// Evaluate replays polls in time order and returns the alerts, as of now.
// Each remote action (by device, name and start time) alerts once, on the
// first poll that shows it. An action that is already finished, and last
// changed before cfg.Started, is history. A silent
// canary alerts once per silence, at the moment the heartbeat ran out.
func Evaluate(cfg Config, polls []Poll, now time.Time) ([]Alert, error) {
	if cfg.Heartbeat <= 0 {
		return nil, fmt.Errorf("heartbeat must be positive")
	}
	known := map[string]Canary{}
	for _, c := range cfg.Canaries {
		known[c.ID] = c
	}
	sorted := slices.Clone(polls)
	slices.SortStableFunc(sorted, func(a, b Poll) int { return a.Time.Compare(b.Time) })

	var out []Alert
	seen := map[string]bool{}
	gone := map[string]bool{}
	last := map[string]time.Time{}
	for _, c := range cfg.Canaries {
		last[c.ID] = cfg.Started
	}
	silent := func(id string, upTo time.Time) {
		// Every heartbeat that ran out between the last good read and upTo.
		deadline := last[id].Add(cfg.Heartbeat)
		if !deadline.After(upTo) {
			out = append(out, Alert{ID: AlertWatcherSilent, Time: deadline, Device: known[id].Name,
				Details: fmt.Sprintf("no successful read since %s (heartbeat %s)", last[id].UTC().Format(time.RFC3339), cfg.Heartbeat)})
		}
	}
	for _, p := range sorted {
		c, ok := known[p.Device]
		if !ok {
			return nil, fmt.Errorf("poll for %q, which is not a canary", p.Device)
		}
		if p.Error != "" {
			continue // a failed read is not a heartbeat
		}
		silent(p.Device, p.Time)
		last[p.Device] = p.Time
		if p.Gone {
			if !gone[p.Device] {
				gone[p.Device] = true
				out = append(out, Alert{ID: AlertCanaryGone, Time: p.Time, Device: c.Name, Details: "the device record no longer exists (404)"})
			}
			continue
		}
		for _, a := range p.Actions {
			key := p.Device + "|" + strings.ToLower(a.Name) + "|" + a.Started.UTC().Format(time.RFC3339Nano)
			if seen[key] {
				continue
			}
			seen[key] = true
			if slices.Contains(finishedStates, a.State) && a.Updated.Before(cfg.Started) {
				continue // finished before we started watching: history
			}
			out = append(out, Alert{ID: AlertCanaryAction, Time: p.Time, Device: c.Name,
				Details: fmt.Sprintf("remote action %q %s, started %s", a.Name, a.State, a.Started.UTC().Format(time.RFC3339))})
		}
	}
	for _, c := range cfg.Canaries {
		if !gone[c.ID] {
			silent(c.ID, now)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time.Before(out[j].Time) })
	return out, nil
}
