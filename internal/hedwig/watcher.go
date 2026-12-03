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
// first poll that shows it. An action is history, and does not alert, only
// when it is in a documented finished state and both its start and its
// last update are known and before cfg.Started. Anything less certain
// alerts. A canary that answers 404 alerts each time it disappears. A
// silent canary alerts once per silence, at the moment the heartbeat ran
// out. Device IDs compare case-insensitively.
func Evaluate(cfg Config, polls []Poll, now time.Time) ([]Alert, error) {
	switch {
	case cfg.Heartbeat <= 0:
		return nil, fmt.Errorf("heartbeat must be positive")
	case cfg.Started.IsZero():
		return nil, fmt.Errorf("the watch start time is required")
	case now.Before(cfg.Started):
		return nil, fmt.Errorf("now (%s) is before the watch started (%s)", now.UTC().Format(time.RFC3339), cfg.Started.UTC().Format(time.RFC3339))
	}
	if len(cfg.Canaries) == 0 {
		return nil, fmt.Errorf("no canaries to watch")
	}
	known := map[string]Canary{}
	names := map[string]bool{}
	ids := make([]string, 0, len(cfg.Canaries))
	for _, c := range cfg.Canaries {
		id := strings.ToLower(c.ID)
		if _, dup := known[id]; dup {
			return nil, fmt.Errorf("canary %q is listed twice", c.ID)
		}
		// Alerts name the canary, so two canaries with one name would be
		// indistinguishable in them.
		if n := strings.ToLower(c.Name); c.Name == "" || names[n] {
			return nil, fmt.Errorf("canary %q needs a name of its own", c.ID)
		}
		known[id] = c
		names[strings.ToLower(c.Name)] = true
		ids = append(ids, id)
	}
	sorted := slices.Clone(polls)
	slices.SortStableFunc(sorted, func(a, b Poll) int { return a.Time.Compare(b.Time) })

	var out []Alert
	// seen records what an action key last was: history (finished before
	// the watch) or alerted. History that comes back live alerts.
	const wasHistory, wasAlerted = 1, 2
	seen := map[string]int{}
	gone := map[string]bool{}
	last := map[string]time.Time{}
	for _, id := range ids {
		last[id] = cfg.Started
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
		id := strings.ToLower(p.Device)
		c, ok := known[id]
		switch {
		case !ok:
			return nil, fmt.Errorf("poll for %q, which is not a canary", p.Device)
		case p.Time.Before(cfg.Started) || p.Time.After(now):
			return nil, fmt.Errorf("poll of %s at %s is outside the watch (%s to %s)", c.Name, p.Time.UTC().Format(time.RFC3339),
				cfg.Started.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339))
		}
		if p.Error != "" {
			continue // a failed read is not a heartbeat
		}
		silent(id, p.Time)
		last[id] = p.Time
		if p.Gone {
			if !gone[id] {
				gone[id] = true
				out = append(out, Alert{ID: AlertCanaryGone, Time: p.Time, Device: c.Name, Details: "the device record no longer exists (404)"})
			}
			continue
		}
		gone[id] = false // back again: a later 404 alerts again
		for _, a := range p.Actions {
			key := id + "|" + strings.ToLower(a.Name) + "|" + a.Started.UTC().Format(time.RFC3339Nano)
			if seen[key] == wasAlerted {
				continue
			}
			if history(a, cfg.Started) {
				seen[key] = wasHistory
				continue
			}
			seen[key] = wasAlerted
			out = append(out, Alert{ID: AlertCanaryAction, Time: p.Time, Device: c.Name, Details: actionDetails(a)})
		}
	}
	for _, id := range ids {
		if !gone[id] {
			silent(id, now)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time.Before(out[j].Time) })
	return out, nil
}

func actionDetails(a ActionResult) string {
	name, started := a.Name, "at an unknown time"
	if name == "" {
		name = "(no name)"
	}
	if !a.Started.IsZero() {
		started = a.Started.UTC().Format(time.RFC3339)
	}
	return fmt.Sprintf("remote action %q %s, started %s", name, a.State, started)
}

// history reports whether an action finished before watching began. Every
// condition must be certain; a missing time or an unknown state is not.
func history(a ActionResult, started time.Time) bool {
	return slices.Contains(finishedStates, a.State) &&
		!a.Started.IsZero() && a.Started.Before(started) &&
		!a.Updated.IsZero() && a.Updated.Before(started)
}
