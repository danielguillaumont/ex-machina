package hedwig

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/danielguillaumont/ex-machina/internal/graphhttp"
)

// Getter is the read-only Graph client (*graphhttp.Client). It can only
// send GET requests, so the watcher cannot write.
type Getter interface {
	Get(ctx context.Context, ref string) ([]byte, error)
}

// devicePath reads one managed device on Graph v1.0. deviceActionResults is
// a documented read-only property of managedDevice there (Microsoft Learn,
// page dated 2024-10-10). The whole object is read: the docs do not say
// whether $select=deviceActionResults works (docs/verify-list.md V2-002).
// Permission: DeviceManagementManagedDevices.Read.All.
const devicePath = "/v1.0/deviceManagement/managedDevices/"

// Canary IDs go into a URL path, so they are restricted to the characters
// of a GUID.
var canaryID = regexp.MustCompile(`^[0-9A-Fa-f-]{1,64}$`)

type deviceJSON struct {
	ID      string `json:"id"`
	Results []struct {
		ActionName  string `json:"actionName"`
		ActionState string `json:"actionState"`
		// Times are read as text: a value that does not parse must not make
		// the whole device unreadable (see ParseDevice).
		Started string `json:"startDateTime"`
		Updated string `json:"lastUpdatedDateTime"`
	} `json:"deviceActionResults"`
}

// parseTime returns the zero time for a value that is missing or does not
// parse. history() never treats a zero time as old, so such an action
// alerts.
func parseTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}
	}
	return t
}

// ParseDevice reads a managedDevice response and returns its remote
// actions. Other properties are ignored. The ID must match want.
//
// A malformed action entry (no name, no start, a time that does not parse)
// is kept, not refused. Refusing it would turn the whole read into an error
// poll, and a real wipe listed next to it would never alert (review,
// 2026-12-02). Kept with its unknown fields, it alerts like any new action.
func ParseDevice(raw []byte, want string) ([]ActionResult, error) {
	var d deviceJSON
	if err := json.Unmarshal(raw, &d); err != nil {
		return nil, fmt.Errorf("managedDevice: %w", err)
	}
	if !strings.EqualFold(d.ID, want) {
		return nil, fmt.Errorf("managedDevice: asked for %s, got %q", want, d.ID)
	}
	out := make([]ActionResult, 0, len(d.Results))
	for _, r := range d.Results {
		out = append(out, ActionResult{Name: r.ActionName, State: r.ActionState, Started: parseTime(r.Started), Updated: parseTime(r.Updated)})
	}
	return out, nil
}

// PollCanaries reads every canary once and returns one Poll each, at now.
// A 404 means the device record is gone. Any other failure is recorded as
// an error poll, which does not count as a heartbeat.
func PollCanaries(ctx context.Context, g Getter, canaries []Canary, now time.Time) ([]Poll, error) {
	out := make([]Poll, 0, len(canaries))
	for _, c := range canaries {
		if !canaryID.MatchString(c.ID) {
			return nil, fmt.Errorf("canary %q: ID must be a GUID", c.ID)
		}
		p := Poll{Time: now, Device: c.ID}
		raw, err := g.Get(ctx, devicePath+c.ID)
		switch {
		case graphhttp.IsStatus(err, 404):
			p.Gone = true
		case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
			return nil, err
		case err != nil:
			p.Error = err.Error()
		default:
			if p.Actions, err = ParseDevice(raw, c.ID); err != nil {
				p.Error = err.Error()
			}
		}
		out = append(out, p)
	}
	return out, nil
}
