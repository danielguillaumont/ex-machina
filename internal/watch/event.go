// Package watch is Session 2's detection engine (BUILD_PLAN.md §2.7). Rules
// are YAML in catalogs/watch. They match events in one normalized model, so
// the same rule runs on synthetic replays in CI and on real logs later.
//
// Everything here is offline. It reads events; it never talks to a tenant.
package watch

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Log names a log source in the normalized model. The mapping to real log
// tables and columns lives in catalogs/watch/vocabulary.yaml.
type Log string

// Logs.
const (
	LogEntraAudit    Log = "entra_audit"
	LogIntuneAudit   Log = "intune_audit"
	LogSignIn        Log = "signin"
	LogSPSignIn      Log = "sp_signin"
	LogGraphActivity Log = "graph_activity"
)

// Logs lists every log source.
var Logs = []Log{LogEntraAudit, LogIntuneAudit, LogSignIn, LogSPSignIn, LogGraphActivity}

// Valid reports whether l is a known log source.
func (l Log) Valid() bool { return slices.Contains(Logs, l) }

// Event is one record in the normalized model.
type Event struct {
	Time       time.Time         `json:"time"`
	Log        Log               `json:"log"`
	Action     string            `json:"action"`
	Actor      string            `json:"actor"`
	Target     string            `json:"target,omitempty"`
	TargetType string            `json:"target_type,omitempty"`
	Result     string            `json:"result,omitempty"`
	Props      map[string]string `json:"props,omitempty"`
}

// Fields a rule may test. A "props.<name>" field reads Props[name].
var fields = []string{"action", "actor", "target", "target_type", "result"}

// propName limits prop names to identifier characters, so a name can go
// into a KQL column or a Sigma field without quoting.
var propName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,63}$`)

// validField reports whether name is a field a rule may use.
func validField(name string) bool {
	if p, ok := strings.CutPrefix(name, "props."); ok {
		return propName.MatchString(p)
	}
	return slices.Contains(fields, name)
}

// Field returns the value of a named field. A missing prop is "".
func (e Event) Field(name string) string {
	switch name {
	case "action":
		return e.Action
	case "actor":
		return e.Actor
	case "target":
		return e.Target
	case "target_type":
		return e.TargetType
	case "result":
		return e.Result
	}
	if p, ok := strings.CutPrefix(name, "props."); ok {
		return e.Props[p]
	}
	return ""
}

// maxLine caps one JSON line, so a corrupt file cannot exhaust memory.
const maxLine = 1 << 20

// ReadEvents reads JSON lines, one event per line. Blank lines are skipped.
// Unknown keys, a missing time, log, action or actor, and an unknown log are
// errors, with the line number.
func ReadEvents(r io.Reader) ([]Event, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), maxLine)
	var out []Event
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		dec := json.NewDecoder(strings.NewReader(line))
		dec.DisallowUnknownFields()
		var e Event
		if err := dec.Decode(&e); err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		if dec.More() {
			return nil, fmt.Errorf("line %d: more than one JSON value", n)
		}
		if err := e.check(); err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		out = append(out, e)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read events: %w", err)
	}
	return out, nil
}

func (e Event) check() error {
	switch {
	case e.Time.IsZero():
		return errors.New("missing time")
	case !e.Log.Valid():
		return fmt.Errorf("unknown log %q", e.Log)
	case e.Action == "":
		return errors.New("missing action")
	case e.Actor == "":
		return errors.New("missing actor")
	}
	return nil
}
