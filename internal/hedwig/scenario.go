package hedwig

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/danielguillaumont/ex-machina/catalogs"
)

// A scenario directory (fixtures/hedwig/<name>) replays a watch:
//
//	scenario.yaml   heartbeat, start, now, canaries, optional agent export
//	polls.jsonl     one recorded read per line: time, device, HTTP status, body
//	events.xml      optional: the canary agent's Windows event export
//	expected.yaml   every alert, by ID, device and count
type scenarioFile struct {
	Heartbeat string    `yaml:"heartbeat"`
	Started   time.Time `yaml:"started"`
	Now       time.Time `yaml:"now"`
	Canaries  []Canary  `yaml:"canaries"`
	Agent     *struct {
		Device string `yaml:"device"`
		Events string `yaml:"events"`
	} `yaml:"agent"`
}

type recordedPoll struct {
	Time   time.Time       `json:"time"`
	Device string          `json:"device"`
	Status int             `json:"status"`
	Body   json.RawMessage `json:"body"`
}

// ExpectedAlert is one line of a scenario's answer key.
type ExpectedAlert struct {
	ID     string `yaml:"id"`
	Device string `yaml:"device"`
	Count  int    `yaml:"count"`
}

// regular refuses anything but a plain file, so a symlink in a scenario
// directory cannot point the replay at a file outside it.
func regular(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s: not a regular file", filepath.Base(path))
	}
	return nil
}

func decodeYAML(path string, v any) error {
	if err := regular(path); err != nil {
		return err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	return nil
}

// DefaultEventCatalog loads the embedded catalogs/hedwig/events.yaml.
func DefaultEventCatalog() (*EventCatalog, error) {
	sub, err := fs.Sub(catalogs.HedwigFS, "hedwig")
	if err != nil {
		return nil, err
	}
	return LoadEventCatalog(sub)
}

// RunScenario replays one scenario directory and returns its alerts.
func RunScenario(dir string, events *EventCatalog) ([]Alert, error) {
	var sc scenarioFile
	if err := decodeYAML(filepath.Join(dir, "scenario.yaml"), &sc); err != nil {
		return nil, err
	}
	hb, err := time.ParseDuration(sc.Heartbeat)
	if err != nil {
		return nil, fmt.Errorf("scenario.yaml: heartbeat: %w", err)
	}
	cfg := Config{Canaries: sc.Canaries, Heartbeat: hb, Started: sc.Started}

	if err := regular(filepath.Join(dir, "polls.jsonl")); err != nil {
		return nil, err
	}
	f, err := os.Open(filepath.Join(dir, "polls.jsonl"))
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var polls []Poll
	sc2 := bufio.NewScanner(f)
	sc2.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for n := 1; sc2.Scan(); n++ {
		if len(bytes.TrimSpace(sc2.Bytes())) == 0 {
			continue
		}
		dec := json.NewDecoder(bytes.NewReader(sc2.Bytes()))
		dec.DisallowUnknownFields()
		var rp recordedPoll
		if err := dec.Decode(&rp); err != nil {
			return nil, fmt.Errorf("polls.jsonl line %d: %w", n, err)
		}
		if _, err := dec.Token(); !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("polls.jsonl line %d: more than one JSON value", n)
		}
		p := Poll{Time: rp.Time, Device: rp.Device}
		switch {
		case rp.Status == 200:
			// The same parser as a live poll.
			if p.Actions, err = ParseDevice(rp.Body, rp.Device); err != nil {
				p.Error = err.Error()
			}
		case rp.Status == 404:
			p.Gone = true
		case rp.Status >= 400:
			p.Error = fmt.Sprintf("HTTP %d", rp.Status)
		default:
			return nil, fmt.Errorf("polls.jsonl line %d: status %d", n, rp.Status)
		}
		polls = append(polls, p)
	}
	if err := sc2.Err(); err != nil {
		return nil, err
	}
	alerts, err := Evaluate(cfg, polls, sc.Now)
	if err != nil {
		return nil, err
	}
	if sc.Agent != nil {
		ep := filepath.Join(dir, filepath.Base(sc.Agent.Events))
		if err := regular(ep); err != nil {
			return nil, err
		}
		ef, err := os.Open(ep)
		if err != nil {
			return nil, err
		}
		evs, err := ParseEvents(ef)
		_ = ef.Close()
		if err != nil {
			return nil, err
		}
		alerts = append(alerts, AgentAlerts(events, sc.Agent.Device, evs)...)
	}
	sort.SliceStable(alerts, func(i, j int) bool { return alerts[i].Time.Before(alerts[j].Time) })
	return alerts, nil
}

// VerifyScenario runs a scenario and compares its alerts with
// expected.yaml, both ways.
func VerifyScenario(dir string, events *EventCatalog) (int, []string, error) {
	alerts, err := RunScenario(dir, events)
	if err != nil {
		return 0, nil, err
	}
	var key struct {
		Alerts []ExpectedAlert `yaml:"alerts"`
	}
	if err := decodeYAML(filepath.Join(dir, "expected.yaml"), &key); err != nil {
		return 0, nil, err
	}
	got, want := map[[2]string]int{}, map[[2]string]int{}
	for _, a := range alerts {
		got[[2]string{a.ID, strings.ToLower(a.Device)}]++
	}
	for _, e := range key.Alerts {
		want[[2]string{e.ID, strings.ToLower(e.Device)}] += e.Count
	}
	var problems []string
	for k, n := range want {
		if got[k] != n {
			problems = append(problems, fmt.Sprintf("%s on %s: expected %d alerts, got %d", k[0], k[1], n, got[k]))
		}
	}
	for k, n := range got {
		if _, ok := want[k]; !ok {
			problems = append(problems, fmt.Sprintf("%s on %s: %d unexpected alerts", k[0], k[1], n))
		}
	}
	sort.Strings(problems)
	return len(alerts), problems, nil
}
