// Package caleb is Session 2's approver analytics (BUILD_PLAN.md §2.8): how
// Multi Admin Approval approvers actually behave. It reads approval records
// and reports approvers who approve too fast, on weak justifications, off
// hours, for one requester, or never reject; and policies whose requests
// expire unanswered.
//
// It is offline. Records come from a file in a normalized form; the Graph
// resource for MAA requests is not verified yet (docs/verify-list.md V2-005).
package caleb

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"regexp"
	"slices"
	"strings"
	"time"
	_ "time/tzdata" // IANA time zones on every OS, for work hours
	"unicode"

	"go.yaml.in/yaml/v3"

	"github.com/danielguillaumont/ex-machina/catalogs"

	"golang.org/x/text/unicode/norm"
)

// Decision outcomes.
const (
	Approved = "approved"
	Rejected = "rejected"
	Expired  = "expired"
	Canceled = "canceled"
)

// Record is one MAA request and its outcome.
type Record struct {
	ID            string    `json:"id"`
	Policy        string    `json:"policy"`
	Action        string    `json:"action"`
	Requester     string    `json:"requester"`
	Created       time.Time `json:"created"`
	Justification string    `json:"justification"`
	Decision      string    `json:"decision"`
	Approver      string    `json:"approver,omitempty"`
	Decided       time.Time `json:"decided"`
}

// cleanText refuses text with leading or trailing space, or with control or
// invisible format characters (such as a zero-width space). Those would let
// one person appear as two, or slip past the self-approval check.
func cleanText(name, v string) error {
	if strings.TrimSpace(v) != v {
		return fmt.Errorf("%s %q has leading or trailing space", name, v)
	}
	for _, r := range v {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return fmt.Errorf("%s %q contains an invisible character", name, v)
		}
	}
	// "José" can be one code point for é or two (e and a combining
	// accent). The two look the same but compare different, which would
	// split one approver in two and slip past the self-approval check
	// (review, 2026-12-02). Only the composed form (NFC) is accepted.
	if !norm.NFC.IsNormalString(v) {
		return fmt.Errorf("%s %q is not in Unicode NFC form; normalize the export", name, v)
	}
	return nil
}

func (r Record) check() error {
	for _, f := range []struct{ name, v string }{{"id", r.ID}, {"policy", r.Policy}, {"requester", r.Requester}, {"approver", r.Approver}} {
		if err := cleanText(f.name, f.v); err != nil {
			return err
		}
	}
	switch {
	case r.ID == "" || r.Policy == "" || r.Requester == "":
		return errors.New("needs id, policy and requester")
	case r.Created.IsZero() || r.Decided.IsZero():
		return errors.New("needs created and decided times")
	case r.Decided.Before(r.Created):
		return errors.New("decided before it was created")
	}
	switch r.Decision {
	case Approved, Rejected:
		if r.Approver == "" {
			return fmt.Errorf("%s needs an approver", r.Decision)
		}
		if strings.EqualFold(r.Approver, r.Requester) {
			// Intune refuses this (Microsoft Learn, MAA page); a record that
			// shows it is corrupt or not from Intune.
			return errors.New("approver is the requester")
		}
	case Expired, Canceled:
		if r.Approver != "" {
			return fmt.Errorf("%s has no approver", r.Decision)
		}
	default:
		return fmt.Errorf("unknown decision %q", r.Decision)
	}
	return nil
}

// ReadRecords reads JSON lines, one record per line, strictly.
func ReadRecords(r io.Reader) ([]Record, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	var out []Record
	ids := map[string]bool{}
	for n := 1; sc.Scan(); n++ {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.DisallowUnknownFields()
		var rec Record
		if err := dec.Decode(&rec); err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		if _, err := dec.Token(); !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("line %d: more than one JSON value", n)
		}
		if err := rec.check(); err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		// Request IDs are GUIDs, which compare case-insensitively.
		key := strings.ToLower(rec.ID)
		if ids[key] {
			return nil, fmt.Errorf("line %d: duplicate id %s", n, rec.ID)
		}
		ids[key] = true
		out = append(out, rec)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read records: %w", err)
	}
	return out, nil
}

// FindingDef is one finding in catalogs/caleb/caleb.yaml with its thresholds.
type FindingDef struct {
	ID           string  `yaml:"id"`
	Title        string  `yaml:"title"`
	Severity     string  `yaml:"severity"`
	FastMinutes  float64 `yaml:"fast_minutes,omitempty"`
	Share        float64 `yaml:"share,omitempty"`
	Count        int     `yaml:"count,omitempty"`
	MinDecisions int     `yaml:"min_decisions,omitempty"`
	MinRequests  int     `yaml:"min_requests,omitempty"`
}

// Config is catalogs/caleb/caleb.yaml.
type Config struct {
	Version      int      `yaml:"version"`
	Status       string   `yaml:"status"`
	MinDecisions int      `yaml:"min_decisions"`
	Timezone     string   `yaml:"timezone"`
	Weekend      []string `yaml:"weekend"`
	WorkHours    struct {
		Start string `yaml:"start"`
		End   string `yaml:"end"`
	} `yaml:"work_hours"`
	Justification struct {
		MinLength     int    `yaml:"min_length"`
		TicketPattern string `yaml:"ticket_pattern"`
		RepeatCount   int    `yaml:"repeat_count"`
	} `yaml:"justification"`
	Findings []FindingDef `yaml:"findings"`

	loc        *time.Location
	weekend    []time.Weekday
	start, end time.Duration
	ticket     *regexp.Regexp
}

// The finding IDs the code implements, in order.
var findingIDs = []string{"EXM-C-001", "EXM-C-002", "EXM-C-003", "EXM-C-004", "EXM-C-005", "EXM-C-006"}

var severities = []string{"critical", "high", "medium", "low"}

var weekdays = map[string]time.Weekday{
	"sunday": time.Sunday, "monday": time.Monday, "tuesday": time.Tuesday, "wednesday": time.Wednesday,
	"thursday": time.Thursday, "friday": time.Friday, "saturday": time.Saturday,
}

// Default loads the embedded catalogs/caleb/caleb.yaml.
func Default() (*Config, error) {
	sub, err := fs.Sub(catalogs.CalebFS, "caleb")
	if err != nil {
		return nil, err
	}
	return LoadConfig(sub)
}

// LoadConfig reads caleb.yaml from fsys and validates it.
func LoadConfig(fsys fs.FS) (*Config, error) {
	raw, err := fs.ReadFile(fsys, "caleb.yaml")
	if err != nil {
		return nil, fmt.Errorf("load caleb.yaml: %w", err)
	}
	return ParseConfig(raw)
}

// ParseConfig parses and validates a Caleb config.
func ParseConfig(raw []byte) (*Config, error) {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("caleb.yaml: %w", err)
	}
	if err := c.prepare(); err != nil {
		return nil, fmt.Errorf("caleb.yaml: %w", err)
	}
	return &c, nil
}

func clock(s string) (time.Duration, error) {
	t, err := time.Parse("15:04", s)
	if err != nil {
		return 0, fmt.Errorf("time %q: want HH:MM", s)
	}
	return time.Duration(t.Hour())*time.Hour + time.Duration(t.Minute())*time.Minute, nil
}

func (c *Config) prepare() error {
	var err error
	switch {
	case c.Version != 1:
		return fmt.Errorf("version must be 1, got %d", c.Version)
	case c.MinDecisions < 1:
		return errors.New("min_decisions must be at least 1")
	case c.Justification.MinLength < 0 || c.Justification.RepeatCount < 2:
		return errors.New("justification: min_length must be >= 0 and repeat_count >= 2")
	}
	if c.loc, err = time.LoadLocation(c.Timezone); err != nil || c.Timezone == "" {
		return fmt.Errorf("timezone %q: %w", c.Timezone, err)
	}
	if c.start, err = clock(c.WorkHours.Start); err != nil {
		return err
	}
	if c.end, err = clock(c.WorkHours.End); err != nil {
		return err
	}
	if c.end == c.start {
		return errors.New("work_hours: start and end must differ (an end before the start means an overnight shift)")
	}
	for _, d := range c.Weekend {
		wd, ok := weekdays[strings.ToLower(d)]
		if !ok || slices.Contains(c.weekend, wd) {
			return fmt.Errorf("weekend: %q is not a day name, or is listed twice", d)
		}
		c.weekend = append(c.weekend, wd)
	}
	if c.ticket, err = regexp.Compile(c.Justification.TicketPattern); err != nil || c.Justification.TicketPattern == "" {
		return fmt.Errorf("ticket_pattern: %w", err)
	}
	var ids []string
	for _, f := range c.Findings {
		ids = append(ids, f.ID)
		if f.Title == "" || !slices.Contains(severities, f.Severity) {
			return fmt.Errorf("%s: needs a title and a known severity", f.ID)
		}
		if f.Share < 0 || f.Share > 1 || f.FastMinutes < 0 || f.Count < 0 || f.MinDecisions < 0 || f.MinRequests < 0 {
			return fmt.Errorf("%s: thresholds out of range", f.ID)
		}
	}
	if !slices.Equal(ids, findingIDs) {
		return fmt.Errorf("findings must be exactly %v, in order", findingIDs)
	}
	return c.checkThresholds()
}

func (c *Config) def(id string) FindingDef {
	for _, f := range c.Findings {
		if f.ID == id {
			return f
		}
	}
	return FindingDef{}
}
