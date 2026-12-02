package hedwig

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// WinEvent is one Windows event, from an XML export such as
// `wevtutil qe <channel> /f:xml`: a stream of <Event> elements in the
// Windows event schema (http://schemas.microsoft.com/win/2004/08/events/event).
type WinEvent struct {
	Provider string
	EventID  int
	Time     time.Time
	Channel  string
	Computer string
	Data     map[string]string
}

type xmlEvent struct {
	System struct {
		Provider struct {
			Name string `xml:"Name,attr"`
		} `xml:"Provider"`
		EventID     int `xml:"EventID"`
		TimeCreated struct {
			SystemTime string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
		Channel  string `xml:"Channel"`
		Computer string `xml:"Computer"`
	} `xml:"System"`
	EventData struct {
		Data []struct {
			Name  string `xml:"Name,attr"`
			Value string `xml:",chardata"`
		} `xml:"Data"`
	} `xml:"EventData"`
}

// Limits for an untrusted export.
const (
	maxEvents    = 100_000
	maxEventSize = 1 << 16
)

// ParseEvents reads a stream of <Event> elements. Anything else at the top
// level, other than whitespace, comments and an XML declaration, is an
// error. Every event needs a provider, a channel and a valid time.
func ParseEvents(r io.Reader) ([]WinEvent, error) {
	dec := xml.NewDecoder(r)
	dec.Strict = true
	var out []WinEvent
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, fmt.Errorf("events: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if t.Name.Local != "Event" {
				return nil, fmt.Errorf("events: unexpected <%s> at the top level", t.Name.Local)
			}
			if len(out) >= maxEvents {
				return nil, fmt.Errorf("events: more than %d events", maxEvents)
			}
			start := dec.InputOffset()
			var x xmlEvent
			if err := dec.DecodeElement(&x, &t); err != nil {
				return nil, fmt.Errorf("event %d: %w", len(out)+1, err)
			}
			if dec.InputOffset()-start > maxEventSize {
				return nil, fmt.Errorf("event %d: larger than %d bytes", len(out)+1, maxEventSize)
			}
			e, err := x.event()
			if err != nil {
				return nil, fmt.Errorf("event %d: %w", len(out)+1, err)
			}
			out = append(out, e)
		case xml.CharData:
			if len(bytes.TrimSpace(t)) > 0 {
				return nil, errors.New("events: text outside an <Event>")
			}
		case xml.Comment, xml.ProcInst:
		default:
			return nil, fmt.Errorf("events: unexpected %T at the top level", t)
		}
	}
}

func (x xmlEvent) event() (WinEvent, error) {
	s := x.System
	if s.Provider.Name == "" || s.Channel == "" {
		return WinEvent{}, errors.New("needs a provider and a channel")
	}
	tm, err := time.Parse(time.RFC3339Nano, s.TimeCreated.SystemTime)
	if err != nil || tm.IsZero() {
		return WinEvent{}, fmt.Errorf("TimeCreated %q: not a valid time", s.TimeCreated.SystemTime)
	}
	e := WinEvent{Provider: s.Provider.Name, EventID: s.EventID, Time: tm, Channel: s.Channel, Computer: s.Computer, Data: map[string]string{}}
	for _, d := range x.EventData.Data {
		if d.Name != "" {
			e.Data[d.Name] = d.Value
		}
	}
	return e, nil
}

// EventRule says what one Windows event means for a canary. Provider is
// optional (empty matches any). DataContains, if set, must appear in one of
// the event's data values, case-insensitively: a generic event ID needs it
// to say which command the event is about.
type EventRule struct {
	Channel      string  `yaml:"channel"`
	Provider     string  `yaml:"provider"`
	EventID      int     `yaml:"event_id"`
	DataContains string  `yaml:"data_contains"`
	Meaning      string  `yaml:"meaning"`
	Source       string  `yaml:"source"`
	Verified     *string `yaml:"verified"`
}

// EventCatalog is catalogs/hedwig/events.yaml.
type EventCatalog struct {
	Version int         `yaml:"version"`
	Events  []EventRule `yaml:"events"`
}

var (
	meanings = []string{"wipe_received", "wipe_failed", "reset_started", "unenrolled"}
	dateRe   = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
)

// LoadEventCatalog reads and validates events.yaml from fsys.
func LoadEventCatalog(fsys fs.FS) (*EventCatalog, error) {
	raw, err := fs.ReadFile(fsys, "events.yaml")
	if err != nil {
		return nil, fmt.Errorf("load events.yaml: %w", err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	var c EventCatalog
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("events.yaml: %w", err)
	}
	if c.Version != 1 {
		return nil, fmt.Errorf("events.yaml: version must be 1, got %d", c.Version)
	}
	for i, e := range c.Events {
		u, err := url.Parse(e.Source)
		switch {
		case e.Channel == "" || e.EventID <= 0:
			return nil, fmt.Errorf("events.yaml: events[%d] needs a channel and an event ID", i)
		case !slices.Contains(meanings, e.Meaning):
			return nil, fmt.Errorf("events.yaml: events[%d]: meaning must be one of %v", i, meanings)
		case err != nil || u.Scheme != "https":
			return nil, fmt.Errorf("events.yaml: events[%d]: needs an https source", i)
		case e.Verified != nil && !dateRe.MatchString(*e.Verified):
			return nil, fmt.Errorf("events.yaml: events[%d]: verified must be a date or null", i)
		}
	}
	return &c, nil
}

// AgentAlerts returns one EXM-H-004 alert per event that a catalog rule
// matches. Rules not yet verified still alert, and say so: a canary has no
// legitimate activity, so the weaker reading is to report.
func AgentAlerts(c *EventCatalog, device string, events []WinEvent) []Alert {
	var out []Alert
	for _, e := range events {
		for _, r := range c.Events {
			if e.EventID != r.EventID || !strings.EqualFold(e.Channel, r.Channel) ||
				(r.Provider != "" && !strings.EqualFold(e.Provider, r.Provider)) || !e.dataContains(r.DataContains) {
				continue
			}
			d := fmt.Sprintf("%s: %s event %d", r.Meaning, r.Channel, r.EventID)
			if r.Verified == nil {
				d += " (event meaning not yet verified)"
			}
			out = append(out, Alert{ID: AlertAgentSawAction, Time: e.Time, Device: device, Details: d})
			break
		}
	}
	return out
}

func (e WinEvent) dataContains(sub string) bool {
	if sub == "" {
		return true
	}
	sub = strings.ToLower(sub)
	for _, v := range e.Data {
		if strings.Contains(strings.ToLower(v), sub) {
			return true
		}
	}
	return false
}
