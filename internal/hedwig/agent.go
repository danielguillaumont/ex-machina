package hedwig

import (
	"bufio"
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
	RecordID uint64 // EventRecordID: unique per channel on one computer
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
		EventID     int    `xml:"EventID"`
		RecordID    uint64 `xml:"EventRecordID"`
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
	// Some providers log their payload in <UserData> instead. It is kept as
	// raw XML text so that a rule can still search it.
	UserData struct {
		Inner string `xml:",innerxml"`
	} `xml:"UserData"`
}

// Limits for an untrusted export.
const (
	maxEvents    = 100_000
	maxEventSize = 1 << 16 // also the cap on any one top-level token
)

var errTooBig = fmt.Errorf("larger than %d bytes", maxEventSize)

// capReader counts bytes since the last reset and fails past the cap, so an
// oversized event is refused while it is read, before it is held in memory.
// It is an io.ByteReader, so the XML decoder reads through it byte by byte
// and the count is exact.
type capReader struct {
	r *bufio.Reader
	n int
}

func (c *capReader) ReadByte() (byte, error) {
	if c.n >= maxEventSize {
		return 0, errTooBig
	}
	c.n++
	return c.r.ReadByte()
}

func (c *capReader) Read(p []byte) (int, error) {
	if c.n >= maxEventSize {
		return 0, errTooBig
	}
	p = p[:min(len(p), maxEventSize-c.n)]
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

// ParseEvents reads a stream of <Event> elements, optionally inside one
// <Events> element. Anything else at the top level, other than whitespace,
// comments and an XML declaration, is an error, and so is a top-level DTD.
// (Go's decoder never expands custom entities in any case.) Input must be
// UTF-8. Every event needs a provider, a channel and a valid time.
func ParseEvents(r io.Reader) ([]WinEvent, error) {
	cr := &capReader{r: bufio.NewReader(r)}
	dec := xml.NewDecoder(cr)
	dec.Strict = true
	var out []WinEvent
	wrapper := 0 // 0 none yet, 1 inside <Events>, 2 after </Events>
	for {
		cr.n = 0
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			if wrapper == 1 {
				return nil, errors.New("events: <Events> is not closed")
			}
			return out, nil
		}
		if err != nil {
			return nil, fmt.Errorf("events: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if t.Name.Local == "Events" && wrapper == 0 && len(out) == 0 {
				wrapper = 1
				continue
			}
			if t.Name.Local != "Event" || wrapper == 2 {
				return nil, fmt.Errorf("events: unexpected <%s> at the top level", t.Name.Local)
			}
			if len(out) >= maxEvents {
				return nil, fmt.Errorf("events: more than %d events", maxEvents)
			}
			cr.n = 0
			var x xmlEvent
			if err := dec.DecodeElement(&x, &t); err != nil {
				return nil, fmt.Errorf("event %d: %w", len(out)+1, err)
			}
			e, err := x.event()
			if err != nil {
				return nil, fmt.Errorf("event %d: %w", len(out)+1, err)
			}
			out = append(out, e)
		case xml.EndElement:
			if t.Name.Local != "Events" || wrapper != 1 {
				return nil, fmt.Errorf("events: unexpected </%s>", t.Name.Local)
			}
			wrapper = 2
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
	e := WinEvent{Provider: s.Provider.Name, EventID: s.EventID, RecordID: s.RecordID, Time: tm, Channel: s.Channel, Computer: s.Computer, Data: map[string]string{}}
	for i, d := range x.EventData.Data {
		name := d.Name
		if _, dup := e.Data[name]; name == "" || dup {
			// Unnamed, or a name used twice: keep it by position, so no
			// value is overwritten and lost (review, 2026-12-02).
			name = fmt.Sprintf("#%d", i+1)
		}
		e.Data[name] = d.Value
	}
	if strings.TrimSpace(x.UserData.Inner) != "" {
		e.Data["#UserData"] = x.UserData.Inner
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
// matches. The same event read twice, from overlapping exports, alerts
// once: events are keyed by channel and record ID, or by time when there is
// no record ID. Rules not yet verified still alert, and say so: a canary has no
// legitimate activity, so the weaker reading is to report.
func AgentAlerts(c *EventCatalog, device string, events []WinEvent) []Alert {
	var out []Alert
	seen := map[string]bool{}
	for _, e := range events {
		// Record IDs are unique per channel on one computer only, and start
		// again when the log is cleared, as a reset does. Only an event
		// with the same computer, record ID and time is a duplicate (the
		// same export read twice).
		key := fmt.Sprintf("%s|%s|%d|%d|%s", strings.ToLower(e.Computer), strings.ToLower(e.Channel), e.EventID, e.RecordID,
			e.Time.UTC().Format(time.RFC3339Nano))
		if seen[key] {
			continue
		}
		seen[key] = true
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
