package hedwig

import (
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

const event = `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="P" Guid="{00000000-0000-0000-0000-000000000000}"/>
    <EventID>%d</EventID>
    <EventRecordID>%r</EventRecordID>
    <TimeCreated SystemTime="2026-11-30T10:05:00.1234567Z"/>
    <Channel>C/Admin</Channel>
    <Computer>CANARY-01</Computer>
  </System>
  <EventData><Data Name="Message">hello &amp; bye</Data></EventData>
</Event>`

var record = 0

// ev returns one event with the given ID and a fresh record ID.
func ev(id string) string {
	record++
	return strings.Replace(strings.Replace(event, "%d", id, 1), "%r", strconv.Itoa(record), 1)
}

func TestParseEvents(t *testing.T) {
	in := `<?xml version="1.0"?>` + "\n<!-- export -->\n" + ev("100") + "\n" + ev("200") + "\n"
	got, err := ParseEvents(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].EventID != 100 || got[1].EventID != 200 || got[0].Provider != "P" || got[0].Channel != "C/Admin" ||
		got[0].Computer != "CANARY-01" || got[0].Data["Message"] != "hello & bye" || got[0].Time.Nanosecond() != 123456700 {
		t.Fatalf("got %+v", got)
	}
}

func TestParseEventsRejects(t *testing.T) {
	for name, in := range map[string]string{
		"other element": "<Other>" + ev("1") + "</Other>",
		"two wrappers":  "<Events>" + ev("1") + "</Events><Events></Events>",
		"open wrapper":  "<Events>" + ev("1"),
		"after wrapper": "<Events></Events>" + ev("1"),
		"stray text":    ev("1") + "junk",
		"bad time":      strings.Replace(ev("1"), "2026-11-30T10:05:00.1234567Z", "yesterday", 1),
		"zero time":     strings.Replace(ev("1"), "2026-11-30T10:05:00.1234567Z", "0001-01-01T00:00:00Z", 1),
		"no channel":    strings.Replace(ev("1"), "<Channel>C/Admin</Channel>", "", 1),
		"no provider":   strings.Replace(ev("1"), `Name="P"`, `Name=""`, 1),
		"bad id":        ev("x"),
		"truncated":     ev("1")[:100],
		"entity bomb":   `<!DOCTYPE e [<!ENTITY a "aaaa">]>` + ev("1"),
		"huge event":    strings.Replace(ev("1"), "hello", strings.Repeat("x", 70_000), 1),
	} {
		if _, err := ParseEvents(strings.NewReader(in)); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

const catalog = `version: 1
events:
  - { channel: C/Admin, provider: P, event_id: 100, meaning: wipe_received, source: "https://example.test/a", verified: "2026-12-02" }
  - { channel: C/Admin, provider: P, event_id: 200, meaning: unenrolled, source: "https://example.test/b", verified: null }
  - { channel: C/Admin, event_id: 300, data_contains: "./vendor/msft/remotewipe/", meaning: wipe_failed, source: "https://example.test/c", verified: null }
`

func TestAgentAlerts(t *testing.T) {
	c, err := LoadEventCatalog(fstest.MapFS{"events.yaml": {Data: []byte(catalog)}})
	if err != nil {
		t.Fatal(err)
	}
	wipeFailed := strings.Replace(ev("300"), "hello &amp; bye", "CSP URI: (./Vendor/MSFT/RemoteWipe/doWipe)", 1)
	otherCSP := strings.Replace(ev("300"), "hello &amp; bye", "CSP URI: (./Vendor/MSFT/Policy/Config)", 1)
	events, err := ParseEvents(strings.NewReader(ev("100") + ev("200") + otherCSP + wipeFailed + ev("400")))
	if err != nil {
		t.Fatal(err)
	}
	got := AgentAlerts(c, "CANARY-01", events)
	// 100 and 200 match; 300 matches only with the RemoteWipe URI, and
	// without a provider in the rule; 400 has no rule.
	if len(got) != 3 || !strings.Contains(got[2].Details, "wipe_failed") || got[0].ID != AlertAgentSawAction || !strings.Contains(got[0].Details, "wipe_received") ||
		strings.Contains(got[0].Details, "not yet verified") || !strings.Contains(got[1].Details, "unenrolled: C/Admin event 200 (event meaning not yet verified)") {
		t.Fatalf("got %+v", got)
	}
}

func TestLoadEventCatalogRejects(t *testing.T) {
	for name, tc := range map[string]struct{ from, to string }{
		"bad meaning": {"meaning: unenrolled", "meaning: exploded"},
		"http source": {`"https://example.test/a"`, `"http://example.test/a"`},
		"no id":       {"event_id: 100", "event_id: 0"},
		"bad date":    {`verified: "2026-12-02"`, `verified: "soon"`},
		"unknown key": {"meaning: wipe_received,", "meaning: wipe_received, level: 4,"},
		"version":     {"version: 1", "version: 2"},
	} {
		bad := strings.Replace(catalog, tc.from, tc.to, 1)
		if bad == catalog {
			t.Fatalf("%s: %q not found", name, tc.from)
		}
		if _, err := LoadEventCatalog(fstest.MapFS{"events.yaml": {Data: []byte(bad)}}); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

// Review findings: shapes the parser used to drop, and the size cap.
func TestParseEventsShapes(t *testing.T) {
	got, err := ParseEvents(strings.NewReader("<Events>\n" + ev("1") + ev("2") + "</Events>\n"))
	if err != nil || len(got) != 2 {
		t.Fatalf("wrapper: %v %v", got, err)
	}
	unnamed := strings.Replace(ev("300"), `<Data Name="Message">hello &amp; bye</Data>`, `<Data>x</Data><Data>./Vendor/MSFT/RemoteWipe/doWipe</Data>`, 1)
	user := strings.Replace(ev("300"), `<EventData><Data Name="Message">hello &amp; bye</Data></EventData>`,
		`<UserData><Payload xmlns="urn:x"><Uri>./Vendor/MSFT/RemoteWipe/doWipe</Uri></Payload></UserData>`, 1)
	c, err := LoadEventCatalog(fstest.MapFS{"events.yaml": {Data: []byte(catalog)}})
	if err != nil {
		t.Fatal(err)
	}
	for name, in := range map[string]string{"unnamed Data": unnamed, "UserData": user} {
		evs, err := ParseEvents(strings.NewReader(in))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if a := AgentAlerts(c, "CANARY-01", evs); len(a) != 1 || !strings.Contains(a[0].Details, "wipe_failed") {
			t.Errorf("%s: got %+v", name, a)
		}
	}
}

func TestAgentAlertsDedupOverlappingExports(t *testing.T) {
	c, err := LoadEventCatalog(fstest.MapFS{"events.yaml": {Data: []byte(catalog)}})
	if err != nil {
		t.Fatal(err)
	}
	one := ev("100")
	evs, err := ParseEvents(strings.NewReader(one + one + ev("100")))
	if err != nil {
		t.Fatal(err)
	}
	// The same record twice alerts once; a second record with the same ID and time is a second event.
	if a := AgentAlerts(c, "CANARY-01", evs); len(a) != 2 {
		t.Fatalf("got %d alerts", len(a))
	}
}

// capCounter counts how many bytes the parser pulled from its input.
type capCounter struct {
	r *strings.Reader
	n int
}

func (c *capCounter) Read(p []byte) (int, error) { n, err := c.r.Read(p); c.n += n; return n, err }

func TestParseEventsStopsReadingAnOversizedEvent(t *testing.T) {
	huge := strings.Replace(ev("1"), "hello", strings.Repeat("x", 10<<20), 1)
	in := &capCounter{r: strings.NewReader(huge)}
	if _, err := ParseEvents(in); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("err = %v", err)
	}
	if in.n > 2*maxEventSize+8192 {
		t.Errorf("read %d bytes of a 10 MiB event before refusing it", in.n)
	}
	comment := "<!--" + strings.Repeat("x", 1<<20) + "-->" + ev("1")
	if _, err := ParseEvents(strings.NewReader(comment)); err == nil {
		t.Error("a 1 MiB top-level comment must be refused")
	}
}

// Review findings: a <Data> name used twice overwrote the first value, and
// the dedup key ignored the computer and the time, so record IDs reused
// after a log clear, or on another computer, hid an event.
func TestAgentKeepsDuplicateDataAndDistinctEvents(t *testing.T) {
	cat, err := LoadEventCatalog(fstest.MapFS{"events.yaml": {Data: []byte(catalog)}})
	if err != nil {
		t.Fatal(err)
	}
	var r EventRule
	for _, x := range cat.Events {
		if x.DataContains != "" && x.Provider == "" {
			r = x // a rule that matches on the payload, from any provider
			break
		}
	}
	if r.DataContains == "" {
		t.Fatal("the catalog has no payload rule")
	}
	raw := `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>` +
		`<Provider Name="Any-Provider"/>` +
		`<EventID>` + strconv.Itoa(r.EventID) + `</EventID><EventRecordID>5</EventRecordID>` +
		`<TimeCreated SystemTime="2026-11-30T10:00:00Z"/><Channel>` + r.Channel + `</Channel><Computer>A</Computer></System>` +
		`<EventData><Data Name="M">` + r.DataContains + `doWipe</Data><Data Name="M">other</Data></EventData></Event>`
	evs, err := ParseEvents(strings.NewReader(raw))
	if err != nil || len(evs) != 1 {
		t.Fatalf("parse: %v %v", evs, err)
	}
	if len(AgentAlerts(cat, "CANARY-01", evs)) != 1 {
		t.Errorf("the first of two <Data Name=\"M\"> values was lost")
	}
	b := evs[0]
	b.Computer, b.Time = "B", b.Time.Add(time.Hour)
	c := evs[0]
	c.Time = c.Time.Add(2 * time.Hour) // same computer and record ID, after a log clear
	if n := len(AgentAlerts(cat, "CANARY-01", []WinEvent{evs[0], b, c, evs[0]})); n != 3 {
		t.Errorf("%d alerts, want 3 (the repeated first event is the only duplicate)", n)
	}
}
