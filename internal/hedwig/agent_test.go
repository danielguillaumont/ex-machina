package hedwig

import (
	"strings"
	"testing"
	"testing/fstest"
)

const event = `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="P" Guid="{00000000-0000-0000-0000-000000000000}"/>
    <EventID>%d</EventID>
    <TimeCreated SystemTime="2026-11-30T10:05:00.1234567Z"/>
    <Channel>C/Admin</Channel>
    <Computer>CANARY-01</Computer>
  </System>
  <EventData><Data Name="Message">hello &amp; bye</Data></EventData>
</Event>`

func ev(id string) string { return strings.Replace(event, "%d", id, 1) }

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
		"other element": "<Events>" + ev("1") + "</Events>",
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
