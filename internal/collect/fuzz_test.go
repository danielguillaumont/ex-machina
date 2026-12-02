package collect

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/bluebook"
	"github.com/danielguillaumont/ex-machina/internal/graphhttp"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

func seedFile(f *testing.F, fixture, file string) {
	f.Helper()
	if raw, err := os.ReadFile(filepath.Join(fixturesRoot, fixture, file)); err == nil {
		f.Add(raw)
	}
}

// FuzzParseExclusions: the MAA exclusions file, any bytes.
func FuzzParseExclusions(f *testing.F) {
	seedFile(f, "bluebook-forged-key", bluebook.ExclusionsFile)
	f.Add([]byte("version: 1\nexclusions:\n  - { policy: Wipe, app_id: 00000000-0000-0000-0000-000000000000 }\n"))
	f.Add([]byte("version: 2\n"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		e, err := ParseExclusions(raw)
		if err != nil {
			return
		}
		for _, x := range e.Exclusions {
			if x.Policy == "" || !appIDRe.MatchString(x.AppID) {
				t.Fatalf("accepted a bad entry: %+v", x)
			}
		}
	})
}

// FuzzParseAgents: agents.yaml, any bytes.
func FuzzParseAgents(f *testing.F) {
	seedFile(f, "bluebook-agents", bluebook.AgentsFile)
	f.Add([]byte("version: 1\nagents:\n  - { upn: a@b.test }\n  - { object_id: x }\n"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		a, err := ParseAgents(raw)
		if err != nil {
			return
		}
		for _, x := range a.Agents {
			set := 0
			for _, v := range []string{x.AppID, x.ObjectID, x.UPN} {
				if v != "" {
					set++
				}
			}
			if set != 1 {
				t.Fatalf("accepted an agent without exactly one identifier: %+v", x)
			}
		}
	})
}

// discard is a Sink that keeps nothing, so fuzzing exercises the
// collectors and not SQLite.
type discard struct{}

func (discard) Insert(context.Context, ...any) error { return nil }

// FuzzCollectResponse replaces one recorded Graph response of
// bluebook-small with fuzz input and runs the whole collection. Whatever
// Graph sends, the run ends, never panics, and reports a broken collector
// instead of failing silently.
func FuzzCollectResponse(f *testing.F) {
	entries, err := graphhttp.ReadEntries(filepath.Join(fixturesRoot, "bluebook-small", bluebook.GraphDir))
	if err != nil {
		f.Fatal(err)
	}
	// The collectors a clean run reports. A fuzzed run must report each of
	// them exactly once: none may vanish because its response was broken.
	want := map[string]bool{}
	{
		rt, err := graphhttp.NewReplayTransport(entries)
		if err != nil {
			f.Fatal(err)
		}
		c, err := graphhttp.New(graphhttp.Options{Transport: rt, Sleep: noSleep, MaxRetries: 1})
		if err != nil {
			f.Fatal(err)
		}
		res, err := Run(context.Background(), Options{Client: c, Sink: discard{}})
		if err != nil {
			f.Fatal(err)
		}
		for _, r := range res.Runs {
			want[r.Name] = true
		}
	}
	f.Add(uint16(0), []byte(`{"value":[{"id":null,"displayName":7}]}`))
	f.Add(uint16(3), []byte(`{"value":[],"@odata.nextLink":"https://graph.microsoft.com/v1.0/users?$skiptoken=x"}`))
	f.Add(uint16(5), []byte(`{"value":[{"@odata.type":"#microsoft.graph.group"}]}`))
	f.Add(uint16(7), []byte(`{"responses":[{"id":"0","status":200,"body":"x"}]}`))
	f.Add(uint16(9), []byte(`[]`))
	f.Fuzz(func(t *testing.T, which uint16, body []byte) {
		if !json.Valid(body) {
			body, _ = json.Marshal(string(body)) // a recorded body is JSON
		}
		es := make([]graphhttp.Entry, len(entries))
		copy(es, entries)
		i := int(which) % len(es)
		es[i].Response.Body = body
		rt, err := graphhttp.NewReplayTransport(es)
		if err != nil {
			t.Fatal(err)
		}
		c, err := graphhttp.New(graphhttp.Options{Transport: rt, Sleep: noSleep, MaxRetries: 1})
		if err != nil {
			t.Fatal(err)
		}
		res, err := Run(context.Background(), Options{Client: c, Sink: discard{}})
		if err != nil {
			return
		}
		got := map[string]bool{}
		for _, r := range res.Runs {
			if got[r.Name] {
				t.Fatalf("collector %s reported twice", r.Name)
			}
			got[r.Name] = true
			switch r.Status {
			case store.CollectorOK, store.CollectorSkipped:
			case store.CollectorFailed:
				if r.Error == "" {
					t.Fatalf("collector %s failed with no error", r.Name)
				}
			default:
				t.Fatalf("collector %s has status %q", r.Name, r.Status)
			}
		}
		for name := range want {
			if !got[name] {
				t.Fatalf("collector %s is missing from the run", name)
			}
		}
	})
}
