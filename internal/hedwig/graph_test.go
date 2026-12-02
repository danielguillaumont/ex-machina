package hedwig

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/danielguillaumont/ex-machina/internal/graphhttp"
)

const (
	id1 = "11111111-1111-1111-1111-111111111111"
	id2 = "22222222-2222-2222-2222-222222222222"
	id3 = "33333333-3333-3333-3333-333333333333"
)

const device1 = `{"id":"` + id1 + `","deviceName":"CANARY-01","deviceActionResults":[
 {"actionName":"wipe","actionState":"pending","startDateTime":"2026-11-30T10:04:00Z","lastUpdatedDateTime":"2026-11-30T10:04:00Z"}]}`

// The poll goes through the real read-only client and its allowlist, on a
// replay transport: no network.
func TestPollCanariesThroughReadOnlyClient(t *testing.T) {
	entries := []graphhttp.Entry{
		{Request: graphhttp.EntryRequest{Method: "GET", URL: devicePath + id1}, Response: graphhttp.EntryResponse{Status: 200, Body: json.RawMessage(device1)}},
		{Request: graphhttp.EntryRequest{Method: "GET", URL: devicePath + id2}, Response: graphhttp.EntryResponse{Status: 404,
			Body: json.RawMessage(`{"error":{"code":"ResourceNotFound","message":"not found"}}`)}},
		{Request: graphhttp.EntryRequest{Method: "GET", URL: devicePath + id3}, Response: graphhttp.EntryResponse{Status: 200, Body: json.RawMessage(`{"id":"someone-else"}`)}},
	}
	rt, err := graphhttp.NewReplayTransport(entries)
	if err != nil {
		t.Fatal(err)
	}
	c, err := graphhttp.New(graphhttp.Options{Transport: rt})
	if err != nil {
		t.Fatal(err)
	}
	polls, err := PollCanaries(context.Background(), c, []Canary{{ID: id1}, {ID: id2}, {ID: id3}}, start)
	if err != nil {
		t.Fatal(err)
	}
	if len(polls) != 3 || len(polls[0].Actions) != 1 || polls[0].Actions[0].Name != "wipe" || polls[0].Actions[0].State != "pending" {
		t.Fatalf("poll 1: %+v", polls[0])
	}
	if !polls[1].Gone || polls[1].Error != "" {
		t.Errorf("poll 2 should be gone: %+v", polls[1])
	}
	if polls[2].Error == "" || !strings.Contains(polls[2].Error, "asked for") {
		t.Errorf("poll 3 should be an error poll: %+v", polls[2])
	}
}

type getterFunc func(context.Context, string) ([]byte, error)

func (f getterFunc) Get(ctx context.Context, ref string) ([]byte, error) { return f(ctx, ref) }

func TestPollCanariesErrors(t *testing.T) {
	throttled := getterFunc(func(context.Context, string) ([]byte, error) { return nil, &graphhttp.Error{Status: 429} })
	polls, err := PollCanaries(context.Background(), throttled, []Canary{{ID: id1}}, start)
	if err != nil || polls[0].Error == "" || polls[0].Gone {
		t.Fatalf("throttled: %+v %v", polls, err)
	}
	canceled := getterFunc(func(context.Context, string) ([]byte, error) { return nil, context.Canceled })
	if _, err := PollCanaries(context.Background(), canceled, []Canary{{ID: id1}}, start); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled: got %v", err)
	}
	called := false
	spy := getterFunc(func(context.Context, string) ([]byte, error) { called = true; return nil, nil })
	for _, bad := range []string{"", "../deviceManagement", id1 + "/wipe", id1 + "?x=1"} {
		if _, err := PollCanaries(context.Background(), spy, []Canary{{ID: bad}}, start); err == nil {
			t.Errorf("canary ID %q: want an error", bad)
		}
	}
	if called {
		t.Error("a bad canary ID must be refused before any request")
	}
}

func TestParseDeviceRejects(t *testing.T) {
	for name, body := range map[string]string{
		"not json":   `{`,
		"wrong id":   strings.Replace(device1, id1, id2, 1),
		"wrong type": strings.Replace(device1, `[`, `{`, 1),
	} {
		if _, err := ParseDevice([]byte(body), id1); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	got, err := ParseDevice([]byte(`{"id":"`+id1+`","deviceName":"x","osVersion":"10"}`), id1)
	if err != nil || len(got) != 0 {
		t.Errorf("no actions: %v %v", got, err)
	}
}

// Review finding: one malformed action entry made ParseDevice refuse the
// whole device, so the poll became an error and a real wipe listed next to
// it never alerted. Malformed entries are now kept, and every action on the
// device alerts.
func TestMalformedActionEntryDoesNotHideAWipe(t *testing.T) {
	start := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	body := `{"id":"` + id1 + `","deviceActionResults":[
		{"actionName":"wipe","actionState":"pending","startDateTime":"2026-11-30T10:04:00Z","lastUpdatedDateTime":"2026-11-30T10:04:00Z"},
		{"actionName":"","actionState":"done","startDateTime":"0001-01-01T00:00:00Z"},
		{"actionName":"retire","actionState":"done","startDateTime":"soon"}]}`
	acts, err := ParseDevice([]byte(body), id1)
	if err != nil || len(acts) != 3 {
		t.Fatalf("ParseDevice = %v, %v; want 3 actions", acts, err)
	}
	cfg := Config{Canaries: []Canary{{ID: id1, Name: "CANARY-01"}}, Heartbeat: time.Hour, Started: start}
	alerts, err := Evaluate(cfg, []Poll{{Time: start.Add(5 * time.Minute), Device: id1, Actions: acts}}, start.Add(10*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	var wipe bool
	for _, a := range alerts {
		if a.ID != AlertCanaryAction {
			t.Errorf("unexpected alert %+v", a)
		}
		wipe = wipe || strings.Contains(a.Details, `"wipe"`)
	}
	if len(alerts) != 3 || !wipe {
		t.Errorf("alerts %+v, want 3 including the wipe", alerts)
	}
}
