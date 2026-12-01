package graphhttp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestReplayKey(t *testing.T) {
	tests := []struct {
		method, url, want string
	}{
		{"GET", "/v1.0/users", "GET /v1.0/users"},
		{"get", "https://graph.microsoft.com/v1.0/users", "GET /v1.0/users"},
		{"GET", "/v1.0/users?$select=id,displayName&$top=999", "GET /v1.0/users"},
		{"GET", "/v1.0/users?$skiptoken=b&$filter=a", "GET /v1.0/users?$filter=a&$skiptoken=b"},
		{"GET", "/v1.0/users?$filter=a&$skiptoken=b", "GET /v1.0/users?$filter=a&$skiptoken=b"},
		{"GET", "/beta/deviceManagement/roleAssignments?$expand=roleDefinition", "GET /beta/deviceManagement/roleAssignments?$expand=roleDefinition"},
		{"GET", "/v1.0/users?%24filter=a", "GET /v1.0/users?$filter=a"},
	}
	for _, tt := range tests {
		got, err := ReplayKey(tt.method, tt.url)
		if err != nil {
			t.Fatal(err)
		}
		if got != tt.want {
			t.Errorf("ReplayKey(%s, %s) = %q, want %q", tt.method, tt.url, got, tt.want)
		}
	}
	if _, err := ReplayKey("GET", "https://evil.example/v1.0/users"); err == nil {
		t.Error("foreign host accepted")
	}
}

func replayClient(t *testing.T, entries []Entry) *Client {
	t.Helper()
	rt, err := NewReplayTransport(entries)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := newTestClient(t, rt)
	return c
}

func TestReplayServesEntriesAndPages(t *testing.T) {
	c := replayClient(t, []Entry{
		{Request: EntryRequest{Method: "GET", URL: "/v1.0/users"}, Response: EntryResponse{Body: json.RawMessage(`{"value":[{"id":"1"}],"@odata.nextLink":"https://graph.microsoft.com/v1.0/users?$skiptoken=2"}`)}},
		{Request: EntryRequest{Method: "GET", URL: "https://graph.microsoft.com/v1.0/users?$skiptoken=2"}, Response: EntryResponse{Body: json.RawMessage(`{"value":[{"id":"2"}]}`)}},
	})
	type user struct{ ID string }
	got, err := GetAll[user](context.Background(), c, "/v1.0/users?$select=id&$top=999")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
}

func TestReplayMissingEntryIsAnError(t *testing.T) {
	c := replayClient(t, []Entry{{Request: EntryRequest{Method: "GET", URL: "/v1.0/users"}}})
	_, err := c.Get(context.Background(), "/v1.0/groups")
	if !errors.Is(err, ErrNoReplay) {
		t.Fatalf("err = %v, want ErrNoReplay", err)
	}
	if !strings.Contains(err.Error(), "GET /v1.0/groups") {
		t.Errorf("error should name the missing key: %v", err)
	}
}

func TestReplaySequenceThenRepeatLast(t *testing.T) {
	c := replayClient(t, []Entry{
		{Request: EntryRequest{Method: "GET", URL: "/v1.0/users"}, Response: EntryResponse{Status: 429, Headers: map[string]string{"Retry-After": "1"}}},
		{Request: EntryRequest{Method: "GET", URL: "/v1.0/users"}, Response: EntryResponse{Status: 200, Body: json.RawMessage(`{"n":1}`)}},
	})
	for i := 0; i < 3; i++ {
		body, err := c.Get(context.Background(), "/v1.0/users")
		if err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
		if string(body) != `{"n":1}` {
			t.Errorf("call %d: body %s", i, body)
		}
	}
}

func TestReplayAnswersBatchFromIndividualEntries(t *testing.T) {
	c := replayClient(t, []Entry{
		{Request: EntryRequest{Method: "GET", URL: "/v1.0/groups/a/owners"}, Response: EntryResponse{Body: json.RawMessage(`{"value":[{"id":"o1"}]}`)}},
		{Request: EntryRequest{Method: "GET", URL: "/v1.0/groups/b/owners"}, Response: EntryResponse{Status: 404, Body: json.RawMessage(`{"error":{"code":"NotFound"}}`)}},
	})
	resps, err := c.Batch(context.Background(), "v1.0", []BatchRequest{{URL: "/groups/a/owners"}, {URL: "groups/b/owners"}})
	if err != nil {
		t.Fatal(err)
	}
	if resps[0].Status != 200 || !strings.Contains(string(resps[0].Body), "o1") {
		t.Errorf("resp 0 = %+v", resps[0])
	}
	if !IsStatus(resps[1].Err(), 404) {
		t.Errorf("resp 1 = %+v", resps[1])
	}
}

func TestReplayIsStillReadOnly(t *testing.T) {
	c := replayClient(t, []Entry{{Request: EntryRequest{Method: "DELETE", URL: "/v1.0/users/1"}, Response: EntryResponse{Status: 204}}})
	_, err := c.do(context.Background(), http.MethodDelete, BaseURL+"/v1.0/users/1", nil)
	if !errors.Is(err, ErrWriteRefused) {
		t.Fatalf("err = %v; the allowlist must sit in front of replay too", err)
	}
}

func TestLoadReplayFromDirectory(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "groups")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(path, s string) {
		if err := os.WriteFile(path, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(dir, "users.json"), `{"request":{"method":"GET","url":"/v1.0/users"},"response":{"status":200,"body":{"value":[]}}}`)
	write(filepath.Join(sub, "owners.json"), `[
	  {"request":{"method":"GET","url":"/v1.0/groups/a/owners"},"response":{"body":{"value":[]}}},
	  {"request":{"method":"GET","url":"/v1.0/groups/b/owners"},"response":{"body":{"value":[]}}}
	]`)
	write(filepath.Join(dir, "README.md"), "ignored")

	rt, err := LoadReplay(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(rt.entries) != 3 {
		t.Errorf("loaded %d keys, want 3", len(rt.entries))
	}
}

func TestLoadReplayRejectsTypos(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "x.json"), []byte(`{"request":{"method":"GET","url":"/v1.0/users"},"resp":{}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadReplay(dir); err == nil {
		t.Fatal("unknown field accepted; typos in fixtures must fail loudly")
	}
}

func TestLoadReplayEmptyDir(t *testing.T) {
	if _, err := LoadReplay(t.TempDir()); err == nil {
		t.Fatal("empty replay dir accepted")
	}
}

func TestRecordThenReplay(t *testing.T) {
	ft := &fakeTransport{}
	ft.handlers = []func(*http.Request) *http.Response{
		respond(200, `{"value":[{"id":"u1"}]}`),
		respond(200, `{"responses":[{"id":"0","status":200,"body":{"value":[{"id":"o1"}]}},{"id":"1","status":429,"headers":{"Retry-After":"1"}}]}`),
		respond(200, `{"responses":[{"id":"1","status":200,"body":{"value":[]}}]}`),
	}
	dir := filepath.Join(t.TempDir(), "rec")
	rec := &RecordingTransport{Next: ft, Dir: dir}
	c2, _ := newTestClient(t, rec)
	c2.tokens = staticToken("secret-token-value")

	ctx := context.Background()
	if _, err := c2.Get(ctx, "/v1.0/users?$select=id"); err != nil {
		t.Fatal(err)
	}
	if _, err := c2.Batch(ctx, "v1.0", []BatchRequest{{URL: "/groups/a/owners"}, {URL: "/groups/b/owners"}}); err != nil {
		t.Fatal(err)
	}

	files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	if len(files) != 3 {
		t.Fatalf("recorded %d files, want 3 (users, owners a, owners b): %v", len(files), files)
	}
	for _, f := range files {
		data, _ := os.ReadFile(f)
		if strings.Contains(string(data), "secret-token-value") {
			t.Fatalf("token leaked into recording %s", f)
		}
		if strings.Contains(string(data), "429") {
			t.Errorf("throttled response recorded in %s", f)
		}
		if runtime.GOOS != "windows" {
			st, _ := os.Stat(f)
			if st.Mode().Perm() != 0o600 {
				t.Errorf("%s mode = %v, want 0600", f, st.Mode().Perm())
			}
		}
	}

	// The recording replays the same results without the network.
	rt, err := LoadReplay(dir)
	if err != nil {
		t.Fatal(err)
	}
	rc, _ := newTestClient(t, rt)
	resps, err := rc.Batch(ctx, "v1.0", []BatchRequest{{URL: "/groups/b/owners"}, {URL: "/groups/a/owners"}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(resps[1].Body), "o1") {
		t.Errorf("replayed batch = %+v", resps)
	}
	if _, err := rc.Get(ctx, "/v1.0/users"); err != nil {
		t.Errorf("replay users: %v", err)
	}
}

func TestFileNameIsSafeAndStable(t *testing.T) {
	a := FileName("GET /v1.0/groups/a/owners?$filter=x eq 'y'")
	b := FileName("GET /v1.0/groups/a/owners?$filter=x eq 'y'")
	if a != b {
		t.Error("FileName not stable")
	}
	if strings.ContainsAny(a, `/\:?*"<>| '`) {
		t.Errorf("unsafe file name %q", a)
	}
	if FileName("GET /v1.0/a") == FileName("GET /v1.0/b") {
		t.Error("distinct keys collide")
	}
}
