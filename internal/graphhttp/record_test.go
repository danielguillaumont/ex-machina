package graphhttp

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRecordedErrorReplaysAsTheSameError: a 404 with a body that is not
// JSON (as from a proxy) is recorded with a null body and replays as the
// same 404, so a collector sees the same failure offline.
func TestRecordedErrorReplaysAsTheSameError(t *testing.T) {
	ft := &fakeTransport{handlers: []func(*http.Request) *http.Response{respond(404, "<html>not found</html>")}}
	dir := filepath.Join(t.TempDir(), "rec")
	c, _ := newTestClient(t, &RecordingTransport{Next: ft, Dir: dir})
	if _, err := c.Get(context.Background(), "/v1.0/groups/gone/owners"); !IsStatus(err, 404) {
		t.Fatalf("live Get = %v, want a 404", err)
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	if len(files) != 1 {
		t.Fatalf("%d files recorded, want 1", len(files))
	}
	data, _ := os.ReadFile(files[0])
	if strings.Contains(string(data), "<html>") || !strings.Contains(string(data), `"body": null`) {
		t.Errorf("recorded entry keeps a non-JSON body: %s", data)
	}
	rt, err := LoadReplay(dir)
	if err != nil {
		t.Fatal(err)
	}
	rc, _ := newTestClient(t, rt)
	if _, err := rc.Get(context.Background(), "/v1.0/groups/gone/owners"); !IsStatus(err, 404) {
		t.Fatalf("replayed Get = %v, want the same 404", err)
	}
}

// TestRecordingFailureIsAnError: if a response cannot be written, the
// collection fails instead of producing a recording with silent gaps.
func TestRecordingFailureIsAnError(t *testing.T) {
	notADir := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(notADir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	ft := &fakeTransport{handlers: []func(*http.Request) *http.Response{respond(200, `{"value":[]}`)}}
	c, _ := newTestClient(t, &RecordingTransport{Next: ft, Dir: notADir})
	_, err := c.Get(context.Background(), "/v1.0/users")
	if err == nil || !strings.Contains(err.Error(), "record:") {
		t.Fatalf("Get = %v, want a record: error", err)
	}
}

// TestRecordingPassesTransportErrors: a network error is returned as is
// and nothing is recorded for it.
func TestRecordingPassesTransportErrors(t *testing.T) {
	boom := errors.New("connection reset")
	dir := filepath.Join(t.TempDir(), "rec")
	rec := &RecordingTransport{Next: roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, boom }), Dir: dir}
	req, _ := http.NewRequest(http.MethodGet, BaseURL+"/v1.0/users", nil)
	if _, err := rec.RoundTrip(req); !errors.Is(err, boom) {
		t.Fatalf("RoundTrip = %v, want the transport's error", err)
	}
	if files, _ := filepath.Glob(filepath.Join(dir, "*.json")); len(files) != 0 {
		t.Errorf("recorded %v for a failed request", files)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestRecordingKeepsRequestsThatShareAKey: two reads of /users that differ
// only in $select share a replay key. Both are recorded, and the replay
// serves them in the order they were made.
func TestRecordingKeepsRequestsThatShareAKey(t *testing.T) {
	ft := &fakeTransport{handlers: []func(*http.Request) *http.Response{
		respond(200, `{"value":[{"id":"first"}]}`), respond(200, `{"value":[{"id":"second"}]}`)}}
	dir := filepath.Join(t.TempDir(), "rec")
	c, _ := newTestClient(t, &RecordingTransport{Next: ft, Dir: dir})
	urls := []string{"/v1.0/users?$select=id", "/v1.0/users?$select=id,signInActivity"}
	for _, u := range urls {
		if _, err := c.Get(context.Background(), u); err != nil {
			t.Fatal(err)
		}
	}
	rt, err := LoadReplay(dir)
	if err != nil {
		t.Fatal(err)
	}
	rc, _ := newTestClient(t, rt)
	for i, want := range []string{"first", "second"} {
		body, err := rc.Get(context.Background(), urls[i])
		if err != nil || !strings.Contains(string(body), want) {
			t.Errorf("replay %d = %s (%v), want %q", i, body, err, want)
		}
	}
}
