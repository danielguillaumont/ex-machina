package graphhttp

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type failingTokens struct{}

func (failingTokens) Token(context.Context) (string, error) { return "", errors.New("AADSTS700016") }

func noSleep(context.Context, time.Duration) error { return nil }

// TestTokenErrorIsNotRetried: a token error is local; asking Graph again
// cannot fix it, so nothing is sent.
func TestTokenErrorIsNotRetried(t *testing.T) {
	ft := &fakeTransport{handlers: []func(*http.Request) *http.Response{respond(200, `{}`)}}
	c, err := New(Options{Transport: ft, Tokens: failingTokens{}, Sleep: noSleep})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Get(context.Background(), "/v1.0/users")
	if err == nil || !strings.Contains(err.Error(), "get token") || strings.Contains(err.Error(), "giving up") {
		t.Errorf("err = %v, want a token error without retries", err)
	}
	if ft.count() != 0 {
		t.Errorf("transport saw %d requests, want 0", ft.count())
	}
}

// TestRecordingFailureIsNotRetried: a recording that cannot be written (a
// full disk, a file where the directory should be) stops the request
// instead of sending it to Graph again and again.
func TestRecordingFailureIsNotRetried(t *testing.T) {
	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	ft := &fakeTransport{handlers: []func(*http.Request) *http.Response{respond(200, `{"value":[]}`)}}
	c, err := New(Options{Transport: &RecordingTransport{Next: ft, Dir: filepath.Join(blocker, "graph")}, Sleep: noSleep})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Get(context.Background(), "/v1.0/users")
	if err == nil || !strings.Contains(err.Error(), "record:") || strings.Contains(err.Error(), "giving up") {
		t.Errorf("err = %v, want a recording error without retries", err)
	}
	if ft.count() != 1 {
		t.Errorf("transport saw %d requests, want 1", ft.count())
	}
}

// TestRequestsHaveTimeouts: a stalled connection must not hang a
// collection.
func TestRequestsHaveTimeouts(t *testing.T) {
	c, err := New(Options{Transport: &fakeTransport{}})
	if err != nil {
		t.Fatal(err)
	}
	if c.http.Timeout != RequestTimeout || RequestTimeout <= 0 {
		t.Errorf("client timeout %s, want %s", c.http.Timeout, RequestTimeout)
	}
	if tr := liveHTTP(); tr.ResponseHeaderTimeout <= 0 {
		t.Errorf("live transport has no response header timeout")
	}
}

// Review finding: a request missing from a recording was retried seven
// times and reported as "giving up after 7 attempts". The answer cannot
// change, so it is returned at once.
func TestReplayMissIsNotRetried(t *testing.T) {
	rt, err := NewReplayTransport([]Entry{{
		Request:  EntryRequest{Method: http.MethodGet, URL: "/v1.0/groups"},
		Response: EntryResponse{Status: 200, Body: []byte(`{"value":[]}`)},
	}})
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(Options{Transport: rt, Sleep: noSleep})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Get(context.Background(), "/v1.0/users")
	if !errors.Is(err, ErrNoReplay) || strings.Contains(err.Error(), "giving up") {
		t.Errorf("err = %v, want ErrNoReplay without retries", err)
	}
}

// Review finding: the recorder wrote a response larger than the client
// accepts to disk before the client refused it.
func TestOversizedResponseIsNotRecorded(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "graph")
	big := `{"value":"` + strings.Repeat("a", maxResponseBody) + `"}`
	ft := &fakeTransport{handlers: []func(*http.Request) *http.Response{respond(200, big)}}
	c, err := New(Options{Transport: &RecordingTransport{Next: ft, Dir: dir}, Sleep: noSleep})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Get(context.Background(), "/v1.0/users"); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("err = %v, want the size refusal", err)
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*"))
	if len(files) != 0 {
		t.Errorf("recorded %v", files)
	}
}

// Egress review: LiveTransport was exported and unguarded, so code calling
// it directly could send a write. It now refuses one itself (hard rule 1).
//
// The test never dials: it checks that LiveTransport is the guard, then
// swaps the guard's network transport for one that fails the test if
// reached. A regression must not turn this test into a real request.
func TestLiveTransportRefusesWrites(t *testing.T) {
	rt, ok := LiveTransport().(readOnlyTransport)
	if !ok {
		t.Fatalf("LiveTransport is %T, want the read-only guard", LiveTransport())
	}
	if _, ok := rt.next.(*http.Transport); !ok {
		t.Fatalf("the guard wraps %T, want the live *http.Transport", rt.next)
	}
	rt.next = transportFunc(func(r *http.Request) (*http.Response, error) {
		t.Fatalf("%s %s reached the network transport", r.Method, r.URL)
		return nil, nil
	})
	for _, m := range []string{http.MethodDelete, http.MethodPatch, http.MethodPut, http.MethodPost} {
		req, err := http.NewRequest(m, BaseURL+"/v1.0/deviceManagement/managedDevices/x/wipe", nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := rt.RoundTrip(req); !errors.Is(err, ErrWriteRefused) {
			t.Errorf("%s: err = %v, want ErrWriteRefused", m, err)
		}
	}
}

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
