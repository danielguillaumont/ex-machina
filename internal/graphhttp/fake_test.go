package graphhttp

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"sync"
	"testing"
	"time"
)

// fakeTransport is an in-memory RoundTripper. No sockets are opened.
type fakeTransport struct {
	mu       sync.Mutex
	calls    []*http.Request
	bodies   [][]byte
	handlers []func(*http.Request) *http.Response
}

func (f *fakeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var body []byte
	if req.Body != nil {
		body, _ = io.ReadAll(req.Body)
	}
	f.calls = append(f.calls, req)
	f.bodies = append(f.bodies, body)
	i := len(f.calls) - 1
	if i >= len(f.handlers) {
		i = len(f.handlers) - 1
	}
	return f.handlers[i](req), nil
}

func (f *fakeTransport) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func respond(status int, body string, headers ...string) func(*http.Request) *http.Response {
	return func(req *http.Request) *http.Response {
		h := http.Header{}
		for i := 0; i+1 < len(headers); i += 2 {
			h.Set(headers[i], headers[i+1])
		}
		return &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(bytes.NewBufferString(body)), Request: req}
	}
}

// newTestClient returns a client over ft that records sleeps instead of sleeping.
func newTestClient(t *testing.T, ft http.RoundTripper) (*Client, *[]time.Duration) {
	t.Helper()
	var mu sync.Mutex
	sleeps := []time.Duration{}
	c, err := New(Options{
		Transport: ft,
		Sleep: func(_ context.Context, d time.Duration) error {
			mu.Lock()
			defer mu.Unlock()
			sleeps = append(sleeps, d)
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return c, &sleeps
}
