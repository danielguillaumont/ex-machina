package graphhttp

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

// TestSleepContextStopsOnCancel: the default sleep honors cancellation,
// so a long Retry-After never outlives Ctrl-C or a job timeout.
func TestSleepContextStopsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	if err := sleepContext(ctx, time.Hour); !errors.Is(err, context.Canceled) {
		t.Fatalf("sleepContext on a canceled context = %v, want context.Canceled", err)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("sleepContext waited %v on a canceled context", d)
	}
	if err := sleepContext(context.Background(), time.Millisecond); err != nil {
		t.Fatalf("short sleep: %v", err)
	}

	// Canceled while waiting, not before: checking ctx.Err() once and then
	// sleeping would wait the full hour here.
	ctx, cancel = context.WithCancel(context.Background())
	go func() {
		time.Sleep(20 * time.Millisecond)
		cancel()
	}()
	start = time.Now()
	if err := sleepContext(ctx, time.Hour); !errors.Is(err, context.Canceled) {
		t.Fatalf("sleepContext canceled during the wait = %v, want context.Canceled", err)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("sleepContext waited %v after a cancel during the wait", d)
	}
}

// TestBatchStopsWhenCancelledDuringRetryWait: a throttled inner request
// waits before its retry; canceling during that wait ends the batch with
// the context's error, and no further request is sent.
func TestBatchStopsWhenCancelledDuringRetryWait(t *testing.T) {
	ft := &fakeTransport{handlers: []func(*http.Request) *http.Response{
		respond(200, `{"responses":[{"id":"0","status":429,"headers":{"Retry-After":"30"}}]}`),
	}}
	c, err := New(Options{Transport: ft, Sleep: func(context.Context, time.Duration) error { return context.Canceled }})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Batch(context.Background(), "v1.0", []BatchRequest{{URL: "/users/a"}})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Batch = %v, want context.Canceled", err)
	}
	if n := ft.count(); n != 1 {
		t.Fatalf("%d requests sent, want 1", n)
	}
}

// TestBatchEnvelopeErrors: a failed $batch POST is a Graph error the
// caller can test with IsStatus; a malformed or incomplete response is an
// error, never a partial result.
func TestBatchEnvelopeErrors(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		status     int
		want       string
	}{
		{"forbidden", `{"error":{"code":"Authorization_RequestDenied","message":"no"}}`, 403, "HTTP 403"},
		{"not json", `<html>`, 200, "decode batch response"},
		{"missing id", `{"responses":[{"id":"0","status":200}]}`, 200, `missing id "1"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ft := &fakeTransport{handlers: []func(*http.Request) *http.Response{respond(tc.status, tc.body)}}
			c, _ := newTestClient(t, ft)
			resps, err := c.Batch(context.Background(), "v1.0", []BatchRequest{{URL: "/users/a"}, {URL: "/users/b"}})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Batch = %v, want an error containing %q", err, tc.want)
			}
			if resps != nil {
				t.Errorf("partial result returned with the error: %v", resps)
			}
			if tc.status == 403 && !IsStatus(err, 404, 403) {
				t.Errorf("IsStatus(err, 404, 403) = false for %v", err)
			}
		})
	}
}

// TestIsStatus: matches a Graph error by status, through wrapping, and
// nothing else.
func TestIsStatus(t *testing.T) {
	ge := &Error{Status: 404, Code: "Request_ResourceNotFound"}
	wrapped := fmt.Errorf("collect owners: %w", ge)
	for _, tc := range []struct {
		err      error
		statuses []int
		want     bool
	}{
		{ge, []int{404}, true},
		{wrapped, []int{403, 404}, true},
		{wrapped, []int{403}, false},
		{wrapped, nil, false},
		{errors.New("HTTP 404"), []int{404}, false},
		{nil, []int{404}, false},
	} {
		if got := IsStatus(tc.err, tc.statuses...); got != tc.want {
			t.Errorf("IsStatus(%v, %v) = %v, want %v", tc.err, tc.statuses, got, tc.want)
		}
	}
}

// TestBatchResponseErr: an inner failure becomes a *Error with Graph's
// code, message and request ID; inner success is nil.
func TestBatchResponseErr(t *testing.T) {
	if err := (BatchResponse{Status: 204}).Err(); err != nil {
		t.Errorf("204: %v", err)
	}
	r := BatchResponse{Status: 403, Headers: map[string]string{"request-id": "rid-1"},
		Body: []byte(`{"error":{"code":"Authorization_RequestDenied","message":"Insufficient privileges"}}`)}
	var ge *Error
	if !errors.As(r.Err(), &ge) {
		t.Fatalf("Err() = %v, want *Error", r.Err())
	}
	if ge.Status != 403 || ge.Code != "Authorization_RequestDenied" || ge.Message != "Insufficient privileges" || ge.RequestID != "rid-1" {
		t.Errorf("Err() = %+v", ge)
	}
}
