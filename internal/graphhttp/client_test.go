package graphhttp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestGetJSON(t *testing.T) {
	ft := &fakeTransport{handlers: []func(*http.Request) *http.Response{respond(200, `{"id":"u1"}`)}}
	c, _ := newTestClient(t, ft)
	var v struct{ ID string }
	if err := c.GetJSON(context.Background(), "/v1.0/users/u1", &v); err != nil {
		t.Fatal(err)
	}
	if v.ID != "u1" {
		t.Errorf("ID = %q", v.ID)
	}
	req := ft.calls[0]
	if req.URL.String() != "https://graph.microsoft.com/v1.0/users/u1" {
		t.Errorf("url = %s", req.URL)
	}
	if req.Header.Get("Authorization") != "" {
		t.Errorf("no token source configured, but Authorization was sent")
	}
}

type staticToken string

func (s staticToken) Token(context.Context) (string, error) { return string(s), nil }

type failingToken struct{}

func (failingToken) Token(context.Context) (string, error) { return "", errors.New("no creds") }

func TestBearerToken(t *testing.T) {
	ft := &fakeTransport{handlers: []func(*http.Request) *http.Response{respond(200, `{}`)}}
	c, err := New(Options{Transport: ft, Tokens: staticToken("tok")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Get(context.Background(), "/v1.0/me"); err != nil {
		t.Fatal(err)
	}
	if got := ft.calls[0].Header.Get("Authorization"); got != "Bearer tok" {
		t.Errorf("Authorization = %q", got)
	}
}

func TestTokenErrorIsReturned(t *testing.T) {
	ft := &fakeTransport{handlers: []func(*http.Request) *http.Response{respond(200, `{}`)}}
	c, _ := New(Options{Transport: ft, Tokens: failingToken{}, MaxRetries: 1, Sleep: func(context.Context, time.Duration) error { return nil }})
	_, err := c.Get(context.Background(), "/v1.0/me")
	if err == nil || !strings.Contains(err.Error(), "no creds") {
		t.Fatalf("err = %v", err)
	}
	if ft.count() != 0 {
		t.Errorf("request sent without a token")
	}
}

func TestPathMustBeRooted(t *testing.T) {
	ft := &fakeTransport{handlers: []func(*http.Request) *http.Response{respond(200, `{}`)}}
	c, _ := newTestClient(t, ft)
	if _, err := c.Get(context.Background(), "v1.0/users"); err == nil {
		t.Fatal("relative path without leading slash should fail")
	}
}

func TestRetryAfterSecondsIsHonoured(t *testing.T) {
	ft := &fakeTransport{handlers: []func(*http.Request) *http.Response{
		respond(429, `{"error":{"code":"TooManyRequests"}}`, "Retry-After", "7"),
		respond(503, ``, "Retry-After", "2"),
		respond(200, `{"ok":true}`),
	}}
	c, sleeps := newTestClient(t, ft)
	if _, err := c.Get(context.Background(), "/v1.0/users"); err != nil {
		t.Fatal(err)
	}
	want := []time.Duration{7 * time.Second, 2 * time.Second}
	if len(*sleeps) != 2 || (*sleeps)[0] != want[0] || (*sleeps)[1] != want[1] {
		t.Errorf("sleeps = %v, want %v", *sleeps, want)
	}
}

func TestBackoffWithoutRetryAfter(t *testing.T) {
	ft := &fakeTransport{handlers: []func(*http.Request) *http.Response{
		respond(504, ``), respond(502, ``), respond(200, `{}`),
	}}
	c, sleeps := newTestClient(t, ft)
	if _, err := c.Get(context.Background(), "/v1.0/users"); err != nil {
		t.Fatal(err)
	}
	if len(*sleeps) != 2 {
		t.Fatalf("sleeps = %v", *sleeps)
	}
	for i, d := range *sleeps {
		if d <= 0 || d > 61*time.Second {
			t.Errorf("sleep %d = %v out of range", i, d)
		}
	}
}

func TestRetriesAreBounded(t *testing.T) {
	ft := &fakeTransport{handlers: []func(*http.Request) *http.Response{respond(429, ``, "Retry-After", "1")}}
	c, err := New(Options{Transport: ft, MaxRetries: 3, Sleep: func(context.Context, time.Duration) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Get(context.Background(), "/v1.0/users")
	if !IsStatus(err, 429) {
		t.Fatalf("err = %v, want wrapped 429", err)
	}
	if ft.count() != 4 {
		t.Errorf("attempts = %d, want 4 (1 + 3 retries)", ft.count())
	}
}

func TestRetryAfterCap(t *testing.T) {
	ft := &fakeTransport{handlers: []func(*http.Request) *http.Response{respond(429, ``, "Retry-After", "3600")}}
	c, err := New(Options{Transport: ft, MaxRetryAfter: time.Minute, Sleep: func(context.Context, time.Duration) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Get(context.Background(), "/v1.0/users")
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("err = %v, want Retry-After cap error", err)
	}
}

func TestNonRetryableErrorIsTyped(t *testing.T) {
	ft := &fakeTransport{handlers: []func(*http.Request) *http.Response{
		respond(403, `{"error":{"code":"Authorization_RequestDenied","message":"Insufficient privileges","innerError":{"request-id":"r-1"}}}`),
	}}
	c, sleeps := newTestClient(t, ft)
	_, err := c.Get(context.Background(), "/v1.0/users")
	var ge *Error
	if !errors.As(err, &ge) {
		t.Fatalf("err = %v, want *Error", err)
	}
	if ge.Status != 403 || ge.Code != "Authorization_RequestDenied" || ge.RequestID != "r-1" {
		t.Errorf("error = %+v", ge)
	}
	if !strings.Contains(ge.Error(), "Insufficient privileges") {
		t.Errorf("Error() = %q", ge.Error())
	}
	if len(*sleeps) != 0 {
		t.Errorf("403 must not be retried")
	}
}

func TestContextCancelStopsRetries(t *testing.T) {
	ft := &fakeTransport{handlers: []func(*http.Request) *http.Response{respond(429, ``, "Retry-After", "1")}}
	ctx, cancel := context.WithCancel(context.Background())
	c, err := New(Options{Transport: ft, Sleep: func(ctx context.Context, _ time.Duration) error {
		cancel()
		return ctx.Err()
	}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Get(ctx, "/v1.0/users")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		in   string
		want time.Duration
		ok   bool
	}{
		{"", 0, false},
		{"0", 0, true},
		{"30", 30 * time.Second, true},
		{" 5 ", 5 * time.Second, true},
		{"-1", 0, false},
		{"soon", 0, false},
		{"1.5", 0, false},
		{now.Add(90 * time.Second).Format(http.TimeFormat), 90 * time.Second, true},
		{now.Add(-time.Hour).Format(http.TimeFormat), 0, true},
	}
	for _, tt := range tests {
		got, ok := parseRetryAfter(tt.in, now)
		if got != tt.want || ok != tt.ok {
			t.Errorf("parseRetryAfter(%q) = %v, %v; want %v, %v", tt.in, got, ok, tt.want, tt.ok)
		}
	}
}

func TestForEachFollowsNextLink(t *testing.T) {
	ft := &fakeTransport{handlers: []func(*http.Request) *http.Response{
		respond(200, `{"value":[{"id":"1"},{"id":"2"}],"@odata.nextLink":"https://graph.microsoft.com/v1.0/users?$skiptoken=p2"}`),
		respond(200, `{"value":[{"id":"3"}]}`),
	}}
	c, _ := newTestClient(t, ft)
	type user struct{ ID string }
	users, err := GetAll[user](context.Background(), c, "/v1.0/users?$select=id")
	if err != nil {
		t.Fatal(err)
	}
	if len(users) != 3 || users[2].ID != "3" {
		t.Errorf("users = %+v", users)
	}
	if got := ft.calls[1].URL.Query().Get("$skiptoken"); got != "p2" {
		t.Errorf("second page skiptoken = %q", got)
	}
}

func TestForEachRejectsForeignNextLink(t *testing.T) {
	ft := &fakeTransport{handlers: []func(*http.Request) *http.Response{
		respond(200, `{"value":[],"@odata.nextLink":"https://evil.example/v1.0/users?$skiptoken=p2"}`),
	}}
	c, _ := newTestClient(t, ft)
	err := c.ForEach(context.Background(), "/v1.0/users", func(json.RawMessage) error { return nil })
	if !errors.Is(err, ErrWriteRefused) {
		t.Fatalf("err = %v, want ErrWriteRefused for foreign nextLink", err)
	}
}

func TestForEachDetectsCycle(t *testing.T) {
	ft := &fakeTransport{handlers: []func(*http.Request) *http.Response{
		respond(200, `{"value":[],"@odata.nextLink":"https://graph.microsoft.com/v1.0/users"}`),
	}}
	c, _ := newTestClient(t, ft)
	err := c.ForEach(context.Background(), "https://graph.microsoft.com/v1.0/users", func(json.RawMessage) error { return nil })
	if err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Fatalf("err = %v, want cycle error", err)
	}
}

func TestForEachStopsOnCallbackError(t *testing.T) {
	ft := &fakeTransport{handlers: []func(*http.Request) *http.Response{
		respond(200, `{"value":[{"id":"1"},{"id":"2"}]}`),
	}}
	c, _ := newTestClient(t, ft)
	stop := errors.New("stop")
	n := 0
	err := c.ForEach(context.Background(), "/v1.0/users", func(json.RawMessage) error { n++; return stop })
	if !errors.Is(err, stop) || n != 1 {
		t.Fatalf("err = %v, n = %d", err, n)
	}
}

func TestRedactQuery(t *testing.T) {
	got := redactQuery("https://graph.microsoft.com/v1.0/users?$filter=id eq 'secret'")
	if strings.Contains(got, "secret") {
		t.Errorf("redactQuery leaked query: %q", got)
	}
}
