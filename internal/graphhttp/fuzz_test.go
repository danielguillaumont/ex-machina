package graphhttp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Fuzz targets for everything that reads bytes a server, a recording or a
// caller controls. Run one with, for example:
//
//	go test ./internal/graphhttp -run '^$' -fuzz FuzzCheckBatchBody -fuzztime 60s
//
// Without -fuzz, `go test` runs each target over its seed corpus.

// FuzzCheckBatchBody: whatever the caller's bytes, a $batch the guard lets
// through reaches the server as the guard's own encoding, with only GET
// inner requests, no inner bodies and no keys it did not check (hard rule 1).
func FuzzCheckBatchBody(f *testing.F) {
	for _, s := range []string{
		batchBody(`{"id":"1","method":"GET","url":"/users"}`),
		batchBody(`{"id":"1","method":"POST","METHOD":"GET","url":"/x"}`),
		batchBody(`{"id":"1","method":"POST","method":"GET","url":"/x"}`),
		`{"requests":[{"id":"1","method":"DELETE","url":"/users/x"}],"Requests":[{"id":"2","method":"GET","url":"/me"}]}`,
		batchBody(`{"id":"1","method":"GET","url":"/users","body":{"a":1},"Body":null}`),
		batchBody(`{"id":"1","method":"GET","url":"/users","headers":{"X-HTTP-Method-Override":"DELETE"}}`),
		batchBody(`{"id":"1","method":"GET","url":"https://evil.example/x"}`),
		`{"requests":[]}`, `[]`, `null`, ``, `{"requests":[{}]}`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		req, err := http.NewRequest(http.MethodPost, BaseURL+"/v1.0/$batch", bytes.NewReader(body))
		if err != nil {
			t.Skip()
		}
		if err := CheckRequest(req); err != nil {
			if !errors.Is(err, ErrWriteRefused) {
				t.Fatalf("refusal does not wrap ErrWriteRefused: %v", err)
			}
			return
		}
		sent, err := io.ReadAll(req.Body)
		if err != nil {
			t.Fatal(err)
		}
		if int64(len(sent)) != req.ContentLength {
			t.Fatalf("ContentLength %d, body %d bytes", req.ContentLength, len(sent))
		}
		var env map[string]json.RawMessage
		if err := json.Unmarshal(sent, &env); err != nil {
			t.Fatalf("sent body is not a JSON object: %q", sent)
		}
		if len(env) != 1 || env["requests"] == nil {
			t.Fatalf("sent envelope has keys other than requests: %q", sent)
		}
		var inner []map[string]json.RawMessage
		if err := json.Unmarshal(env["requests"], &inner); err != nil || len(inner) == 0 {
			t.Fatalf("sent requests: %v %q", err, sent)
		}
		if len(inner) > MaxBatchRequests {
			t.Fatalf("sent %d inner requests, max %d", len(inner), MaxBatchRequests)
		}
		for _, r := range inner {
			if h, ok := r["headers"]; ok {
				var hs map[string]string
				if err := json.Unmarshal(h, &hs); err != nil {
					t.Fatalf("sent headers %s: %v", h, err)
				}
				for k := range hs {
					for _, o := range methodOverrideHeaders {
						if strings.EqualFold(k, o) {
							t.Fatalf("sent method-override header %q: %q", k, sent)
						}
					}
				}
			}
			for k, v := range r {
				switch k {
				case "id", "url", "headers":
				case "method":
					if string(v) != `"GET"` {
						t.Fatalf("sent method %s: %q", v, sent)
					}
				default:
					t.Fatalf("sent inner key %q: %q", k, sent)
				}
			}
			var u string
			_ = json.Unmarshal(r["url"], &u)
			if strings.Contains(u, "://") || strings.HasPrefix(u, "//") {
				t.Fatalf("sent absolute inner URL %q", u)
			}
			if l := strings.ToLower(u); strings.Contains(l, "$batch") || strings.Contains(l, "%24batch") {
				t.Fatalf("sent nested $batch %q", u)
			}
		}
	})
}

// FuzzCheckRequest: any method, URL and headers on the outer request. What
// the allowlist accepts is a GET, or a POST to /{version}/$batch, over https
// to Graph, with no method-override header (hard rule 1).
func FuzzCheckRequest(f *testing.F) {
	f.Add("GET", BaseURL+"/v1.0/users", "", "")
	f.Add("POST", BaseURL+"/v1.0/users", "", "")
	f.Add("DELETE", BaseURL+"/v1.0/users/x", "", "")
	f.Add("GET", BaseURL+"/v1.0/users/x", "X-HTTP-Method-Override", "DELETE")
	f.Add("get", BaseURL+"/beta/users", "", "")
	f.Add("GET", "https://evil.example/v1.0/users", "", "")
	f.Add("GET", "http://graph.microsoft.com/v1.0/users", "", "")
	f.Add("POST", BaseURL+"/beta/$batch?x=1", "", "")
	f.Fuzz(func(t *testing.T, method, rawURL, header, value string) {
		req, err := http.NewRequest(method, rawURL, nil)
		if err != nil {
			t.Skip()
		}
		if header != "" {
			req.Header.Set(header, value)
		}
		if err := CheckRequest(req); err != nil {
			if !errors.Is(err, ErrWriteRefused) {
				t.Fatalf("refusal does not wrap ErrWriteRefused: %v", err)
			}
			return
		}
		switch {
		case req.Method != http.MethodGet && req.Method != http.MethodPost:
			t.Fatalf("accepted method %q", req.Method)
		case req.Method == http.MethodPost:
			t.Fatalf("accepted a POST with no body to %s", rawURL) // a batch needs a body
		case req.URL.Scheme != "https" || !strings.EqualFold(req.URL.Host, GraphHost):
			t.Fatalf("accepted %s", req.URL)
		case !strings.HasPrefix(req.URL.Path, "/v1.0/") && !strings.HasPrefix(req.URL.Path, "/beta/"):
			t.Fatalf("accepted path %q", req.URL.Path)
		}
		for _, o := range methodOverrideHeaders {
			if req.Header.Get(o) != "" {
				t.Fatalf("accepted header %s", o)
			}
		}
	})
}

// FuzzForEach: pages from the server, any bytes. Paging must end (cycle
// and page limits) and never panic; a nextLink off Graph is refused before
// it is sent.
func FuzzForEach(f *testing.F) {
	f.Add([]byte(`{"value":[{"id":"1"}],"@odata.nextLink":"https://graph.microsoft.com/v1.0/users?$skiptoken=a"}`), []byte(`{"value":[{"id":"2"}]}`))
	f.Add([]byte(`{"value":[],"@odata.nextLink":"https://evil.example/v1.0/users"}`), []byte(`{}`))
	f.Add([]byte(`{"value":[1,"x",null],"@odata.nextLink":"/v1.0/users"}`), []byte(`{"value":[],"@odata.nextLink":"/v1.0/users"}`))
	f.Add([]byte(`{"value":null}`), []byte(``))
	f.Add([]byte(`not json`), []byte(`{"value":[{}]}`))
	f.Fuzz(func(t *testing.T, first, rest []byte) {
		ft := &fakeTransport{handlers: []func(*http.Request) *http.Response{
			func(*http.Request) *http.Response { return respond(200, string(first))(nil) },
			func(*http.Request) *http.Response { return respond(200, string(rest))(nil) },
		}}
		c, err := New(Options{Transport: ft, Sleep: skipSleep, MaxRetries: 1})
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		_ = c.ForEach(context.Background(), "/v1.0/users", func(json.RawMessage) error { n++; return nil })
		for _, r := range ft.calls {
			if !strings.EqualFold(r.URL.Host, GraphHost) {
				t.Fatalf("request sent to %s", r.URL.Host)
			}
		}
	})
}

// FuzzBatchResponse: a $batch response body, any bytes. Batch must not
// panic, must keep the response order it promises when it succeeds, and
// must stop retrying.
func FuzzBatchResponse(f *testing.F) {
	f.Add([]byte(`{"responses":[{"id":"0","status":200,"body":{"value":[]}},{"id":"1","status":404,"body":{"error":{"code":"Request_ResourceNotFound"}}}]}`), 200)
	f.Add([]byte(`{"responses":[{"id":"9","status":200}]}`), 200)
	f.Add([]byte(`{"responses":[{"id":"0","status":429,"headers":{"Retry-After":"1"}}]}`), 200)
	f.Add([]byte(`{"responses":[{"id":"0","status":200},{"id":"0","status":200}]}`), 200)
	f.Add([]byte(`{"error":{"code":"x","message":"y"}}`), 400)
	f.Add([]byte(``), 503)
	f.Fuzz(func(t *testing.T, body []byte, status int) {
		if status < 100 || status > 599 {
			status = 200
		}
		ft := &fakeTransport{handlers: []func(*http.Request) *http.Response{respond(status, string(body))}}
		c, err := New(Options{Transport: ft, Sleep: skipSleep, MaxRetries: 2})
		if err != nil {
			t.Fatal(err)
		}
		reqs := []BatchRequest{{URL: "/users/a"}, {URL: "/users/b"}}
		resps, err := c.Batch(context.Background(), "v1.0", reqs)
		if err == nil && len(resps) != len(reqs) {
			t.Fatalf("%d responses for %d requests", len(resps), len(reqs))
		}
		if err == nil {
			// Batch fills in IDs "0", "1"... and returns responses in
			// request order, whatever order the server used.
			for i, r := range resps {
				if r.ID != strconv.Itoa(i) {
					t.Fatalf("response %d has id %q: order not kept", i, r.ID)
				}
			}
		}
		for _, r := range resps {
			_ = r.Err()
		}
		if ft.count() > 10 {
			t.Fatalf("%d requests: retries are not bounded", ft.count())
		}
	})
}

// FuzzErrorBody: Graph error bodies of any shape.
func FuzzErrorBody(f *testing.F) {
	f.Add(403, []byte(`{"error":{"code":"Authorization_RequestDenied","message":"Insufficient privileges","innerError":{"request-id":"x"}}}`))
	f.Add(500, []byte(`<html>oops</html>`))
	f.Add(429, []byte(`{"error":null}`))
	f.Fuzz(func(t *testing.T, status int, body []byte) {
		e := newError(status, http.Header{"Retry-After": {"5"}}, body)
		if e == nil {
			t.Fatal("nil error")
		}
		if e.Status != status {
			t.Fatalf("status %d, want %d", e.Status, status)
		}
		// The status always leads the message, whatever the body says.
		if want := "graph: HTTP " + strconv.Itoa(status); !strings.HasPrefix(e.Error(), want) {
			t.Fatalf("message %q does not start with %q", e.Error(), want)
		}
	})
}

// FuzzReplayEntries: fixture and recording files, any bytes.
func FuzzReplayEntries(f *testing.F) {
	f.Add([]byte(`{"request":{"method":"GET","url":"/v1.0/users"},"response":{"status":200,"body":{"value":[]}}}`))
	f.Add([]byte(`[{"request":{"method":"GET","url":"/beta/deviceManagement/managedDevices?$top=999"},"response":{"body":{}}}]`))
	f.Add([]byte(`{"request":{"method":"POST","url":"/v1.0/users"},"response":{}}`))
	f.Add([]byte(`{"request":{"method":"GET","url":"https://evil.example/x"},"response":{}}`))
	f.Add([]byte(`{"unknown":1}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		es, err := decodeEntries(raw)
		if err != nil {
			return
		}
		rt, err := NewReplayTransport(es)
		if err != nil {
			return
		}
		c, err := New(Options{Transport: rt, Sleep: skipSleep, MaxRetries: 1})
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range es {
			if e.Request.Method == http.MethodGet && strings.HasPrefix(e.Request.URL, "/") {
				_, _ = c.Get(context.Background(), e.Request.URL)
			}
		}
	})
}

func skipSleep(context.Context, time.Duration) error { return nil }
