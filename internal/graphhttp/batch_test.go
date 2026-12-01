package graphhttp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

// batchEcho answers each inner request with status 200 and {"url": <url>},
// except IDs in throttle, which get 429 the first time they are seen.
func batchEcho(t *testing.T, throttle map[string]bool) func(*http.Request) *http.Response {
	return func(req *http.Request) *http.Response {
		var env batchEnvelope
		body, _ := req.GetBody()
		if err := json.NewDecoder(body).Decode(&env); err != nil {
			t.Fatalf("decode batch: %v", err)
		}
		var out batchResponseEnvelope
		// Answer in reverse order: Graph does not guarantee response order.
		for i := len(env.Requests) - 1; i >= 0; i-- {
			r := env.Requests[i]
			if throttle[r.ID] {
				delete(throttle, r.ID)
				out.Responses = append(out.Responses, BatchResponse{ID: r.ID, Status: 429, Headers: map[string]string{"Retry-After": "3"}})
				continue
			}
			b, _ := json.Marshal(map[string]string{"url": r.URL})
			out.Responses = append(out.Responses, BatchResponse{ID: r.ID, Status: 200, Body: b})
		}
		b, _ := json.Marshal(out)
		return respond(200, string(b))(req)
	}
}

func TestBatchChunksAndPreservesOrder(t *testing.T) {
	ft := &fakeTransport{}
	ft.handlers = []func(*http.Request) *http.Response{batchEcho(t, nil)}
	c, _ := newTestClient(t, ft)

	reqs := make([]BatchRequest, 45)
	for i := range reqs {
		reqs[i] = BatchRequest{URL: fmt.Sprintf("/groups/g%d/owners", i)}
	}
	resps, err := c.Batch(context.Background(), "v1.0", reqs)
	if err != nil {
		t.Fatal(err)
	}
	if ft.count() != 3 {
		t.Errorf("batches sent = %d, want 3 (20+20+5)", ft.count())
	}
	for i, r := range resps {
		var b struct{ URL string }
		_ = json.Unmarshal(r.Body, &b)
		if want := fmt.Sprintf("/groups/g%d/owners", i); b.URL != want {
			t.Fatalf("response %d is for %q, want %q", i, b.URL, want)
		}
		if r.Err() != nil {
			t.Errorf("response %d: %v", i, r.Err())
		}
	}
	if reqs[0].ID != "" {
		t.Errorf("Batch mutated the caller's slice")
	}
}

func TestBatchRetriesThrottledInnerRequests(t *testing.T) {
	ft := &fakeTransport{}
	ft.handlers = []func(*http.Request) *http.Response{batchEcho(t, map[string]bool{"b": true})}
	c, sleeps := newTestClient(t, ft)
	resps, err := c.Batch(context.Background(), "beta", []BatchRequest{{ID: "a", URL: "/x"}, {ID: "b", URL: "/y"}})
	if err != nil {
		t.Fatal(err)
	}
	if ft.count() != 2 {
		t.Errorf("batches sent = %d, want 2", ft.count())
	}
	if len(*sleeps) != 1 || (*sleeps)[0] != 3*time.Second {
		t.Errorf("sleeps = %v, want [3s]", *sleeps)
	}
	if resps[1].Status != 200 {
		t.Errorf("throttled request not retried: %+v", resps[1])
	}
	if !strings.HasSuffix(ft.calls[1].URL.Path, "/beta/$batch") {
		t.Errorf("retry went to %s", ft.calls[1].URL.Path)
	}
	// The retry batch must contain only the throttled request.
	var env batchEnvelope
	_ = json.Unmarshal(ft.bodies[1], &env)
	if len(env.Requests) != 1 || env.Requests[0].ID != "b" {
		t.Errorf("retry batch = %+v", env.Requests)
	}
}

func TestBatchInnerErrorsAreReturnedNotRaised(t *testing.T) {
	ft := &fakeTransport{handlers: []func(*http.Request) *http.Response{
		respond(200, `{"responses":[{"id":"1","status":404,"body":{"error":{"code":"Request_ResourceNotFound","message":"gone"}}}]}`),
	}}
	c, _ := newTestClient(t, ft)
	resps, err := c.Batch(context.Background(), "v1.0", []BatchRequest{{ID: "1", URL: "/groups/x"}})
	if err != nil {
		t.Fatal(err)
	}
	if !IsStatus(resps[0].Err(), 404) {
		t.Errorf("Err() = %v, want 404", resps[0].Err())
	}
}

func TestBatchValidation(t *testing.T) {
	ft := &fakeTransport{handlers: []func(*http.Request) *http.Response{respond(200, `{"responses":[]}`)}}
	c, _ := newTestClient(t, ft)
	ctx := context.Background()
	if _, err := c.Batch(ctx, "v2", []BatchRequest{{URL: "/x"}}); err == nil {
		t.Error("unknown version accepted")
	}
	if _, err := c.Batch(ctx, "v1.0", []BatchRequest{{ID: "a", URL: "/x"}, {ID: "a", URL: "/y"}}); err == nil {
		t.Error("duplicate ids accepted")
	}
	if _, err := c.Batch(ctx, "v1.0", []BatchRequest{{ID: "a", URL: "/x"}}); err == nil || !strings.Contains(err.Error(), "missing id") {
		t.Errorf("missing response not detected: %v", err)
	}
}

func TestBatchUnknownResponseID(t *testing.T) {
	ft := &fakeTransport{handlers: []func(*http.Request) *http.Response{
		respond(200, `{"responses":[{"id":"zzz","status":200}]}`),
	}}
	c, _ := newTestClient(t, ft)
	if _, err := c.Batch(context.Background(), "v1.0", []BatchRequest{{ID: "a", URL: "/x"}}); err == nil {
		t.Fatal("unknown response id accepted")
	}
}
