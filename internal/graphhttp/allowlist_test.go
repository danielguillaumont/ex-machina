package graphhttp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

func mustReq(t *testing.T, method, url string, body string) *http.Request {
	t.Helper()
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(context.Background(), method, url, rdr)
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func batchBody(inner ...string) string {
	return `{"requests":[` + strings.Join(inner, ",") + `]}`
}

func TestCheckRequestAllowsReads(t *testing.T) {
	tests := []struct {
		name   string
		method string
		url    string
		body   string
	}{
		{"v1 GET", http.MethodGet, "https://graph.microsoft.com/v1.0/users", ""},
		{"beta GET with query", http.MethodGet, "https://graph.microsoft.com/beta/deviceManagement/roleAssignments?$expand=roleDefinition", ""},
		{"nextLink GET", http.MethodGet, "https://graph.microsoft.com/v1.0/users?$skiptoken=abc", ""},
		{"host case-insensitive", http.MethodGet, "https://GRAPH.microsoft.com/v1.0/users", ""},
		{"batch of GETs", http.MethodPost, "https://graph.microsoft.com/v1.0/$batch",
			batchBody(`{"id":"1","method":"GET","url":"/groups/a/owners"}`, `{"id":"2","method":"GET","url":"users/b"}`)},
		{"beta batch", http.MethodPost, "https://graph.microsoft.com/beta/$batch",
			batchBody(`{"id":"1","method":"GET","url":"/deviceManagement/roleScopeTags","headers":{"ConsistencyLevel":"eventual"}}`)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := mustReq(t, tt.method, tt.url, tt.body)
			if err := CheckRequest(req); err != nil {
				t.Fatalf("CheckRequest refused a read: %v", err)
			}
			if tt.body != "" {
				got, _ := io.ReadAll(req.Body)
				if string(got) != tt.body {
					t.Errorf("body not restored after inspection: %q", got)
				}
			}
		})
	}
}

func TestCheckRequestRefusesWrites(t *testing.T) {
	get := func(url string) string { return fmt.Sprintf(`{"id":"1","method":"GET","url":%q}`, url) }
	twentyOne := make([]string, 21)
	for i := range twentyOne {
		twentyOne[i] = fmt.Sprintf(`{"id":"%d","method":"GET","url":"/users"}`, i)
	}
	const g = "https://graph.microsoft.com"

	tests := []struct {
		name    string
		method  string
		url     string
		body    string
		headers map[string]string
	}{
		// Write methods on ordinary paths.
		{"POST users", http.MethodPost, g + "/v1.0/users", `{"displayName":"x"}`, nil},
		{"PATCH user", http.MethodPatch, g + "/v1.0/users/1", `{"accountEnabled":false}`, nil},
		{"PUT", http.MethodPut, g + "/v1.0/users/1", `{}`, nil},
		{"DELETE managed device", http.MethodDelete, g + "/v1.0/deviceManagement/managedDevices/1", "", nil},
		{"POST wipe action", http.MethodPost, g + "/v1.0/deviceManagement/managedDevices/1/wipe", `{}`, nil},
		{"POST retire action", http.MethodPost, g + "/beta/deviceManagement/managedDevices/1/retire", "", nil},
		{"POST role assignment", http.MethodPost, g + "/v1.0/roleManagement/directory/roleAssignments", `{}`, nil},
		{"POST group member ref", http.MethodPost, g + "/v1.0/groups/1/members/$ref", `{}`, nil},
		{"HEAD", http.MethodHead, g + "/v1.0/users", "", nil},
		{"OPTIONS", http.MethodOptions, g + "/v1.0/users", "", nil},
		{"TRACE", http.MethodTrace, g + "/v1.0/users", "", nil},
		{"lowercase get", "get", g + "/v1.0/users", "", nil},
		{"custom method", "MERGE", g + "/v1.0/users/1", `{}`, nil},

		// Wrong destination.
		{"http scheme", http.MethodGet, "http://graph.microsoft.com/v1.0/users", "", nil},
		{"other host", http.MethodGet, "https://evil.example/v1.0/users", "", nil},
		{"lookalike host", http.MethodGet, "https://graph.microsoft.com.evil.example/v1.0/users", "", nil},
		{"graph host with port", http.MethodGet, "https://graph.microsoft.com:8443/v1.0/users", "", nil},
		{"user info", http.MethodGet, "https://a:b@graph.microsoft.com/v1.0/users", "", nil},
		{"no version prefix", http.MethodGet, g + "/users", "", nil},
		{"unknown version", http.MethodGet, g + "/v2.0/users", "", nil},

		// Method override tricks.
		{"method override header", http.MethodGet, g + "/v1.0/users/1", "", map[string]string{"X-HTTP-Method-Override": "DELETE"}},
		{"x-http-method header", http.MethodGet, g + "/v1.0/users/1", "", map[string]string{"X-HTTP-Method": "PATCH"}},
		{"GET with body", http.MethodGet, g + "/v1.0/users", `{"a":1}`, nil},

		// $batch abuse.
		{"batch inner POST", http.MethodPost, g + "/v1.0/$batch", batchBody(`{"id":"1","method":"POST","url":"/users","body":{}}`), nil},
		{"batch inner PATCH", http.MethodPost, g + "/v1.0/$batch", batchBody(get("/users"), `{"id":"2","method":"PATCH","url":"/users/1","body":{}}`), nil},
		{"batch inner DELETE", http.MethodPost, g + "/v1.0/$batch", batchBody(`{"id":"1","method":"DELETE","url":"/deviceManagement/managedDevices/1"}`), nil},
		{"batch inner lowercase get", http.MethodPost, g + "/v1.0/$batch", batchBody(`{"id":"1","method":"get","url":"/users"}`), nil},
		{"batch inner missing method", http.MethodPost, g + "/v1.0/$batch", batchBody(`{"id":"1","url":"/users"}`), nil},
		{"batch inner GET with body", http.MethodPost, g + "/v1.0/$batch", batchBody(`{"id":"1","method":"GET","url":"/users","body":{"a":1}}`), nil},
		{"batch inner absolute url", http.MethodPost, g + "/v1.0/$batch", batchBody(get("https://graph.microsoft.com/v1.0/users")), nil},
		{"batch inner protocol-relative url", http.MethodPost, g + "/v1.0/$batch", batchBody(get("//evil.example/users")), nil},
		{"batch inner empty url", http.MethodPost, g + "/v1.0/$batch", batchBody(get("")), nil},
		{"nested batch", http.MethodPost, g + "/v1.0/$batch", batchBody(get("/$batch")), nil},
		{"nested batch encoded", http.MethodPost, g + "/v1.0/$batch", batchBody(get("/%24batch")), nil},
		{"batch inner override header", http.MethodPost, g + "/v1.0/$batch", batchBody(`{"id":"1","method":"GET","url":"/users","headers":{"x-http-method-override":"DELETE"}}`), nil},
		{"batch unknown field", http.MethodPost, g + "/v1.0/$batch", `{"requests":[` + get("/users") + `],"extra":1}`, nil},
		{"batch inner unknown field", http.MethodPost, g + "/v1.0/$batch", batchBody(`{"id":"1","method":"GET","url":"/users","dependsOn":["0"],"x":1}`), nil},
		{"batch trailing data", http.MethodPost, g + "/v1.0/$batch", batchBody(get("/users")) + `{"requests":[{"id":"2","method":"DELETE","url":"/users/1"}]}`, nil},
		{"batch empty", http.MethodPost, g + "/v1.0/$batch", batchBody(), nil},
		{"batch no body", http.MethodPost, g + "/v1.0/$batch", "", nil},
		{"batch not json", http.MethodPost, g + "/v1.0/$batch", "DELETE /users/1", nil},
		{"batch too many", http.MethodPost, g + "/v1.0/$batch", batchBody(twentyOne...), nil},
		{"batch with query", http.MethodPost, g + "/v1.0/$batch?x=1", batchBody(get("/users")), nil},
		{"batch wrong path", http.MethodPost, g + "/v1.0/users/$batch", batchBody(get("/users")), nil},
		{"batch path traversal", http.MethodPost, g + "/v1.0/users/../$batch", batchBody(get("/users")), nil},
		{"batch PUT", http.MethodPut, g + "/v1.0/$batch", batchBody(get("/users")), nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := mustReq(t, tt.method, tt.url, tt.body)
			for k, v := range tt.headers {
				req.Header.Set(k, v)
			}
			err := CheckRequest(req)
			if !errors.Is(err, ErrWriteRefused) {
				t.Fatalf("CheckRequest = %v, want ErrWriteRefused", err)
			}
		})
	}
}

func TestCheckRequestNil(t *testing.T) {
	if !errors.Is(CheckRequest(nil), ErrWriteRefused) {
		t.Fatal("nil request must be refused")
	}
}

// TestClientNeverSendsWrites proves refused requests never reach the
// transport, through every public entry point of the client.
func TestClientNeverSendsWrites(t *testing.T) {
	ft := &fakeTransport{handlers: []func(*http.Request) *http.Response{respond(200, `{}`)}}
	c, _ := newTestClient(t, ft)
	ctx := context.Background()

	// do() is the only path that can send a non-GET; drive it directly.
	for _, m := range []string{http.MethodPost, http.MethodPatch, http.MethodPut, http.MethodDelete} {
		_, err := c.do(ctx, m, BaseURL+"/v1.0/deviceManagement/managedDevices/1/wipe", []byte(`{}`))
		if !errors.Is(err, ErrWriteRefused) {
			t.Errorf("%s: err = %v, want ErrWriteRefused", m, err)
		}
	}
	_, err := c.Get(ctx, "https://evil.example/v1.0/users")
	if !errors.Is(err, ErrWriteRefused) {
		t.Errorf("foreign host: err = %v, want ErrWriteRefused", err)
	}
	if n := ft.count(); n != 0 {
		t.Fatalf("transport saw %d requests; refused requests must not reach it", n)
	}
}

// TestRefusalIsNotRetried makes sure a refused request fails fast.
func TestRefusalIsNotRetried(t *testing.T) {
	ft := &fakeTransport{handlers: []func(*http.Request) *http.Response{respond(200, `{}`)}}
	c, sleeps := newTestClient(t, ft)
	_, err := c.do(context.Background(), http.MethodDelete, BaseURL+"/v1.0/users/1", nil)
	if !errors.Is(err, ErrWriteRefused) {
		t.Fatalf("err = %v", err)
	}
	if len(*sleeps) != 0 {
		t.Errorf("refused request was retried %d times", len(*sleeps))
	}
}

// TestBatchBodyCannotBeSwappedAfterCheck ensures the transport sends exactly
// the bytes the allowlist inspected.
func TestBatchBodyCannotBeSwappedAfterCheck(t *testing.T) {
	body := batchBody(`{"id":"1","method":"GET","url":"/users"}`)
	ft := &fakeTransport{handlers: []func(*http.Request) *http.Response{respond(200, `{"responses":[{"id":"1","status":200,"body":{}}]}`)}}
	rt := readOnlyTransport{next: ft}
	req := mustReq(t, http.MethodPost, BaseURL+"/v1.0/$batch", body)
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if !bytes.Equal(ft.bodies[0], []byte(body)) {
		t.Errorf("transport received %q, want %q", ft.bodies[0], body)
	}
}

func TestNewRequiresTransport(t *testing.T) {
	if _, err := New(Options{}); err == nil {
		t.Fatal("New without a transport should fail")
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	ft := &fakeTransport{handlers: []func(*http.Request) *http.Response{
		respond(302, ``, "Location", "https://graph.microsoft.com/v1.0/other"),
	}}
	c, _ := newTestClient(t, ft)
	_, err := c.Get(context.Background(), "/v1.0/users")
	if !IsStatus(err, 302) {
		t.Fatalf("err = %v, want a 302 *Error", err)
	}
	if ft.count() != 1 {
		t.Errorf("transport saw %d requests, want 1 (redirect not followed)", ft.count())
	}
}
