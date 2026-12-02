package graphhttp

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

// TestBatchSendsOnlyWhatWasChecked: Go's JSON decoder takes the last of
// duplicate keys and matches keys in any case. Another parser might take the
// first, or match case exactly, and see a write. The guard therefore sends
// its own re-encoding: the server receives only GET inner requests, never
// the caller's bytes (hard rule 1).
func TestBatchSendsOnlyWhatWasChecked(t *testing.T) {
	bodies := []string{
		`{"requests":[{"id":"1","method":"POST","METHOD":"GET","url":"/deviceManagement/managedDevices/x/wipe"}]}`,
		`{"requests":[{"id":"1","method":"POST","method":"GET","url":"/deviceManagement/managedDevices/x/wipe"}]}`,
		`{"requests":[{"id":"1","method":"DELETE","url":"/users/x"}],"Requests":[{"id":"2","method":"GET","url":"/me"}]}`,
		`{"requests":[{"id":"1","method":"GET","url":"/users","body":{"a":1},"Body":null}]}`,
	}
	for _, body := range bodies {
		ft := &fakeTransport{handlers: []func(*http.Request) *http.Response{respond(200, `{"responses":[]}`)}}
		rt := readOnlyTransport{next: ft}
		resp, err := rt.RoundTrip(mustReq(t, http.MethodPost, BaseURL+"/v1.0/$batch", body))
		if err != nil {
			if !errors.Is(err, ErrWriteRefused) {
				t.Errorf("%s: unexpected error %v", body, err)
			}
			continue // refused outright: fine
		}
		_ = resp.Body.Close()
		if len(ft.bodies) != 1 {
			t.Fatalf("%s: transport saw %d requests", body, len(ft.bodies))
		}
		sent := string(ft.bodies[0])
		if sent == body {
			t.Errorf("the caller's bytes were sent unchanged: %s", sent)
		}
		var env struct {
			Requests []map[string]json.RawMessage `json:"requests"`
		}
		if err := json.Unmarshal(ft.bodies[0], &env); err != nil {
			t.Fatalf("sent body is not JSON: %s", sent)
		}
		for _, r := range env.Requests {
			for k, v := range r {
				if strings.EqualFold(k, "method") && string(v) != `"GET"` {
					t.Errorf("sent %s=%s in %s", k, v, sent)
				}
				if strings.EqualFold(k, "body") {
					t.Errorf("sent an inner body: %s", sent)
				}
			}
		}
		for _, bad := range []string{"POST", "DELETE", "METHOD", "Requests", "Body"} {
			if strings.Contains(sent, bad) {
				t.Errorf("sent body contains %q: %s", bad, sent)
			}
		}
	}
}

// TestGetWithBodyOfUnknownLengthIsRefused: ContentLength 0 with a real body
// would be sent chunked.
func TestGetWithBodyOfUnknownLengthIsRefused(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, BaseURL+"/v1.0/users", io.MultiReader(strings.NewReader(`{"x":1}`)))
	if err != nil {
		t.Fatal(err)
	}
	if req.ContentLength != 0 {
		t.Fatalf("test setup: ContentLength %d, want 0 (unknown)", req.ContentLength)
	}
	if err := CheckRequest(req); !errors.Is(err, ErrWriteRefused) {
		t.Errorf("GET with a chunked body: err = %v, want ErrWriteRefused", err)
	}
	ok := mustReq(t, http.MethodGet, BaseURL+"/v1.0/users", "")
	if err := CheckRequest(ok); err != nil {
		t.Errorf("plain GET refused: %v", err)
	}
}

func TestHostOverrideIsRefused(t *testing.T) {
	req := mustReq(t, http.MethodGet, BaseURL+"/v1.0/users", "")
	req.Host = "evil.example"
	if err := CheckRequest(req); !errors.Is(err, ErrWriteRefused) {
		t.Errorf("Host override: err = %v, want ErrWriteRefused", err)
	}
	req.Host = strings.ToUpper(GraphHost)
	if err := CheckRequest(req); err != nil {
		t.Errorf("Host equal to the Graph host refused: %v", err)
	}
}
