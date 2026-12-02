package graphhttp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// ErrWriteRefused is returned for any request that the read-only allowlist
// does not permit. It is returned before the request reaches the network.
var ErrWriteRefused = errors.New("graphhttp: refused: Ex Machina is read-only")

// GraphHost is the only host the client will talk to.
const GraphHost = "graph.microsoft.com"

// MaxBatchRequests is the documented maximum number of requests in one JSON
// batch. Source: https://learn.microsoft.com/graph/json-batching
const MaxBatchRequests = 20

// maxBatchBody bounds how much of a $batch body the allowlist will inspect.
const maxBatchBody = 1 << 20

// apiVersions are the Graph versions a request path may start with.
var apiVersions = []string{"v1.0", "beta"}

// methodOverrideHeaders are refused outright: some HTTP stacks honor them to
// turn a GET into a write, so a read-only client must never send them.
var methodOverrideHeaders = []string{"X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override"}

// batchEnvelope is the request body of POST /$batch.
type batchEnvelope struct {
	Requests []batchInner `json:"requests"`
}

type batchInner struct {
	ID      string            `json:"id"`
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    json.RawMessage   `json:"body,omitempty"`
}

// CheckRequest reports whether req is allowed by the read-only allowlist.
//
// Allowed:
//   - GET https://graph.microsoft.com/{v1.0|beta}/...
//   - POST https://graph.microsoft.com/{v1.0|beta}/$batch, when the body is a
//     JSON batch of at most 20 requests, each of which is a GET to a relative
//     URL with no body.
//
// Everything else is refused with an error wrapping ErrWriteRefused. When the
// request is a batch, CheckRequest reads the body and restores it.
//
// Changing this function requires a test that proves writes are still
// refused (CLAUDE.md, hard rule 1).
func CheckRequest(req *http.Request) error {
	if req == nil || req.URL == nil {
		return fmt.Errorf("%w: nil request", ErrWriteRefused)
	}
	if req.URL.Scheme != "https" {
		return fmt.Errorf("%w: scheme %q is not https", ErrWriteRefused, req.URL.Scheme)
	}
	if !strings.EqualFold(req.URL.Host, GraphHost) {
		return fmt.Errorf("%w: host %q is not %s", ErrWriteRefused, req.URL.Host, GraphHost)
	}
	// req.Host overrides the Host header the server sees; it must match.
	if req.Host != "" && !strings.EqualFold(req.Host, GraphHost) {
		return fmt.Errorf("%w: Host header %q is not %s", ErrWriteRefused, req.Host, GraphHost)
	}
	if req.URL.User != nil {
		return fmt.Errorf("%w: URL must not carry user info", ErrWriteRefused)
	}
	for _, h := range methodOverrideHeaders {
		if req.Header.Get(h) != "" {
			return fmt.Errorf("%w: header %s is not allowed", ErrWriteRefused, h)
		}
	}
	version, ok := versionOf(req.URL.Path)
	if !ok {
		return fmt.Errorf("%w: path %q does not start with /v1.0/ or /beta/", ErrWriteRefused, req.URL.Path)
	}

	switch req.Method {
	case http.MethodGet:
		// Any body other than none is refused, including one of unknown
		// length (ContentLength 0), which the transport would send chunked.
		if req.Body != nil && req.Body != http.NoBody {
			return fmt.Errorf("%w: GET with a body", ErrWriteRefused)
		}
		return nil
	case http.MethodPost:
		if req.URL.Path != "/"+version+"/$batch" || req.URL.RawQuery != "" {
			return fmt.Errorf("%w: POST is only allowed to /%s/$batch, got %s", ErrWriteRefused, version, req.URL.Path)
		}
		return checkBatchBody(req)
	default:
		return fmt.Errorf("%w: method %s", ErrWriteRefused, req.Method)
	}
}

func versionOf(path string) (string, bool) {
	for _, v := range apiVersions {
		if strings.HasPrefix(path, "/"+v+"/") {
			return v, true
		}
	}
	return "", false
}

// checkBatchBody verifies every inner request of a $batch is a GET, then
// replaces the body with its own re-encoding of what it checked. JSON
// parsers differ on duplicate keys and key case ("method":"POST" followed
// by "METHOD":"GET"); sending the checked structure, not the caller's bytes,
// means the server can only ever see what the allowlist inspected.
func checkBatchBody(req *http.Request) error {
	if req.Body == nil || req.Body == http.NoBody {
		return fmt.Errorf("%w: empty $batch body", ErrWriteRefused)
	}
	raw, err := io.ReadAll(io.LimitReader(req.Body, maxBatchBody+1))
	_ = req.Body.Close()
	if err != nil {
		return fmt.Errorf("%w: read $batch body: %w", ErrWriteRefused, err)
	}
	// Restore the body so the transport can send it.
	req.Body = io.NopCloser(bytes.NewReader(raw))
	req.ContentLength = int64(len(raw))
	req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(raw)), nil }

	if len(raw) > maxBatchBody {
		return fmt.Errorf("%w: $batch body larger than %d bytes", ErrWriteRefused, maxBatchBody)
	}
	inner, err := parseBatchBody(raw)
	if err != nil {
		return err
	}
	for i, r := range inner {
		if err := checkInner(r); err != nil {
			return err
		}
		inner[i].Body = nil // checkInner allows only an absent or null body
	}
	canonical, err := json.Marshal(batchEnvelope{Requests: inner})
	if err != nil {
		return fmt.Errorf("%w: re-encode $batch body: %w", ErrWriteRefused, err)
	}
	req.Body = io.NopCloser(bytes.NewReader(canonical))
	req.ContentLength = int64(len(canonical))
	req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(canonical)), nil }
	return nil
}

// parseBatchBody strictly decodes a batch envelope: unknown fields and
// trailing data are refused. checkBatchBody then sends a re-encoding, so
// nothing the allowlist did not inspect can reach the server.
func parseBatchBody(raw []byte) ([]batchInner, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var env batchEnvelope
	if err := dec.Decode(&env); err != nil {
		return nil, fmt.Errorf("%w: $batch body is not a valid batch: %w", ErrWriteRefused, err)
	}
	if dec.More() {
		return nil, fmt.Errorf("%w: trailing data after $batch body", ErrWriteRefused)
	}
	if len(env.Requests) == 0 {
		return nil, fmt.Errorf("%w: $batch has no requests", ErrWriteRefused)
	}
	if len(env.Requests) > MaxBatchRequests {
		return nil, fmt.Errorf("%w: $batch has %d requests, max %d", ErrWriteRefused, len(env.Requests), MaxBatchRequests)
	}
	return env.Requests, nil
}

func checkInner(r batchInner) error {
	if r.Method != http.MethodGet {
		return fmt.Errorf("%w: $batch request %q uses method %q", ErrWriteRefused, r.ID, r.Method)
	}
	if len(r.Body) > 0 && string(r.Body) != "null" {
		return fmt.Errorf("%w: $batch request %q has a body", ErrWriteRefused, r.ID)
	}
	u := r.URL
	if u == "" || strings.Contains(u, "://") || strings.HasPrefix(u, "//") {
		return fmt.Errorf("%w: $batch request %q must use a relative URL, got %q", ErrWriteRefused, r.ID, u)
	}
	if strings.Contains(strings.ToLower(u), "$batch") || strings.Contains(strings.ToLower(u), "%24batch") {
		return fmt.Errorf("%w: nested $batch in request %q", ErrWriteRefused, r.ID)
	}
	for k := range r.Headers {
		for _, h := range methodOverrideHeaders {
			if strings.EqualFold(k, h) {
				return fmt.Errorf("%w: header %s is not allowed in $batch request %q", ErrWriteRefused, h, r.ID)
			}
		}
	}
	return nil
}

// readOnlyTransport enforces CheckRequest on every request before passing it
// to the next transport. The Client always installs it as the outermost
// transport layer, so recording, replay and the real network all sit behind
// it.
type readOnlyTransport struct {
	next http.RoundTripper
}

func (t readOnlyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := CheckRequest(req); err != nil {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, err
	}
	return t.next.RoundTrip(req)
}
