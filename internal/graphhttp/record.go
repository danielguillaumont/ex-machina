package graphhttp

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
)

// RecordingTransport passes requests to Next and writes each successful
// response to Dir as a replay Entry. Batches are split into one entry per
// inner request, so a recording replays the same way however it was batched.
//
// Recordings contain real tenant data. Files are written 0600 in a 0700
// directory. Sanitize them before committing (CLAUDE.md, hard rule 5).
//
// Request headers are never recorded, so the bearer token never reaches disk.
// Only the Retry-After response header is kept.
type RecordingTransport struct {
	Next http.RoundTripper
	Dir  string

	mu sync.Mutex
	// seen counts entries written per replay key. Two requests that differ
	// only in ignored parameters ($select) share a key, so the second is
	// written beside the first, and replay serves them in the same order.
	seen map[string]int
}

// RoundTrip implements http.RoundTripper.
func (t *RecordingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	var reqBody []byte
	if req.Body != nil && req.GetBody != nil {
		rc, err := req.GetBody()
		if err != nil {
			return nil, fmt.Errorf("record: copy request body: %w", err)
		}
		reqBody, err = io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			return nil, fmt.Errorf("record: copy request body: %w", err)
		}
	}
	resp, err := t.Next.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody+1))
	_ = resp.Body.Close()
	if err != nil {
		return nil, fmt.Errorf("record: read response: %w", err)
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))

	if retryableStatus(resp.StatusCode) {
		return resp, nil // retries are not part of the recording
	}
	if len(body) > maxResponseBody {
		return resp, nil // the client refuses it; don't write it to disk first
	}
	if err := t.save(req, reqBody, resp, body); err != nil {
		// Sending the request again would not help a full disk.
		return nil, noRetry{err}
	}
	return resp, nil
}

func (t *RecordingTransport) save(req *http.Request, reqBody []byte, resp *http.Response, body []byte) error {
	if req.Method == http.MethodPost && strings.HasSuffix(req.URL.Path, "/$batch") {
		return t.saveBatch(req, reqBody, body)
	}
	e := Entry{
		Request:  EntryRequest{Method: req.Method, URL: req.URL.RequestURI()},
		Response: EntryResponse{Status: resp.StatusCode, Body: jsonOrNull(body)},
	}
	if ra := resp.Header.Get("Retry-After"); ra != "" {
		e.Response.Headers = map[string]string{"Retry-After": ra}
	}
	return t.write(e)
}

func (t *RecordingTransport) saveBatch(req *http.Request, reqBody, respBody []byte) error {
	inner, err := parseBatchBody(reqBody)
	if err != nil {
		return err
	}
	var env batchResponseEnvelope
	if err := json.Unmarshal(respBody, &env); err != nil {
		return fmt.Errorf("record: decode batch response: %w", err)
	}
	urls := make(map[string]string, len(inner))
	for _, r := range inner {
		urls[r.ID] = r.URL
	}
	version := strings.TrimSuffix(strings.TrimPrefix(req.URL.Path, "/"), "/$batch")
	for _, r := range env.Responses {
		if retryableStatus(r.Status) {
			continue
		}
		p := urls[r.ID]
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		e := Entry{
			Request:  EntryRequest{Method: http.MethodGet, URL: "/" + version + p},
			Response: EntryResponse{Status: r.Status, Body: r.Body},
		}
		if err := t.write(e); err != nil {
			return err
		}
	}
	return nil
}

var unsafeChars = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// FileName returns a stable, readable file name for an entry key.
func FileName(key string) string {
	sum := sha256.Sum256([]byte(key))
	name := unsafeChars.ReplaceAllString(key, "_")
	name = strings.Trim(name, "_")
	if len(name) > 80 {
		name = name[:80]
	}
	return name + "_" + hex.EncodeToString(sum[:4]) + ".json"
}

func (t *RecordingTransport) write(e Entry) error {
	key, err := ReplayKey(e.Request.Method, e.Request.URL)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(e, "", "  ")
	if err != nil {
		return fmt.Errorf("record: encode entry: %w", err)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := os.MkdirAll(t.Dir, 0o700); err != nil {
		return fmt.Errorf("record: create %s: %w", t.Dir, err)
	}
	if t.seen == nil {
		t.seen = map[string]int{}
	}
	t.seen[key]++
	name := FileName(key)
	if n := t.seen[key]; n > 1 {
		// "_002" sorts after ".json", so the replay reads it second.
		name = strings.TrimSuffix(name, ".json") + fmt.Sprintf("_%03d.json", n)
	}
	path := filepath.Join(t.Dir, name)
	if err := os.WriteFile(path, append(data, '\n'), 0o600); err != nil {
		return fmt.Errorf("record: write %s: %w", path, err)
	}
	return nil
}

func jsonOrNull(b []byte) json.RawMessage {
	if len(bytes.TrimSpace(b)) == 0 || !json.Valid(b) {
		return json.RawMessage("null")
	}
	return b
}
