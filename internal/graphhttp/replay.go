package graphhttp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// Entry is one recorded request and its response. A replay file holds either
// one Entry or a JSON array of entries. See docs/adr/002-record-replay.md.
type Entry struct {
	Request  EntryRequest  `json:"request"`
	Response EntryResponse `json:"response"`
}

// EntryRequest identifies a request. URL is a path with optional query,
// starting with /v1.0/ or /beta/, or an absolute https://graph.microsoft.com URL.
type EntryRequest struct {
	Method string `json:"method"`
	URL    string `json:"url"`
}

// EntryResponse is the recorded response.
type EntryResponse struct {
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    json.RawMessage   `json:"body,omitempty"`
}

// ignoredQueryParams do not take part in replay matching. They change which
// fields or how many items come back, not which resource is read, and hand
// written fixtures should not have to repeat every $select list.
var ignoredQueryParams = map[string]bool{"$select": true, "$top": true, "$count": true}

// ReplayKey returns the canonical matching key for a method and URL:
// "METHOD /path?sorted&query" without ignored parameters.
func ReplayKey(method, rawURL string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", fmt.Errorf("replay: parse url %q: %w", rawURL, err)
	}
	if u.IsAbs() && !strings.EqualFold(u.Host, GraphHost) {
		return "", fmt.Errorf("replay: url %q is not on %s", rawURL, GraphHost)
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return "", fmt.Errorf("replay: parse query of %q: %w", rawURL, err)
	}
	var parts []string
	for k, vs := range q {
		if ignoredQueryParams[strings.ToLower(k)] {
			continue
		}
		for _, v := range vs {
			parts = append(parts, k+"="+v)
		}
	}
	sort.Strings(parts)
	key := strings.ToUpper(method) + " " + u.Path
	if len(parts) > 0 {
		key += "?" + strings.Join(parts, "&")
	}
	return key, nil
}

// ReplayTransport answers requests from recorded entries without any network
// access. Repeated entries for the same key are served in order, and the last
// one repeats, so tests can script "429 then 200". POST /$batch is answered by
// looking up each inner GET individually, so fixtures never need to know how
// requests were batched.
type ReplayTransport struct {
	mu      sync.Mutex
	entries map[string][]EntryResponse
	served  map[string]int
}

// NewReplayTransport builds a transport from entries.
func NewReplayTransport(entries []Entry) (*ReplayTransport, error) {
	t := &ReplayTransport{entries: map[string][]EntryResponse{}, served: map[string]int{}}
	for _, e := range entries {
		key, err := ReplayKey(e.Request.Method, e.Request.URL)
		if err != nil {
			return nil, err
		}
		if e.Response.Status == 0 {
			e.Response.Status = http.StatusOK
		}
		t.entries[key] = append(t.entries[key], e.Response)
	}
	return t, nil
}

// LoadReplay reads every *.json file under dir (recursively) as replay entries.
func LoadReplay(dir string) (*ReplayTransport, error) {
	entries, err := ReadEntries(dir)
	if err != nil {
		return nil, err
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("replay: no entries under %s", dir)
	}
	return NewReplayTransport(entries)
}

// ReadEntries reads every *.json file under dir as replay entries, in lexical
// path order so that loading is deterministic.
func ReadEntries(dir string) ([]Entry, error) {
	var files []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.HasSuffix(d.Name(), ".json") {
			files = append(files, path)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("replay: walk %s: %w", dir, err)
	}
	sort.Strings(files)
	var all []Entry
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			return nil, fmt.Errorf("replay: read %s: %w", f, err)
		}
		es, err := decodeEntries(raw)
		if err != nil {
			return nil, fmt.Errorf("replay: %s: %w", f, err)
		}
		all = append(all, es...)
	}
	return all, nil
}

func decodeEntries(raw []byte) ([]Entry, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		var es []Entry
		if err := strictUnmarshal(trimmed, &es); err != nil {
			return nil, err
		}
		return es, nil
	}
	var e Entry
	if err := strictUnmarshal(trimmed, &e); err != nil {
		return nil, err
	}
	return []Entry{e}, nil
}

func strictUnmarshal(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

// ErrNoReplay is returned when no recorded entry matches a request.
var ErrNoReplay = errors.New("replay: no recorded response")

// RoundTrip implements http.RoundTripper.
func (t *ReplayTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		defer req.Body.Close()
	}
	if req.Method == http.MethodPost && strings.HasSuffix(req.URL.Path, "/$batch") {
		return t.batch(req)
	}
	resp, err := t.lookup(req.Method, req.URL.String())
	if err != nil {
		return nil, err
	}
	return toHTTPResponse(req, resp), nil
}

func (t *ReplayTransport) lookup(method, rawURL string) (EntryResponse, error) {
	key, err := ReplayKey(method, rawURL)
	if err != nil {
		return EntryResponse{}, err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	rs, ok := t.entries[key]
	if !ok {
		return EntryResponse{}, fmt.Errorf("%w for %q", ErrNoReplay, key)
	}
	i := t.served[key]
	t.served[key] = i + 1
	if i >= len(rs) {
		i = len(rs) - 1
	}
	return rs[i], nil
}

func (t *ReplayTransport) batch(req *http.Request) (*http.Response, error) {
	raw, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, fmt.Errorf("replay: read batch body: %w", err)
	}
	inner, err := parseBatchBody(raw)
	if err != nil {
		return nil, err
	}
	version := strings.TrimSuffix(strings.TrimPrefix(req.URL.Path, "/"), "/$batch")
	out := batchResponseEnvelope{Responses: make([]BatchResponse, 0, len(inner))}
	for _, r := range inner {
		p := r.URL
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		er, err := t.lookup(r.Method, "/"+version+p)
		if err != nil {
			return nil, err
		}
		out.Responses = append(out.Responses, BatchResponse{ID: r.ID, Status: er.Status, Headers: er.Headers, Body: er.Body})
	}
	body, err := json.Marshal(out)
	if err != nil {
		return nil, fmt.Errorf("replay: encode batch response: %w", err)
	}
	return toHTTPResponse(req, EntryResponse{Status: http.StatusOK, Body: body}), nil
}

func toHTTPResponse(req *http.Request, r EntryResponse) *http.Response {
	h := http.Header{"Content-Type": []string{"application/json"}}
	for k, v := range r.Headers {
		h.Set(k, v)
	}
	return &http.Response{
		Status:        fmt.Sprintf("%d %s", r.Status, http.StatusText(r.Status)),
		StatusCode:    r.Status,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        h,
		Body:          io.NopCloser(bytes.NewReader(r.Body)),
		ContentLength: int64(len(r.Body)),
		Request:       req,
	}
}
