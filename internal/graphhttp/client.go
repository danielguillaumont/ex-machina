// Package graphhttp is Ex Machina's only way to talk to Microsoft Graph.
//
// It is read-only by construction: every request passes through an allowlist
// (see CheckRequest) that permits GET, and POST /$batch whose inner requests
// are all GET. The allowlist cannot be disabled. The package also provides
// paging over @odata.nextLink, retry with Retry-After, JSON batching, and
// record/replay transports for offline tests.
package graphhttp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// BaseURL is the root of every Graph request.
const BaseURL = "https://" + GraphHost

// maxResponseBody bounds a single response body read into memory.
const maxResponseBody = 64 << 20

// TokenSource returns a bearer token for Microsoft Graph.
type TokenSource interface {
	Token(ctx context.Context) (string, error)
}

// Options configures a Client. The zero value is usable but has no transport;
// set Transport to http.DefaultTransport for live calls or to a replay
// transport for offline runs.
type Options struct {
	// Transport performs the HTTP round trip. It is always wrapped by the
	// read-only allowlist.
	Transport http.RoundTripper
	// Tokens supplies bearer tokens. Nil means no Authorization header
	// (replay mode).
	Tokens TokenSource
	// MaxRetries is the number of retries after the first attempt for
	// throttled (429) and transient (502, 503, 504) responses. Default 6.
	MaxRetries int
	// MaxRetryAfter caps a single Retry-After wait. Default 10 minutes.
	MaxRetryAfter time.Duration
	// Logger receives debug logs of method and path. Never bodies or tokens.
	Logger *slog.Logger
	// Sleep waits for d or until ctx is done. Tests replace it.
	Sleep func(ctx context.Context, d time.Duration) error
	// UserAgent is sent with every request.
	UserAgent string
}

// Client is a read-only Microsoft Graph client. It is safe for concurrent use.
type Client struct {
	http          *http.Client
	tokens        TokenSource
	maxRetries    int
	maxRetryAfter time.Duration
	logger        *slog.Logger
	sleep         func(ctx context.Context, d time.Duration) error
	userAgent     string
}

// New returns a Client. The read-only allowlist is always installed.
func New(opts Options) (*Client, error) {
	if opts.Transport == nil {
		return nil, errors.New("graphhttp: Options.Transport is required")
	}
	c := &Client{
		http: &http.Client{
			Transport: readOnlyTransport{next: opts.Transport},
			// Never follow redirects: Graph endpoints we use don't redirect,
			// and a redirect to another host must not be followed silently.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			// A connection that stalls must not hang a collection: one
			// request, body included, gets RequestTimeout before it is
			// retried.
			Timeout: RequestTimeout,
		},
		tokens:        opts.Tokens,
		maxRetries:    opts.MaxRetries,
		maxRetryAfter: opts.MaxRetryAfter,
		logger:        opts.Logger,
		sleep:         opts.Sleep,
		userAgent:     opts.UserAgent,
	}
	if c.maxRetries <= 0 {
		c.maxRetries = 6
	}
	if c.maxRetryAfter <= 0 {
		c.maxRetryAfter = 10 * time.Minute
	}
	if c.logger == nil {
		c.logger = slog.New(slog.DiscardHandler)
	}
	if c.sleep == nil {
		c.sleep = sleepContext
	}
	if c.userAgent == "" {
		c.userAgent = "exmachina"
	}
	return c, nil
}

func sleepContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// resolve turns a relative Graph path ("/v1.0/users") or an absolute
// nextLink into a full URL.
func resolve(ref string) (string, error) {
	if strings.HasPrefix(ref, "https://") || strings.HasPrefix(ref, "http://") {
		return ref, nil
	}
	if !strings.HasPrefix(ref, "/") {
		return "", fmt.Errorf("graphhttp: path %q must start with /", ref)
	}
	return BaseURL + ref, nil
}

// Get performs a GET and returns the response body. Non-2xx responses are
// returned as *Error.
func (c *Client) Get(ctx context.Context, ref string) ([]byte, error) {
	u, err := resolve(ref)
	if err != nil {
		return nil, err
	}
	return c.do(ctx, http.MethodGet, u, nil)
}

// GetJSON performs a GET and decodes the JSON response into v.
func (c *Client) GetJSON(ctx context.Context, ref string, v any) error {
	body, err := c.Get(ctx, ref)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(body, v); err != nil {
		return fmt.Errorf("graphhttp: decode %s: %w", redactQuery(ref), err)
	}
	return nil
}

// noRetry marks a local failure that sending the request again cannot fix:
// a token error, an oversized response, a recording that cannot be
// written. Only network and server failures are retried.
type noRetry struct{ error }

func (e noRetry) Unwrap() error { return e.error }

// do sends one logical request, retrying throttled and transient failures.
func (c *Client) do(ctx context.Context, method, rawURL string, body []byte) ([]byte, error) {
	var lastErr error
	for attempt := 0; ; attempt++ {
		status, header, respBody, err := c.roundTrip(ctx, method, rawURL, body)
		var nr noRetry
		switch {
		case err != nil:
			// A refused write, a canceled run and a request missing from a
			// recording give the same answer on every attempt.
			if errors.Is(err, ErrWriteRefused) || errors.Is(err, ErrNoReplay) || ctx.Err() != nil {
				return nil, err
			}
			if errors.As(err, &nr) {
				return nil, nr.error
			}
			lastErr = err
		case status >= 200 && status < 300:
			return respBody, nil
		case retryableStatus(status):
			lastErr = newError(status, header, respBody)
		default:
			return nil, newError(status, header, respBody)
		}
		if attempt >= c.maxRetries {
			return nil, fmt.Errorf("graphhttp: %s %s: giving up after %d attempts: %w", method, redactQuery(rawURL), attempt+1, lastErr)
		}
		wait, err := c.waitFor(header, attempt)
		if err != nil {
			return nil, err
		}
		c.logger.Debug("graph retry", "method", method, "path", redactQuery(rawURL), "status", status, "wait", wait)
		if err := c.sleep(ctx, wait); err != nil {
			return nil, err
		}
	}
}

func (c *Client) roundTrip(ctx context.Context, method, rawURL string, body []byte) (int, http.Header, []byte, error) {
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, rdr)
	if err != nil {
		return 0, nil, nil, noRetry{fmt.Errorf("graphhttp: build request: %w", err)}
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.userAgent)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.tokens != nil {
		tok, err := c.tokens.Token(ctx)
		if err != nil {
			return 0, nil, nil, noRetry{fmt.Errorf("graphhttp: get token: %w", err)}
		}
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	c.logger.Debug("graph request", "method", method, "path", redactQuery(rawURL))
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody+1))
	if err != nil {
		return 0, nil, nil, fmt.Errorf("graphhttp: read response: %w", err)
	}
	if len(respBody) > maxResponseBody {
		return 0, nil, nil, noRetry{fmt.Errorf("graphhttp: response larger than %d bytes", maxResponseBody)}
	}
	return resp.StatusCode, resp.Header, respBody, nil
}

func retryableStatus(status int) bool {
	switch status {
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}

// waitFor returns how long to wait before the next attempt. Retry-After wins
// when present; otherwise exponential backoff with full jitter, capped at 60s.
func (c *Client) waitFor(h http.Header, attempt int) (time.Duration, error) {
	if d, ok := parseRetryAfter(h.Get("Retry-After"), time.Now()); ok {
		if d > c.maxRetryAfter {
			return 0, fmt.Errorf("graphhttp: Retry-After %s exceeds the %s cap", d, c.maxRetryAfter)
		}
		return d, nil
	}
	return backoff(attempt), nil
}

func backoff(attempt int) time.Duration {
	ceiling := time.Second << min(attempt, 6) // 1s, 2s, ... 64s
	ceiling = min(ceiling, 60*time.Second)
	return time.Duration(rand.Int64N(int64(ceiling))) + 100*time.Millisecond //nolint:gosec // jitter, not security
}

// parseRetryAfter parses a Retry-After header in either delta-seconds or
// HTTP-date form (RFC 9110 §10.2.3).
func parseRetryAfter(v string, now time.Time) (time.Duration, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, false
	}
	if secs, err := strconv.ParseInt(v, 10, 64); err == nil {
		if secs < 0 {
			return 0, false
		}
		return time.Duration(secs) * time.Second, true
	}
	if t, err := http.ParseTime(v); err == nil {
		d := t.Sub(now)
		if d < 0 {
			d = 0
		}
		return d, true
	}
	return 0, false
}

// redactQuery drops the query string from a URL for logging; skip tokens and
// filters can contain object IDs.
func redactQuery(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "<unparseable url>"
	}
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

// LiveTransport returns the transport for real Graph calls: a clone of
// http.DefaultTransport behind the read-only allowlist. It is the only
// network transport for Graph traffic. (Sign-in goes through azidentity and
// the GitHub OIDC fetch in internal/auth, which never carry Graph calls.)
//
// The allowlist is applied here as well as in New, so even code that uses
// LiveTransport directly cannot send a write (egress review, 2026-12-02).
func LiveTransport() http.RoundTripper {
	return readOnlyTransport{next: liveHTTP()}
}

func liveHTTP() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.ResponseHeaderTimeout = 2 * time.Minute
	return t
}

// RequestTimeout bounds one HTTP request, response body included. A full
// Graph page is at most a few MiB (maxResponseBody is 64 MiB), so 5 minutes
// is generous.
const RequestTimeout = 5 * time.Minute
