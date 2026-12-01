package graphhttp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"time"
)

// BatchRequest is one GET inside a JSON batch. URL is relative to the API
// version, for example "/groups/{id}/owners".
type BatchRequest struct {
	ID  string
	URL string
}

// BatchResponse is the result of one BatchRequest.
type BatchResponse struct {
	ID      string            `json:"id"`
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    json.RawMessage   `json:"body,omitempty"`
}

// Err returns a *Error for a non-2xx inner response, or nil.
func (r BatchResponse) Err() error {
	if r.Status >= 200 && r.Status < 300 {
		return nil
	}
	h := http.Header{}
	for k, v := range r.Headers {
		h.Set(k, v)
	}
	return newError(r.Status, h, r.Body)
}

type batchResponseEnvelope struct {
	Responses []BatchResponse `json:"responses"`
}

// Batch sends GET requests through POST /{version}/$batch, in chunks of at
// most MaxBatchRequests. Inner requests that are throttled or fail
// transiently are retried, honoring the largest Retry-After among them.
// Responses come back in the same order as reqs. Inner non-2xx responses are
// returned, not treated as errors; check BatchResponse.Err.
//
// Source: https://learn.microsoft.com/graph/json-batching
func (c *Client) Batch(ctx context.Context, version string, reqs []BatchRequest) ([]BatchResponse, error) {
	if version != "v1.0" && version != "beta" {
		return nil, fmt.Errorf("graphhttp: unknown API version %q", version)
	}
	reqs = slices.Clone(reqs) // IDs may be filled in; don't mutate the caller's slice
	ids := make(map[string]int, len(reqs))
	for i, r := range reqs {
		if r.ID == "" {
			reqs[i].ID = strconv.Itoa(i)
		}
		if _, dup := ids[reqs[i].ID]; dup {
			return nil, fmt.Errorf("graphhttp: duplicate batch request id %q", reqs[i].ID)
		}
		ids[reqs[i].ID] = i
	}

	out := make([]BatchResponse, len(reqs))
	for start := 0; start < len(reqs); start += MaxBatchRequests {
		end := min(start+MaxBatchRequests, len(reqs))
		if err := c.batchChunk(ctx, version, reqs[start:end], ids, out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (c *Client) batchChunk(ctx context.Context, version string, chunk []BatchRequest, ids map[string]int, out []BatchResponse) error {
	pending := chunk
	for attempt := 0; len(pending) > 0; attempt++ {
		env := batchEnvelope{Requests: make([]batchInner, len(pending))}
		for i, r := range pending {
			env.Requests[i] = batchInner{ID: r.ID, Method: http.MethodGet, URL: r.URL}
		}
		body, err := json.Marshal(env)
		if err != nil {
			return fmt.Errorf("graphhttp: encode batch: %w", err)
		}
		raw, err := c.do(ctx, http.MethodPost, BaseURL+"/"+version+"/$batch", body)
		if err != nil {
			return err
		}
		var resp batchResponseEnvelope
		if err := json.Unmarshal(raw, &resp); err != nil {
			return fmt.Errorf("graphhttp: decode batch response: %w", err)
		}

		var retry []BatchRequest
		var wait time.Duration
		got := make(map[string]bool, len(resp.Responses))
		for _, r := range resp.Responses {
			idx, ok := ids[r.ID]
			if !ok {
				return fmt.Errorf("graphhttp: batch response has unknown id %q", r.ID)
			}
			got[r.ID] = true
			if retryableStatus(r.Status) && attempt < c.maxRetries {
				retry = append(retry, BatchRequest{ID: r.ID, URL: findURL(pending, r.ID)})
				h := http.Header{}
				for k, v := range r.Headers {
					h.Set(k, v)
				}
				d, err := c.waitFor(h, attempt)
				if err != nil {
					return err
				}
				wait = max(wait, d)
				continue
			}
			out[idx] = r
		}
		for _, r := range pending {
			if !got[r.ID] {
				return fmt.Errorf("graphhttp: batch response missing id %q", r.ID)
			}
		}
		if len(retry) > 0 {
			c.logger.Debug("graph batch retry", "requests", len(retry), "wait", wait)
			if err := c.sleep(ctx, wait); err != nil {
				return err
			}
		}
		pending = retry
	}
	return nil
}

func findURL(reqs []BatchRequest, id string) string {
	for _, r := range reqs {
		if r.ID == id {
			return r.URL
		}
	}
	return ""
}
