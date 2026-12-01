package graphhttp

import (
	"context"
	"encoding/json"
	"fmt"
)

// page is one page of a Graph collection response.
// Source: https://learn.microsoft.com/graph/paging
type page struct {
	Value    []json.RawMessage `json:"value"`
	NextLink string            `json:"@odata.nextLink"`
}

// maxPages guards against a server (or a broken fixture) that returns a
// nextLink cycle.
const maxPages = 100_000

// ForEach GETs ref and every following @odata.nextLink page, calling fn for
// each item in "value". It stops at the first error from fn.
func (c *Client) ForEach(ctx context.Context, ref string, fn func(json.RawMessage) error) error {
	next := ref
	seen := make(map[string]struct{})
	for pages := 0; next != ""; pages++ {
		if pages >= maxPages {
			return fmt.Errorf("graphhttp: more than %d pages for %s", maxPages, redactQuery(ref))
		}
		if _, dup := seen[next]; dup {
			return fmt.Errorf("graphhttp: nextLink cycle for %s", redactQuery(ref))
		}
		seen[next] = struct{}{}

		var p page
		if err := c.GetJSON(ctx, next, &p); err != nil {
			return err
		}
		for _, item := range p.Value {
			if err := fn(item); err != nil {
				return err
			}
		}
		next = p.NextLink
	}
	return nil
}

// GetAll collects every item of a paged collection into a slice of T.
func GetAll[T any](ctx context.Context, c *Client, ref string) ([]T, error) {
	var out []T
	err := c.ForEach(ctx, ref, func(raw json.RawMessage) error {
		var v T
		if err := json.Unmarshal(raw, &v); err != nil {
			return fmt.Errorf("graphhttp: decode item from %s: %w", redactQuery(ref), err)
		}
		out = append(out, v)
		return nil
	})
	return out, err
}
