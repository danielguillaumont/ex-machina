// Package collect reads a tenant through the read-only Graph client and writes
// it to a snapshot. One collector per source (BUILD_PLAN.md §1.6). Every
// request goes through graphhttp, whose allowlist refuses anything but reads.
//
// Collectors stream records to the sink in chunks, so memory stays flat for
// large device fleets. Per-object reads (group members, owners) are sent as
// JSON batches by a bounded worker pool.
package collect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/danielguillaumont/ex-machina/internal/endpoints"
	"github.com/danielguillaumont/ex-machina/internal/graphhttp"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

// Sink receives records. *store.Store implements it.
type Sink interface {
	Insert(ctx context.Context, records ...any) error
}

// Options configures a collection run.
type Options struct {
	Client *graphhttp.Client
	Sink   Sink
	Logger *slog.Logger
	// Workers bounds concurrent $batch requests. Default 4.
	Workers int
	// FlushEvery is how many records are buffered before writing. Default 1000.
	FlushEvery int
	// Now is the collection time that sign-in ages are measured from.
	// Default time.Now; a replay passes the fixture's as-of time.
	Now func() time.Time
}

// Result summarizes a run. The same information is written to the snapshot
// as CollectorRun records.
type Result struct {
	Runs []store.CollectorRun
}

// Partial reports whether any required collector failed.
func (r *Result) Partial() bool {
	for _, run := range r.Runs {
		if run.Status == store.CollectorFailed {
			return true
		}
	}
	return false
}

// Failed lists the collectors that failed.
func (r *Result) Failed() []string {
	var out []string
	for _, run := range r.Runs {
		if run.Status == store.CollectorFailed {
			out = append(out, run.Name)
		}
	}
	return out
}

// collector is one named source.
type collector struct {
	name     string
	version  string
	optional bool // a failure is recorded as skipped, not failed
	run      func(ctx context.Context, c *run) (int, error)
}

// collectors in run order. maa runs before groups because approver groups
// also need their direct members (Four Eyes checks direct membership).
// entra_pim runs before entra_roles so active assignments can be stored with
// their PIM assignment type in one pass.
var collectors = []collector{
	{name: "users", version: endpoints.V1, run: collectUsers},
	{name: "maa", version: endpoints.Beta, run: collectMAA},
	{name: "groups", version: endpoints.V1, run: collectGroups},
	{name: "agent_identities", version: endpoints.V1, optional: true, run: collectAgentIdentities},
	{name: "apps", version: endpoints.V1, run: collectApps},
	{name: "federated_credentials", version: endpoints.V1, optional: true, run: collectFederatedCredentials},
	{name: "oauth_grants", version: endpoints.V1, run: collectOAuthGrants},
	{name: "entra_pim", version: endpoints.V1, optional: true, run: collectEntraPIM},
	{name: "pim_policies", version: endpoints.V1, optional: true, run: collectPIMPolicies},
	{name: "entra_roles", version: endpoints.V1, run: collectEntraRoles},
	{name: "intune_rbac", version: endpoints.Beta, run: collectIntuneRBAC},
	{name: "scope_tags", version: endpoints.Beta, run: collectScopeTags},
	{name: "devices", version: endpoints.Beta, run: collectDevices},
	{name: "entra_devices", version: endpoints.V1, run: collectEntraDevices},
	{name: "auth_methods", version: endpoints.V1, optional: true, run: collectAuthMethods},
	{name: "conditional_access", version: endpoints.V1, optional: true, run: collectConditionalAccess},
	{name: "sign_ins", version: endpoints.V1, optional: true, run: collectSignIns},
	{name: "maa_requests", version: endpoints.Beta, optional: true, run: collectMAARequests},
	{name: "autopilot", version: endpoints.V1, optional: true, run: collectAutopilot},
}

// APIVersions returns every collector with the Graph API version it uses,
// in run order, as the status records a full run would store.
func APIVersions() []store.CollectorRun {
	out := make([]store.CollectorRun, len(collectors))
	for i, c := range collectors {
		out[i] = store.CollectorRun{Name: c.name, APIVersion: c.version}
	}
	return out
}

// Names lists every collector in run order.
func Names() []string {
	out := make([]string, len(collectors))
	for i, c := range collectors {
		out[i] = c.name
	}
	return out
}

// run holds state shared between collectors in one run.
type run struct {
	opts Options
	log  *slog.Logger
	// version is the Graph API version of the running collector. Every
	// endpoint it calls must use it, so the stored collector_runs
	// api_version (shown in reports as "API versions used") is exact.
	version string

	approverGroups map[string]bool // from maa
	agentIDs       map[string]bool // from agent_identities
	appObjectIDs   []string        // application object IDs, from apps
	appsListed     bool            // apps listed every application
	// pim maps a role assignment ID to its schedule instance (from
	// entra_pim). Nil when PIM data is unavailable.
	pim map[string]pimInstance
}

// Run executes every collector in order. A failing collector does not stop
// the run; its status is recorded and Result.Partial reports it. Run returns
// an error only when the context is canceled or the sink fails.
func Run(ctx context.Context, opts Options) (*Result, error) {
	if opts.Client == nil || opts.Sink == nil {
		return nil, errors.New("collect: Client and Sink are required")
	}
	if opts.Workers <= 0 {
		opts.Workers = 4
	}
	if opts.FlushEvery <= 0 {
		opts.FlushEvery = 1000
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	r := &run{opts: opts, log: opts.Logger, approverGroups: map[string]bool{}, agentIDs: map[string]bool{}}
	res := &Result{}
	for _, c := range collectors {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		r.version = c.version
		n, err := c.run(ctx, r)
		rec := store.CollectorRun{Name: c.name, APIVersion: c.version, Items: n, Status: store.CollectorOK}
		switch {
		case err == nil:
		case errors.Is(err, errSink) || ctx.Err() != nil:
			return res, err
		case c.optional:
			rec.Status, rec.Error = store.CollectorSkipped, describe(err)
			r.log.Info("optional collector skipped", "collector", c.name, "reason", rec.Error)
		default:
			rec.Status, rec.Error = store.CollectorFailed, describe(err)
			r.log.Warn("collector failed", "collector", c.name, "error", rec.Error)
		}
		if err := opts.Sink.Insert(ctx, rec); err != nil {
			return res, fmt.Errorf("collect: record status of %s: %w", c.name, err)
		}
		res.Runs = append(res.Runs, rec)
	}
	return res, nil
}

// describe returns a short, stable error description. Graph errors keep the
// status and code but not the request ID, so replays hash the same.
func describe(err error) string {
	var ge *graphhttp.Error
	if errors.As(err, &ge) {
		s := strconv.Itoa(ge.Status) + " " + http.StatusText(ge.Status)
		if ge.Code != "" {
			s += ": " + ge.Code
		}
		return s
	}
	return err.Error()
}

var errSink = errors.New("collect: sink")

// buffer batches records and writes them to the sink.
type buffer struct {
	ctx   context.Context
	sink  Sink
	every int
	recs  []any
	n     int
}

func (r *run) buffer(ctx context.Context) *buffer {
	return &buffer{ctx: ctx, sink: r.opts.Sink, every: r.opts.FlushEvery}
}

func (b *buffer) add(recs ...any) error {
	b.recs = append(b.recs, recs...)
	b.n += len(recs)
	if len(b.recs) >= b.every {
		return b.flush()
	}
	return nil
}

func (b *buffer) flush() error {
	if len(b.recs) == 0 {
		return nil
	}
	if err := b.sink.Insert(b.ctx, b.recs...); err != nil {
		return fmt.Errorf("%w: %w", errSink, err)
	}
	b.recs = b.recs[:0]
	return nil
}

// use checks that ep has the running collector's API version.
func (r *run) use(ep endpoints.Endpoint) error {
	if ep.Version != r.version {
		return fmt.Errorf("%s is %s but the collector is declared %s; fix the collectors table", ep.Path, ep.Version, r.version)
	}
	return nil
}

// list streams every item of a paged collection, decoding each into T.
func list[T any](ctx context.Context, r *run, ep endpoints.Endpoint, fn func(T) error) error {
	if err := r.use(ep); err != nil {
		return err
	}
	return r.opts.Client.ForEach(ctx, ep.URL(""), func(raw json.RawMessage) error {
		var v T
		if err := json.Unmarshal(raw, &v); err != nil {
			return fmt.Errorf("decode %s item: %w", ep.Path, err)
		}
		return fn(v)
	})
}

// perObject reads ep for every id with JSON batching, following each inner
// response's nextLink, and calls fn with the id and its items. Calls to fn
// are serialized and made in id order, so output is deterministic.
func perObject[T any](ctx context.Context, r *run, ep endpoints.Endpoint, ids []string, fn func(id string, items []T) error) error {
	if err := r.use(ep); err != nil {
		return err
	}
	type result struct {
		items []T
		err   error
	}
	results := make([]result, len(ids))
	chunks := (len(ids) + graphhttp.MaxBatchRequests - 1) / graphhttp.MaxBatchRequests

	var wg sync.WaitGroup
	sem := make(chan struct{}, r.opts.Workers)
	for ci := 0; ci < chunks; ci++ {
		lo := ci * graphhttp.MaxBatchRequests
		hi := min(lo+graphhttp.MaxBatchRequests, len(ids))
		wg.Add(1)
		sem <- struct{}{}
		go func(lo, hi int) {
			defer wg.Done()
			defer func() { <-sem }()
			reqs := make([]graphhttp.BatchRequest, 0, hi-lo)
			for _, id := range ids[lo:hi] {
				reqs = append(reqs, graphhttp.BatchRequest{URL: ep.Relative(id)})
			}
			resps, err := r.opts.Client.Batch(ctx, ep.Version, reqs)
			for i := lo; i < hi; i++ {
				if err != nil {
					results[i].err = err
					continue
				}
				results[i].items, results[i].err = decodePage[T](ctx, r, resps[i-lo])
			}
		}(lo, hi)
	}
	wg.Wait()

	for i, id := range ids {
		if results[i].err != nil {
			return fmt.Errorf("%s for %s: %w", ep.Path, id, results[i].err)
		}
		if err := fn(id, results[i].items); err != nil {
			return err
		}
	}
	return nil
}

// decodePage decodes one batched collection response and follows its
// nextLink outside the batch.
func decodePage[T any](ctx context.Context, r *run, resp graphhttp.BatchResponse) ([]T, error) {
	if err := resp.Err(); err != nil {
		return nil, err
	}
	var p struct {
		Value    []T    `json:"value"`
		NextLink string `json:"@odata.nextLink"`
	}
	if err := json.Unmarshal(resp.Body, &p); err != nil {
		return nil, fmt.Errorf("decode batch response: %w", err)
	}
	items := p.Value
	if p.NextLink != "" {
		err := r.opts.Client.ForEach(ctx, p.NextLink, func(raw json.RawMessage) error {
			var v T
			if err := json.Unmarshal(raw, &v); err != nil {
				return fmt.Errorf("decode next page: %w", err)
			}
			items = append(items, v)
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return items, nil
}

// directoryObject is an item of a members or owners list.
type directoryObject struct {
	ODataType string `json:"@odata.type"`
	ID        string `json:"id"`
}

// objectKind maps an @odata.type to the kinds stored in the snapshot.
// TODO(verify): device and servicePrincipal strings (V-007).
func objectKind(odataType string) string {
	switch strings.TrimPrefix(odataType, "#microsoft.graph.") {
	case "user", "agentUser":
		return "user"
	case "group":
		return "group"
	case "device":
		return "device"
	case "servicePrincipal", "agentIdentity":
		return "servicePrincipal"
	case "orgContact":
		return "orgContact"
	default:
		return "other"
	}
}

// nonEmpty returns s or nil when it has no elements, so empty JSON arrays and
// absent fields store identically.
func nonEmpty(s []string) []string {
	if len(s) == 0 {
		return nil
	}
	return s
}
