package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/danielguillaumont/ex-machina/internal/bluebook"
	"github.com/danielguillaumont/ex-machina/internal/endpoints"
	"github.com/danielguillaumont/ex-machina/internal/graphhttp"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

const fixturesRoot = "../../fixtures"

func noSleep(context.Context, time.Duration) error { return nil }

func clientFor(t *testing.T, entries []graphhttp.Entry) *graphhttp.Client {
	t.Helper()
	rt, err := graphhttp.NewReplayTransport(entries)
	if err != nil {
		t.Fatal(err)
	}
	c, err := graphhttp.New(graphhttp.Options{Transport: rt, Sleep: noSleep})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func fixtureEntries(t *testing.T, name string) []graphhttp.Entry {
	t.Helper()
	entries, err := graphhttp.ReadEntries(filepath.Join(fixturesRoot, name, bluebook.GraphDir))
	if err != nil {
		t.Fatal(err)
	}
	return entries
}

// collectInto runs a collection into a fresh store and returns the loaded
// snapshot and the store's full hash.
func collectInto(t *testing.T, entries []graphhttp.Entry, opts Options) (*store.Snapshot, string, *Result) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Create(ctx, filepath.Join(t.TempDir(), "c"+store.Extension))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	opts.Client = clientFor(t, entries)
	opts.Sink = st
	if opts.Now == nil {
		// A fixed clock, so sign-in ages do not depend on the day.
		opts.Now = func() time.Time { return time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC) }
	}
	res, err := Run(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := st.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	h, err := st.Hash(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return snap, h, res
}

// diffTables names the tables whose rows differ, for a readable failure.
func diffTables(a, b *store.Snapshot) []string {
	var out []string
	ca, cb := a.Counts(), b.Counts()
	for name, n := range ca {
		if name == "collector_runs" || name == "token_audits" {
			continue
		}
		if cb[name] != n {
			out = append(out, fmt.Sprintf("%s: %d vs %d rows", name, n, cb[name]))
		}
	}
	av, bv := reflect.ValueOf(a).Elem(), reflect.ValueOf(b).Elem()
	for i := 0; i < av.NumField(); i++ {
		name := av.Type().Field(i).Name
		if name == "CollectorRuns" || name == "TokenAudits" {
			continue
		}
		one, two := &store.Snapshot{}, &store.Snapshot{}
		reflect.ValueOf(one).Elem().Field(i).Set(av.Field(i))
		reflect.ValueOf(two).Elem().Field(i).Set(bv.Field(i))
		if one.Hash() != two.Hash() {
			out = append(out, name+" differs")
		}
	}
	return out
}

// TestCollectMatchesGenerator is the strongest collector test: collecting a
// fixture's Graph JSON through the real client must produce exactly the data
// the generator loads directly, with no JSON in between.
func TestCollectMatchesGenerator(t *testing.T) {
	dirs, err := bluebook.Dirs(fixturesRoot)
	if err != nil || len(dirs) == 0 {
		t.Fatalf("no fixtures: %v", err)
	}
	for _, dir := range dirs {
		name := filepath.Base(dir)
		t.Run(name, func(t *testing.T) {
			tn, err := bluebook.Load(dir)
			if err != nil {
				t.Fatal(err)
			}
			want := tn.Snapshot()
			got, _, res := collectInto(t, fixtureEntries(t, name), Options{FlushEvery: 37, Now: func() time.Time { return tn.AsOf }})
			if res.Partial() {
				t.Fatalf("partial collection: %v %+v", res.Failed(), res.Runs)
			}
			// MAA exclusions come from a file, as on the command line.
			if raw, err := os.ReadFile(filepath.Join(dir, ExclusionsFile)); err == nil {
				e, err := ParseExclusions(raw)
				if err != nil {
					t.Fatal(err)
				}
				if got.MAAExclusions, err = e.Resolve(got.MAAPolicies, "file:"+ExclusionsFile); err != nil {
					t.Fatal(err)
				}
			}
			// So do declared agents (EXM-R-007).
			if raw, err := os.ReadFile(filepath.Join(dir, AgentsFile)); err == nil {
				a, err := ParseAgents(raw)
				if err != nil {
					t.Fatal(err)
				}
				if got.AgentDeclarations, err = a.Resolve(got, "file:"+AgentsFile); err != nil {
					t.Fatal(err)
				}
			}
			if bluebook.DataHash(got) != bluebook.DataHash(want) {
				t.Fatalf("collected snapshot differs from generator: %v", diffTables(got, want))
			}
		})
	}
}

// TestCollectTwiceSameHash is the M3 gate: the same replay gives the same
// snapshot hash, including collector status records.
func TestCollectTwiceSameHash(t *testing.T) {
	entries := fixtureEntries(t, "bluebook-small")
	_, h1, _ := collectInto(t, entries, Options{Workers: 1})
	_, h2, _ := collectInto(t, entries, Options{Workers: 8, FlushEvery: 7})
	if h1 != h2 {
		t.Fatalf("hashes differ: %s vs %s", h1, h2)
	}
}

func TestCollectorStatus(t *testing.T) {
	_, _, res := collectInto(t, fixtureEntries(t, "bluebook-small"), Options{})
	status := map[string]string{}
	for _, r := range res.Runs {
		status[r.Name] = r.Status
	}
	if len(res.Runs) != len(Names()) {
		t.Fatalf("got %d runs, want %d", len(res.Runs), len(Names()))
	}
	// bluebook-small does not grant the auth methods report.
	if status["auth_methods"] != store.CollectorSkipped {
		t.Errorf("auth_methods = %q, want skipped", status["auth_methods"])
	}
	for _, n := range []string{"users", "groups", "apps", "entra_roles", "entra_pim", "intune_rbac", "devices", "maa"} {
		if status[n] != store.CollectorOK {
			t.Errorf("%s = %q, want ok", n, status[n])
		}
	}
}

// replace swaps the response for one request URL.
func replace(entries []graphhttp.Entry, url string, status int, body string) []graphhttp.Entry {
	key, _ := graphhttp.ReplayKey(http.MethodGet, url)
	out := make([]graphhttp.Entry, 0, len(entries))
	for _, e := range entries {
		if k, _ := graphhttp.ReplayKey(e.Request.Method, e.Request.URL); k == key {
			continue
		}
		out = append(out, e)
	}
	return append(out, graphhttp.Entry{
		Request:  graphhttp.EntryRequest{Method: http.MethodGet, URL: url},
		Response: graphhttp.EntryResponse{Status: status, Body: json.RawMessage(body)},
	})
}

const errBody = `{"error":{"code":"Forbidden","message":"denied"}}`

func TestRequiredFailureIsPartialAndRunContinues(t *testing.T) {
	entries := replace(fixtureEntries(t, "bluebook-small"), endpoints.IntuneScopeTags.URL(""), http.StatusForbidden, errBody)
	snap, _, res := collectInto(t, entries, Options{})
	if !res.Partial() || !reflect.DeepEqual(res.Failed(), []string{"scope_tags"}) {
		t.Fatalf("failed = %v, want [scope_tags]", res.Failed())
	}
	for _, r := range res.Runs {
		if r.Name == "scope_tags" && r.Error != "403 Forbidden: Forbidden" {
			t.Errorf("error = %q", r.Error)
		}
	}
	if len(snap.ManagedDevices) != 300 {
		t.Errorf("devices after failure = %d, want 300 (later collectors still run)", len(snap.ManagedDevices))
	}
	if len(snap.CollectorRuns) != len(Names()) {
		t.Errorf("collector runs stored = %d", len(snap.CollectorRuns))
	}
}

func TestOptionalPIMFailureLeavesNoPIMData(t *testing.T) {
	entries := replace(fixtureEntries(t, "bluebook-small"), endpoints.EntraRoleEligibilityInstances.URL(""), http.StatusForbidden, errBody)
	snap, _, res := collectInto(t, entries, Options{})
	if res.Partial() {
		t.Fatalf("optional failure made run partial: %v", res.Failed())
	}
	for _, a := range snap.EntraRoleAssignments {
		if a.Kind == store.AssignmentEligible || a.AssignmentType != "" {
			t.Errorf("PIM data stored despite skipped entra_pim: %+v", a)
		}
	}
}

func TestBatchedInnerFailureFailsCollector(t *testing.T) {
	tn, err := bluebook.Load(filepath.Join(fixturesRoot, "bluebook-small"))
	if err != nil {
		t.Fatal(err)
	}
	var gid string
	for _, g := range tn.Groups {
		if g.Name == "Helpdesk-L2" {
			gid = g.ID
		}
	}
	entries := replace(fixtureEntries(t, "bluebook-small"), endpoints.GroupOwners.URL(gid), http.StatusInternalServerError, errBody)
	_, _, res := collectInto(t, entries, Options{})
	if !reflect.DeepEqual(res.Failed(), []string{"groups"}) {
		t.Fatalf("failed = %v, want [groups]", res.Failed())
	}
}

func TestRetriesThrottledPage(t *testing.T) {
	entries := fixtureEntries(t, "bluebook-small")
	// Serve 429 once, then the real users page.
	var users graphhttp.Entry
	key, _ := graphhttp.ReplayKey(http.MethodGet, endpoints.Users.URL(""))
	var rest []graphhttp.Entry
	for _, e := range entries {
		if k, _ := graphhttp.ReplayKey(e.Request.Method, e.Request.URL); k == key {
			users = e
			continue
		}
		rest = append(rest, e)
	}
	throttled := graphhttp.Entry{Request: users.Request, Response: graphhttp.EntryResponse{
		Status: http.StatusTooManyRequests, Headers: map[string]string{"Retry-After": "1"}, Body: json.RawMessage(errBody)}}
	snap, _, res := collectInto(t, append(append(rest, throttled), users), Options{})
	if res.Partial() || len(snap.Users) != 52 {
		t.Fatalf("partial=%v users=%d", res.Partial(), len(snap.Users))
	}
}

func TestObjectKind(t *testing.T) {
	cases := map[string]string{
		"#microsoft.graph.user": "user", "#microsoft.graph.agentUser": "user", "#microsoft.graph.group": "group",
		"#microsoft.graph.device": "device", "#microsoft.graph.servicePrincipal": "servicePrincipal",
		"#microsoft.graph.orgContact": "orgContact", "": "other", "#microsoft.graph.somethingNew": "other",
	}
	for in, want := range cases {
		if got := objectKind(in); got != want {
			t.Errorf("objectKind(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNamesAreUniqueAndOrdered(t *testing.T) {
	names := Names()
	seen := map[string]bool{}
	for _, n := range names {
		if seen[n] {
			t.Fatalf("duplicate collector %q", n)
		}
		seen[n] = true
	}
	idx := func(n string) int { return strings.Index(strings.Join(names, ","), n) }
	if idx("maa") > idx("groups") || idx("entra_pim") > idx("entra_roles") || idx("agent_identities") > idx("apps") {
		t.Fatalf("collector order breaks dependencies: %v", names)
	}
}

// TestCollectorVersionGuard: a collector cannot call an endpoint of another
// API version, so the stored api_version is exact.
func TestCollectorVersionGuard(t *testing.T) {
	r := &run{version: endpoints.V1}
	if err := r.use(endpoints.Users); err != nil {
		t.Errorf("v1.0 collector, v1.0 endpoint: %v", err)
	}
	if err := r.use(endpoints.MAAPolicies); err == nil || !strings.Contains(err.Error(), "is beta but the collector is declared v1.0") {
		t.Errorf("v1.0 collector, beta endpoint: %v", err)
	}
}

// TestCollectorRunsRecordAPIVersion: every status record carries the
// collector's API version, as APIVersions lists it.
func TestCollectorRunsRecordAPIVersion(t *testing.T) {
	snap, _, _ := collectInto(t, fixtureEntries(t, "bluebook-small"), Options{})
	want := map[string]string{}
	for _, c := range APIVersions() {
		want[c.Name] = c.APIVersion
	}
	if len(snap.CollectorRuns) != len(want) {
		t.Fatalf("%d runs, want %d", len(snap.CollectorRuns), len(want))
	}
	for _, r := range snap.CollectorRuns {
		if r.APIVersion != want[r.Name] || r.APIVersion == "" {
			t.Errorf("%s: api_version %q, want %q", r.Name, r.APIVersion, want[r.Name])
		}
	}
	for _, beta := range []string{"maa", "intune_rbac", "scope_tags", "devices"} {
		if want[beta] != endpoints.Beta {
			t.Errorf("%s should be beta (docs/permissions.md), is %q", beta, want[beta])
		}
	}
}
