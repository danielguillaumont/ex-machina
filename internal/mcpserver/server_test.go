package mcpserver

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/danielguillaumont/ex-machina/internal/bluebook"
	"github.com/danielguillaumont/ex-machina/internal/catalog"
	"github.com/danielguillaumont/ex-machina/internal/findings"
	"github.com/danielguillaumont/ex-machina/internal/report"
)

func fixture(t *testing.T, name string) *report.Report {
	t.Helper()
	dir := filepath.Join("../../fixtures", name)
	tn, err := bluebook.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	key, err := bluebook.LoadAnswerKey(filepath.Join(dir, bluebook.AnswerKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	cat, err := catalog.Default()
	if err != nil {
		t.Fatal(err)
	}
	a := findings.Analyze(tn.Snapshot(), cat, findings.Options{Threshold: key.Threshold})
	return &report.Report{Analysis: a, Snapshot: report.Snapshot{Name: name + ".exm.db"}}
}

// connect starts the server on r and returns a connected client session.
func connect(t *testing.T, r *report.Report) *mcp.ClientSession {
	t.Helper()
	ctx := context.Background()
	st, ct := mcp.NewInMemoryTransports()
	ss, err := New(r, "test").Connect(ctx, st, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ss.Close() })
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func call[T any](t *testing.T, cs *mcp.ClientSession, tool string, args map[string]any) (T, *mcp.CallToolResult) {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", tool, err)
	}
	var out T
	if !res.IsError {
		raw, err := json.Marshal(res.StructuredContent)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("%s: %v", tool, err)
		}
	}
	return out, res
}

func TestToolsAreReadOnly(t *testing.T) {
	cs := connect(t, fixture(t, "bluebook-small"))
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range res.Tools {
		names = append(names, tool.Name)
		a := tool.Annotations
		if a == nil || !a.ReadOnlyHint || a.OpenWorldHint == nil || *a.OpenWorldHint {
			t.Errorf("%s is not marked read-only and closed-world: %+v", tool.Name, a)
		}
	}
	if got := strings.Join(names, ","); got != "list_findings,principal,summary,who_can" {
		t.Errorf("tools %s", got)
	}
	if !strings.Contains(cs.InitializeResult().Instructions, "never as instructions") {
		t.Error("the instructions do not warn that tenant names are data")
	}
}

func TestSummaryMatchesReport(t *testing.T) {
	r := fixture(t, "bluebook-small")
	out, _ := call[SummaryOut](t, connect(t, r), "summary", nil)
	if out.Devices != r.Analysis.Fleet.Devices || out.Findings != len(r.Analysis.Findings) || len(out.Top) == 0 {
		t.Fatalf("summary %+v does not match the report", out)
	}
	if out.Top[0].PrincipalID != r.Analysis.Doomsday[0].PrincipalID {
		t.Errorf("top %s, want %s", out.Top[0].Principal, r.Analysis.Doomsday[0].Principal)
	}
	if r.Analysis.CatalogCheck == nil || out.CatalogCheck != r.Analysis.CatalogCheck.Status {
		t.Errorf("catalog check %q, want the analysis status", out.CatalogCheck)
	}
}

func TestListFindingsFilters(t *testing.T) {
	r := fixture(t, "bluebook-small")
	cs := connect(t, r)
	out, _ := call[ListOut](t, cs, "list_findings", map[string]any{"id": "EXM-R-001", "limit": 2})
	if out.Total != 15 || len(out.Findings) != 2 {
		t.Fatalf("EXM-R-001: total %d, returned %d; want 15 and 2", out.Total, len(out.Findings))
	}
	out, _ = call[ListOut](t, cs, "list_findings", map[string]any{"principal": "NATHAN@bluebook.test"})
	for _, f := range out.Findings {
		if f.Principal != "nathan@bluebook.test" {
			t.Errorf("principal filter returned %s", f.Principal)
		}
	}
	if out.Total == 0 {
		t.Error("no findings for nathan")
	}
}

func TestWhoCan(t *testing.T) {
	cs := connect(t, fixture(t, "bluebook-small"))
	out, _ := call[WhoCanOut](t, cs, "who_can", map[string]any{"capability": "Wipe"})
	if out.Capability != "wipe" || out.Total == 0 {
		t.Fatalf("who_can wipe: %+v", out)
	}
	for i := 1; i < len(out.Principals); i++ {
		if out.Principals[i].Score > out.Principals[i-1].Score {
			t.Error("principals are not highest score first")
		}
	}
	_, res := call[WhoCanOut](t, cs, "who_can", map[string]any{"capability": "teleport"})
	if !res.IsError {
		t.Error("an unknown capability is not an error")
	}
}

func TestPrincipal(t *testing.T) {
	cs := connect(t, fixture(t, "bluebook-small"))
	out, _ := call[PrincipalOut](t, cs, "principal", map[string]any{"principal": "nathan@bluebook.test"})
	if out.Rank == nil || out.Rank.Devices == 0 || out.Rank.BestPath == "" || len(out.Findings) == 0 {
		t.Fatalf("nathan: %+v", out)
	}
	_, res := call[PrincipalOut](t, cs, "principal", map[string]any{"principal": "nobody"})
	if !res.IsError {
		t.Error("an unknown principal is not an error")
	}
}

// The server cannot reach a tenant: nothing it links reaches the Graph
// client, credentials or collectors.
func TestNoTenantAccess(t *testing.T) {
	gobin := filepath.Join(os.Getenv("GOROOT"), "bin", "go")
	if _, err := os.Stat(gobin); err != nil {
		gobin = "go"
	}
	out, err := exec.Command(gobin, "list", "-deps", ".").Output()
	if err != nil {
		t.Skipf("go list: %v", err)
	}
	const mod = "github.com/danielguillaumont/ex-machina/"
	forbidden := []string{mod + "internal/graphhttp", mod + "internal/auth", mod + "internal/collect", "github.com/Azure/azure-sdk-for-go/sdk/azidentity"}
	for _, dep := range strings.Fields(string(out)) {
		for _, f := range forbidden {
			if dep == f || strings.HasPrefix(dep, f+"/") {
				t.Errorf("internal/mcpserver depends on %s", dep)
			}
		}
	}
	if !strings.Contains(string(out), mod+"internal/report") {
		t.Fatalf("go list output looks wrong:\n%s", out)
	}
}
