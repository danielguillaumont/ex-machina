package plan

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/bluebook"
	"github.com/danielguillaumont/ex-machina/internal/catalog"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

var fixtures = []string{"bluebook-agents", "bluebook-forged-key", "bluebook-scoped", "bluebook-small"}

func fixture(t *testing.T, name string) *store.Snapshot {
	t.Helper()
	tn, err := bluebook.Load(filepath.Join("..", "..", "fixtures", name))
	if err != nil {
		t.Fatal(err)
	}
	return tn.Snapshot()
}

func defaultCatalog(t *testing.T) *catalog.Catalog {
	t.Helper()
	c, err := catalog.Default()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// Every fixture's plan clears unprotected reach, every step strictly
// improves on the one before, and replaying the plan as a what-if gives the
// same numbers: the planner's claims are reproducible.
func TestPlanIsProved(t *testing.T) {
	cat := defaultCatalog(t)
	for _, name := range fixtures {
		t.Run(name, func(t *testing.T) {
			snap := fixture(t, name)
			before := snap.Hash()
			p, err := Make(snap, cat, Options{Threshold: 10})
			if err != nil {
				t.Fatal(err)
			}
			if snap.Hash() != before {
				t.Fatal("Make changed its input snapshot")
			}
			if !p.Done || p.Before.Unprotected == 0 || len(p.Steps) == 0 {
				t.Fatalf("plan = %+v", p)
			}
			prev := p.Before
			var changes []Change
			for i, s := range p.Steps {
				if !s.After.less(prev) {
					t.Errorf("step %d (%s) does not improve: %+v after %+v", i+1, s.Change.Key(), s.After, prev)
				}
				if s.Change.Summary == "" || len(s.Resolved) == 0 {
					t.Errorf("step %d: %+v", i+1, s)
				}
				prev = s.After
				changes = append(changes, s.Change)
			}
			w, err := WhatIf(snap, cat, changes, 10)
			if err != nil {
				t.Fatal(err)
			}
			for i := range p.Steps {
				if w.Steps[i].After != p.Steps[i].After {
					t.Errorf("step %d: what-if %+v, plan %+v", i+1, w.Steps[i].After, p.Steps[i].After)
				}
			}
		})
	}
}

// The forged-key plan, pinned: the two missing MAA policies, then the
// exclusion that lets BlueBook Autopatch wipe without approval.
func TestPlanForgedKey(t *testing.T) {
	p, err := Make(fixture(t, "bluebook-forged-key"), defaultCatalog(t), Options{Threshold: 10})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"Add a Multi Admin Approval access policy of type deviceRetire, approved by MAA-Approvers",
		"Add a Multi Admin Approval access policy of type deviceDelete, approved by MAA-Approvers",
		`Remove BlueBook Autopatch from the exclusions of MAA policy "Wipe needs approval"`,
	}
	if len(p.Steps) < len(want) {
		t.Fatalf("%d steps", len(p.Steps))
	}
	for i, w := range want {
		if got := p.Steps[i].Change.Summary; got != w {
			t.Errorf("step %d = %q, want %q", i+1, got, w)
		}
	}
	if p.Steps[2].After.Unprotected != 0 {
		t.Errorf("after step 3: %+v", p.Steps[2].After)
	}
}

// A tenant with no approver group gets a planned one, and the planned
// group is role-assignable with two enabled members, so the plan does not
// trade unprotected reach for a weak approver group (EXM-F-011, EXM-F-015).
func TestPlanNewApproverGroup(t *testing.T) {
	snap := fixture(t, "bluebook-small")
	p, err := Make(snap, defaultCatalog(t), Options{Threshold: 10})
	if err != nil {
		t.Fatal(err)
	}
	if p.Steps[0].Change.ApproverGroupID != NewApproverGroup {
		t.Fatalf("first step %+v", p.Steps[0].Change)
	}
	for _, s := range p.Steps {
		for _, a := range s.Added {
			if strings.HasPrefix(a, "EXM-F-011") || strings.HasPrefix(a, "EXM-F-015") {
				t.Errorf("step %s adds %s", s.Change.Key(), a)
			}
		}
	}
}

func TestApplyRejects(t *testing.T) {
	snap := fixture(t, "bluebook-forged-key")
	for _, c := range []Change{
		{Kind: RemoveIntuneAssignment, ID: "nope"},
		{Kind: MakeRoleEligible, ID: "nope"},
		{Kind: RemoveAppPermission, ID: "nope"},
		{Kind: RemoveMAAExclusion, ID: "nope/nope"},
		{Kind: AddMAAPolicy, ID: "deviceWipe"},
		{Kind: "wipe_everything", ID: "x"},
	} {
		if _, err := Apply(snap, []Change{c}); err == nil {
			t.Errorf("%s accepted", c.Key())
		}
	}
}

func TestNothingToPlan(t *testing.T) {
	snap := fixture(t, "bluebook-forged-key")
	cat := defaultCatalog(t)
	p, err := Make(snap, cat, Options{Threshold: 10})
	if err != nil {
		t.Fatal(err)
	}
	var changes []Change
	for _, s := range p.Steps {
		changes = append(changes, s.Change)
	}
	fixed, err := Apply(snap, changes)
	if err != nil {
		t.Fatal(err)
	}
	again, err := Make(fixed, cat, Options{Threshold: 10})
	if err != nil {
		t.Fatal(err)
	}
	if again.Before.Unprotected != 0 || !again.Done {
		t.Errorf("plan of the fixed tenant = %+v", again)
	}
	var b strings.Builder
	if err := again.Text(&b); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "no identity can wipe") && !strings.Contains(b.String(), "No identity can wipe") {
		t.Errorf("text:\n%s", b.String())
	}
}

// The planner cannot reach a tenant: it depends on no Graph client or
// credential code.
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
				t.Errorf("internal/plan depends on %s", dep)
			}
		}
	}
	if !strings.Contains(string(out), mod+"internal/findings") {
		t.Fatalf("go list output looks wrong:\n%s", out)
	}
}
