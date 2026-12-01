package foureyes

import (
	"reflect"
	"strings"
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/catalog"
	"github.com/danielguillaumont/ex-machina/internal/model"
	"github.com/danielguillaumont/ex-machina/internal/reach"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

func mustCatalog(t *testing.T) *catalog.Catalog {
	t.Helper()
	c, err := catalog.Default()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func analyze(snap *store.Snapshot, cat *catalog.Catalog) *Result {
	return Analyze(snap, reach.Analyze(snap, cat, reach.Options{}), cat)
}

func TestCoverageAndExclusions(t *testing.T) {
	snap := &store.Snapshot{
		MAAPolicies: []store.MAAPolicy{
			{ID: "p3", DisplayName: "Scripts", PolicyType: "script"},
			{ID: "p1", DisplayName: "Wipe", PolicyType: "deviceWipe"},
			{ID: "p2", DisplayName: "Wipe", PolicyType: "deviceWipe"},
			{ID: "p4", DisplayName: "Future", PolicyType: "somethingNew"},
		},
		MAAExclusions: []store.MAAExclusion{
			{PolicyID: "p3", AppID: "app-b"},
			{PolicyID: "p1", AppID: "app-z"},
			{PolicyID: "p1", AppID: "app-a"},
			{PolicyID: "gone", AppID: "app-a"},
		},
		ServicePrincipals: []store.ServicePrincipal{{ID: "sp-a", AppID: "app-a"}},
	}
	r := Analyze(snap, reach.Analyze(snap, mustCatalog(t), reach.Options{}), mustCatalog(t))
	var names []string
	for _, p := range r.Policies {
		names = append(names, p.Name+"/"+p.ID)
	}
	if want := []string{"Future/p4", "Scripts/p3", "Wipe/p1", "Wipe/p2"}; !reflect.DeepEqual(names, want) {
		t.Errorf("policy order %v, want %v", names, want)
	}
	if got := r.CoveredBy(model.CapWipe); len(got) != 2 || got[0].ID != "p1" || got[1].ID != "p2" {
		t.Errorf("wipe covered by %v", got)
	}
	if len(r.CoveredBy(model.CapRetire)) != 0 {
		t.Error("retire should not be covered")
	}
	// The script policy covers Windows platform scripts only (ADR-009).
	if s := r.CoveredBy(model.CapRunPlatformScript); len(s) != 1 || len(s[0].Unproven) != 2 {
		t.Errorf("platform scripts should be covered by one policy with 2 unproven channels: %v", s)
	}
	if len(r.CoveredBy(model.CapRunRemediation)) != 0 {
		t.Error("Remediations must not count as covered")
	}
	var ex []string
	for _, x := range r.Exclusions {
		ex = append(ex, x.Policy.ID+"/"+x.AppID+"/"+x.SPID)
	}
	if want := []string{"p3/app-b/", "p1/app-a/sp-a", "p1/app-z/"}; !reflect.DeepEqual(ex, want) {
		t.Errorf("exclusions %v, want %v", ex, want)
	}
	all := strings.Join(r.Warnings, "\n")
	for _, want := range []string{`type "somethingNew"`, "names policy gone"} {
		if !strings.Contains(all, want) {
			t.Errorf("warnings have no %q:\n%s", want, all)
		}
	}
	if !r.HasPolicies() {
		t.Error("HasPolicies = false")
	}
}

func TestNoExclusionsWarning(t *testing.T) {
	cat := mustCatalog(t)
	if r := analyze(&store.Snapshot{}, cat); r.HasPolicies() || len(r.Warnings) != 0 {
		t.Errorf("empty tenant: policies %v, warnings %v", r.HasPolicies(), r.Warnings)
	}
	r := analyze(&store.Snapshot{MAAPolicies: []store.MAAPolicy{{ID: "p", PolicyType: "deviceWipe"}}}, cat)
	if all := strings.Join(r.Warnings, "\n"); !strings.Contains(all, "--maa-exclusions") || !strings.Contains(all, "has no approver group") {
		t.Errorf("warnings = %v", r.Warnings)
	}
	if r.Policies[0].Name != "p" {
		t.Errorf("a policy without a name is named by its ID, got %q", r.Policies[0].Name)
	}
}
