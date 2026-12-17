package findings

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/store"
)

func TestPIMApproval(t *testing.T) {
	snap := fixtureSnapshot(t, filepath.Join(fixturesRoot, "bluebook-small"))
	f := find(derive(t, snap, 10), ReachPIMNoApproval, "ava@bluebook.test", "")
	if f == nil || f.Role != "Intune Administrator" || f.Severity != "critical" || *f.Devices != 300 {
		t.Fatalf("ava: %+v", f)
	}
	for _, p := range f.Paths {
		if !p.RequiresPIMActivation {
			t.Errorf("path does not need activation: %+v", p)
		}
	}

	// Approval on the role removes the finding.
	for i := range snap.PIMRolePolicies {
		snap.PIMRolePolicies[i].ApprovalRequired = true
	}
	if f := find(derive(t, snap, 10), ReachPIMNoApproval, "ava@bluebook.test", ""); f != nil {
		t.Errorf("approval required, still found: %+v", f)
	}

	// No PIM policies collected means no finding.
	snap.PIMRolePolicies = nil
	if f := find(derive(t, snap, 10), ReachPIMNoApproval, "ava@bluebook.test", ""); f != nil {
		t.Errorf("no policies, still found: %+v", f)
	}
}

// A standing holder gains nothing from approval on an eligible role.
func TestPIMApprovalSkipsStandingHolders(t *testing.T) {
	snap := fixtureSnapshot(t, filepath.Join(fixturesRoot, "bluebook-small"))
	for _, a := range snap.EntraRoleAssignments {
		if a.Kind == store.AssignmentEligible {
			b := a
			b.ID += "-active"
			b.Kind = store.AssignmentActive
			snap.EntraRoleAssignments = append(snap.EntraRoleAssignments, b)
		}
	}
	if f := find(derive(t, snap, 10), ReachPIMNoApproval, "ava@bluebook.test", ""); f != nil {
		t.Errorf("standing holder found: %+v", f)
	}
}

func TestActivationWords(t *testing.T) {
	cases := []struct {
		p    store.PIMRolePolicy
		want string
	}{
		{store.PIMRolePolicy{ActivationRules: []string{"MultiFactorAuthentication", "Justification"}, MaxDuration: "PT8H"}, "MFA and a justification, for up to 8 hours"},
		{store.PIMRolePolicy{MaxDuration: "PT1H"}, "nothing but the request, for up to 1 hour. PIM itself asks for no MFA"},
		{store.PIMRolePolicy{AuthContext: "c1", MaxDuration: "P1Y"}, `authentication context "c1", for up to P1Y`},
	}
	for _, c := range cases {
		if got := activation(&c.p); !strings.HasPrefix(got, c.want) {
			t.Errorf("activation(%+v) = %q, want prefix %q", c.p, got, c.want)
		}
	}
}
