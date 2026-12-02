package foureyes

import (
	"strings"
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/model"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

// approverTenant has one approver group G with a human approver who has
// registered methods, a disabled approver, an agent user, a member that
// was not collected as a user, and a member only through nesting.
func approverTenant(methods bool) *builder {
	b := &builder{&store.Snapshot{}}
	b.users("human", "no-methods", "agent").group("G", false, "human", "no-methods", "agent", "ghost")
	b.s.Users = append(b.s.Users, store.User{ID: "disabled", UserPrincipalName: "disabled@t.test"})
	b.s.Users[2].ODataType = model.ODataAgentUser
	b.s.GroupMembers = append(b.s.GroupMembers,
		store.GroupMember{GroupID: "G", MemberID: "disabled", MemberType: "user"},
		// Nested members are not approvers in their own right here; only
		// direct rows are read.
		store.GroupMember{GroupID: "G", MemberID: "nested", MemberType: "user", Transitive: true})
	b.users("nested")
	if methods {
		b.s.AuthMethods = []store.AuthMethods{{UserID: "human", MethodsRegistered: []string{"fido2SecurityKey"}}}
	}
	b.s.MAAPolicies = []store.MAAPolicy{{ID: "P", DisplayName: "Wipe", PolicyType: "deviceWipe", ApproverGroupIDs: []string{"G"}}}
	return b
}

// TestApproverFlags: what Four Eyes records about each approver feeds the
// approver findings, so each flag is checked on its own.
func TestApproverFlags(t *testing.T) {
	r := analyze(approverTenant(true).s, mustCatalog(t))
	if len(r.Groups) != 1 {
		t.Fatalf("%d groups", len(r.Groups))
	}
	got := map[string]Approver{}
	var ids []string
	for _, a := range r.Groups[0].Approvers {
		got[a.ID] = a
		ids = append(ids, a.ID)
	}
	if strings.Join(ids, ",") != "agent,disabled,human,no-methods" {
		t.Fatalf("approvers %v, want agent, disabled, human, no-methods (sorted; no ghost, no nested)", ids)
	}
	if a := got["human"]; !a.Enabled || !a.Human || !a.Known || len(a.Methods) != 1 {
		t.Errorf("human: %+v", a)
	}
	if a := got["agent"]; a.Human {
		t.Errorf("agent user counted as human: %+v", a)
	}
	if a := got["disabled"]; a.Enabled {
		t.Errorf("disabled user counted as enabled: %+v", a)
	}
	if a := got["no-methods"]; a.Known || a.Methods != nil {
		t.Errorf("no-methods: %+v", a)
	}
	if !r.AuthMethodsCollected {
		t.Error("AuthMethodsCollected is false")
	}
	// A warning for each enabled approver without registration details,
	// none for the disabled one.
	w := strings.Join(r.Warnings, "\n")
	for _, id := range []string{"no-methods", "agent"} {
		if !strings.Contains(w, "registration details for approver "+id) {
			t.Errorf("no warning for %s: %v", id, r.Warnings)
		}
	}
	if strings.Contains(w, "approver disabled") || strings.Contains(w, "approver human") {
		t.Errorf("unexpected warning: %v", r.Warnings)
	}
}

// TestNoAuthMethodsNoPerApproverWarnings: when the report endpoint was
// not collected at all, nothing is known about anyone, and Four Eyes does
// not repeat that once per approver.
func TestNoAuthMethodsNoPerApproverWarnings(t *testing.T) {
	r := analyze(approverTenant(false).s, mustCatalog(t))
	if r.AuthMethodsCollected {
		t.Error("AuthMethodsCollected is true")
	}
	if w := strings.Join(r.Warnings, "\n"); strings.Contains(w, "registration details for approver") {
		t.Errorf("per-approver warnings without collection: %v", r.Warnings)
	}
}

// TestAdderVia: finding details and the OpenGraph edge say how an adder
// adds members: as the group's owner, or with a power through a role.
func TestAdderVia(t *testing.T) {
	r := analyze(forgeryTenant().s, mustCatalog(t))
	seen := map[string]bool{}
	for _, a := range r.Groups[0].Adders {
		seen[a.PrincipalID] = true
		switch a.PrincipalID {
		case "outsider-owner":
			if a.Via() != "group owner" {
				t.Errorf("owner via %q", a.Via())
			}
		case "ga":
			// The role name comes from the catalog, not the tenant's display name.
			if a.Via() != "add_group_member through Global Administrator" {
				t.Errorf("ga via %q (power %q, origin %q)", a.Via(), a.Power, a.Origin.Name)
			}
		}
	}
	// Both cases must actually run: with neither adder present the loop
	// above would check nothing and pass.
	if !seen["outsider-owner"] || !seen["ga"] {
		t.Fatalf("adders %v, want outsider-owner and ga among them", seen)
	}
}
