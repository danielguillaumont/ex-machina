package reach

import (
	"slices"
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/model"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

const groupsAdminTemplate = "fdd7a751-b60b-444a-984c-02652fe8fa1c" // Groups Administrator

// TestBestPrefersStandingThenActivated: a power held several ways is used
// through the origin that needs least: standing, then active through an
// earlier PIM activation, then eligible. Order of input does not matter,
// and on a tie the first origin is kept.
func TestBestPrefersStandingThenActivated(t *testing.T) {
	standing := Origin{Name: "standing"}
	activated := Origin{Name: "activated", Activated: true}
	eligible := Origin{Name: "eligible", Eligible: true}
	for _, tc := range []struct {
		in   []Origin
		want string
	}{
		{[]Origin{eligible, activated, standing}, "standing"},
		{[]Origin{standing, eligible}, "standing"},
		{[]Origin{eligible, activated}, "activated"},
		{[]Origin{activated, eligible}, "activated"},
		{[]Origin{eligible}, "eligible"},
		{[]Origin{{Name: "first"}, {Name: "second"}}, "first"},
	} {
		if got := best(tc.in).Name; got != tc.want {
			t.Errorf("best(%v) = %s, want %s", tc.in, got, tc.want)
		}
	}
}

// TestEscalationThroughStandingRoleIsStanding: a user both PIM-eligible
// and standing for Groups Administrator, where a group they can join holds
// wipe. The escalation is usable now, so the path is standing, whichever
// assignment Graph listed first.
func TestEscalationThroughStandingRoleIsStanding(t *testing.T) {
	for _, eligibleFirst := range []bool{true, false} {
		b := newTB(4).user("u", "m").group("g", false, "m").wipeGroup("g")
		b.entra("u", groupsAdminTemplate, eligibleFirst)
		b.entra2("u", groupsAdminTemplate, !eligibleFirst)
		p := b.wipePath(t, "u", Options{})
		if p == nil {
			t.Fatalf("eligibleFirst=%v: no wipe path", eligibleFirst)
		}
		if !p.Standing || p.RequiresPIMActivation {
			t.Errorf("eligibleFirst=%v: Standing=%v RequiresPIMActivation=%v, want a standing path",
				eligibleFirst, p.Standing, p.RequiresPIMActivation)
		}
	}
	// With only the eligible assignment, the same path needs activation.
	b := newTB(4).user("u", "m").group("g", false, "m").wipeGroup("g").entra("u", groupsAdminTemplate, true)
	if p := b.wipePath(t, "u", Options{}); p == nil || p.Standing || !p.RequiresPIMActivation {
		t.Errorf("eligible only: %+v, want a path that requires PIM activation", p)
	}
}

// entra2 adds a second assignment of the same role, with its own ID.
func (b *tb) entra2(principal, template string, eligible bool) *tb {
	n := len(b.s.EntraRoleAssignments)
	b.entra(principal, template, eligible)
	b.s.EntraRoleAssignments[n].ID += "/2"
	return b
}

// TestServicePrincipalKinds: agent identities are recognized by either
// documented marker, managed identities by their type; anything else is a
// plain service principal.
func TestServicePrincipalKinds(t *testing.T) {
	for _, tc := range []struct {
		sp   store.ServicePrincipal
		want model.NodeKind
	}{
		{store.ServicePrincipal{ODataType: model.ODataAgentIdentity}, model.KindAgentIdentity},
		{store.ServicePrincipal{ServicePrincipalType: model.SPTypeServiceIdentity}, model.KindAgentIdentity},
		{store.ServicePrincipal{ServicePrincipalType: model.SPTypeManagedIdentity}, model.KindManagedIdentity},
		{store.ServicePrincipal{ServicePrincipalType: "Application"}, model.KindServicePrincipal},
		{store.ServicePrincipal{}, model.KindServicePrincipal},
	} {
		if got := spKind(tc.sp); got != tc.want {
			t.Errorf("spKind(%+v) = %s, want %s", tc.sp, got, tc.want)
		}
	}
}

// TestHoldersAndHeld: Holders lists direct holders (principals and
// groups) in order; Held is only what an assignment names the holder for,
// not what its groups hold; Principal finds by ID and misses cleanly.
func TestHoldersAndHeld(t *testing.T) {
	b := newTB(3).user("u2", "u1").group("g", false, "u1").wipeGroup("g").entra("u2", groupsAdminTemplate, false)
	res := Analyze(b.s, mustCatalog(t), Options{})
	if got := res.Grants.Holders(); !slices.IsSorted(got) || !slices.Contains(got, "g") || !slices.Contains(got, "u2") || slices.Contains(got, "u1") {
		t.Errorf("Holders() = %v, want sorted, with g and u2 but not u1", got)
	}
	if len(res.Grants.Held("u1")) != 0 {
		t.Errorf("Held(u1) = %v, want nothing: u1 holds wipe only through g", res.Grants.Held("u1"))
	}
	if len(res.Grants.Held("g")) == 0 {
		t.Error("Held(g) is empty, want the wipe grant")
	}
	if res.Principal("u1") == nil || res.Principal("u1").ID != "u1" {
		t.Error("Principal(u1) not found")
	}
	for _, id := range []string{"", "u0", "u3", "zz"} {
		if res.Principal(id) != nil {
			t.Errorf("Principal(%q) found something", id)
		}
	}
}
