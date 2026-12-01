package foureyes

import (
	"reflect"
	"strings"
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/store"
)

// Built-in role template IDs (catalogs/entra_roles.yaml).
const (
	tmplGA          = "62e90394-69f5-4237-9190-012177145e10"
	tmplUserAdmin   = "fe930be7-5e62-47db-91af-98c3a49a38b1"
	tmplGroupsAdmin = "fdd7a751-b60b-444a-984c-02652fe8fa1c"
	tmplIntuneAdmin = "3a2c62db-5318-420d-8d74-23affee5d9d5"
)

type builder struct{ s *store.Snapshot }

func (b *builder) users(ids ...string) *builder {
	for _, id := range ids {
		b.s.Users = append(b.s.Users, store.User{ID: id, UserPrincipalName: id + "@t.test", AccountEnabled: true})
	}
	return b
}

func (b *builder) role(principal, template string, eligible bool) *builder {
	kind := store.AssignmentActive
	if eligible {
		kind = store.AssignmentEligible
	}
	def := "def-" + template
	found := false
	for _, d := range b.s.EntraRoleDefinitions {
		found = found || d.ID == def
	}
	if !found {
		b.s.EntraRoleDefinitions = append(b.s.EntraRoleDefinitions, store.EntraRoleDefinition{ID: def, TemplateID: template, DisplayName: template})
	}
	b.s.EntraRoleAssignments = append(b.s.EntraRoleAssignments, store.EntraRoleAssignment{ID: principal + template, Kind: kind,
		PrincipalID: principal, RoleDefinitionID: def, DirectoryScopeID: "/"})
	return b
}

func (b *builder) sp(id string, perms ...string) *builder {
	b.s.ServicePrincipals = append(b.s.ServicePrincipals, store.ServicePrincipal{ID: id, AppID: "app-" + id, DisplayName: id, ServicePrincipalType: "Application"})
	for _, p := range perms {
		b.s.AppRoleAssignments = append(b.s.AppRoleAssignments, store.AppRoleAssignment{ID: id + p, PrincipalID: id, ResourceID: "graph", PermissionName: p})
	}
	return b
}

func (b *builder) group(id string, roleAssignable bool, members ...string) *builder {
	b.s.Groups = append(b.s.Groups, store.Group{ID: id, DisplayName: id, SecurityEnabled: true, IsAssignableToRole: roleAssignable})
	for _, m := range members {
		b.s.GroupMembers = append(b.s.GroupMembers, store.GroupMember{GroupID: id, MemberID: m, MemberType: "user"},
			store.GroupMember{GroupID: id, MemberID: m, MemberType: "user", Transitive: true})
	}
	return b
}

func adderIDs(as []Adder) []string {
	var out []string
	for _, a := range as {
		out = append(out, a.PrincipalID)
	}
	return out
}

func forgeryTenant() *builder {
	b := &builder{&store.Snapshot{}}
	b.users("approver", "outsider-owner", "ga", "ua", "groups-elig", "intune-elig", "ra-approver").
		group("G1", false, "approver").group("G2", true, "ra-approver").
		role("ga", tmplGA, false).role("ua", tmplUserAdmin, false).
		role("groups-elig", tmplGroupsAdmin, true).role("intune-elig", tmplIntuneAdmin, true).
		// An owner who is only eligible for create_user is not a forger.
		role("outsider-owner", tmplUserAdmin, true).
		sp("adder-app", "GroupMember.ReadWrite.All").
		sp("forger-app", "GroupMember.ReadWrite.All", "User.ReadWrite.All").
		sp("owner-app")
	b.s.Owners = []store.Owner{
		{ObjectID: "G1", OwnerID: "outsider-owner", ObjectKind: "group", OwnerType: "user"},
		{ObjectID: "G1", OwnerID: "approver", ObjectKind: "group", OwnerType: "user"},
		// A service principal owner does not add members as itself (Reach rule).
		{ObjectID: "G1", OwnerID: "owner-app", ObjectKind: "group", OwnerType: "servicePrincipal"},
	}
	b.s.MAAPolicies = []store.MAAPolicy{
		{ID: "P1", DisplayName: "Wipe", PolicyType: "deviceWipe", ApproverGroupIDs: []string{"G1"}},
		{ID: "P2", DisplayName: "Apps", PolicyType: "app", ApproverGroupIDs: []string{"G2"}},
		{ID: "P3", DisplayName: "Scripts", PolicyType: "script", ApproverGroupIDs: []string{"gone", "G1"}},
	}
	return b
}

func TestApproverGroupsAndAdders(t *testing.T) {
	r := analyze(forgeryTenant().s, mustCatalog(t))
	var names []string
	for _, g := range r.Groups {
		names = append(names, g.Name)
	}
	if want := []string{"G1", "G2", "gone"}; !reflect.DeepEqual(names, want) {
		t.Fatalf("groups %v, want %v", names, want)
	}
	g1, g2, gone := r.Groups[0], r.Groups[1], r.Groups[2]
	var pols []string
	for _, p := range g1.Policies {
		pols = append(pols, p.ID)
	}
	if want := []string{"P3", "P1"}; !reflect.DeepEqual(pols, want) { // policy order is by name
		t.Errorf("G1 approves %v, want %v", pols, want)
	}
	if len(g1.Approvers) != 1 || g1.Approvers[0].ID != "approver" {
		t.Errorf("G1 approvers %+v", g1.Approvers)
	}
	// Owners first, then active member-power holders by ID. Eligible roles
	// and the service principal owner are not adders.
	if want := []string{"approver", "outsider-owner", "adder-app", "forger-app", "ga", "ua"}; !reflect.DeepEqual(adderIDs(g1.Adders), want) {
		t.Errorf("G1 adders %v, want %v", adderIDs(g1.Adders), want)
	}
	if !g1.Adders[0].Member || g1.Adders[1].Member || g1.Adders[0].Via() != "group owner" {
		t.Errorf("member flags or via wrong: %+v", g1.Adders[:2])
	}
	// Role-assignable: only add_role_assignable_group_member (Global Administrator).
	if want := []string{"ga"}; !reflect.DeepEqual(adderIDs(g2.Adders), want) {
		t.Errorf("G2 adders %v, want %v", adderIDs(g2.Adders), want)
	}
	if want := []string{"groups-elig", "intune-elig", "outsider-owner"}; !reflect.DeepEqual(adderIDs(g1.Eligible), want) {
		t.Errorf("G1 eligible %v, want %v", adderIDs(g1.Eligible), want)
	}
	if len(g2.Eligible) != 0 || gone.Found || len(gone.Adders) != 0 {
		t.Errorf("G2 eligible %v; gone found %v adders %v", g2.Eligible, gone.Found, gone.Adders)
	}
	if !strings.Contains(strings.Join(r.Warnings, "\n"), "approver group gone, which was not collected") {
		t.Errorf("no warning for the missing group: %v", r.Warnings)
	}
}

func TestForgersAndEligibleRoles(t *testing.T) {
	r := analyze(forgeryTenant().s, mustCatalog(t))
	var got []string
	for _, f := range r.Forgers {
		got = append(got, f.PrincipalID+"/"+f.Group.ID)
	}
	// create_user: Global Administrator, User Administrator, User.ReadWrite.All.
	if want := []string{"forger-app/G1", "ga/G1", "ua/G1", "ga/G2"}; !reflect.DeepEqual(got, want) {
		t.Errorf("forgers %v, want %v", got, want)
	}
	p1, p2 := r.Policy("P1"), r.Policy("P2")
	if _, ok := r.CanForge("ua", p1); !ok {
		t.Error("ua should forge P1 through G1")
	}
	if _, ok := r.CanForge("ua", p2); ok {
		t.Error("ua cannot add to the role-assignable G2")
	}
	if r.Policy("nope") != nil {
		t.Error("unknown policy found")
	}
	var roles []string
	for _, e := range r.EligibleRoles {
		roles = append(roles, e.PrincipalID)
		if e.PrincipalID == "intune-elig" && (!e.ManageMAA || len(e.Groups) != 1) {
			t.Errorf("Intune Administrator eligible: %+v", e)
		}
		if e.PrincipalID == "groups-elig" && (e.ManageMAA || len(e.Groups) != 1 || e.Groups[0].ID != "G1") {
			t.Errorf("Groups Administrator eligible: %+v", e)
		}
	}
	if want := []string{"groups-elig", "intune-elig", "outsider-owner"}; !reflect.DeepEqual(roles, want) {
		t.Errorf("eligible roles %v, want %v", roles, want)
	}
}

func TestNoPoliciesNoForgery(t *testing.T) {
	b := forgeryTenant()
	b.s.MAAPolicies = nil
	r := analyze(b.s, mustCatalog(t))
	if len(r.Groups)+len(r.Forgers)+len(r.EligibleRoles) != 0 {
		t.Errorf("forgery ran without policies: %d groups, %d forgers, %d eligible", len(r.Groups), len(r.Forgers), len(r.EligibleRoles))
	}
}
