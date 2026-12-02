package foureyes

import (
	"reflect"
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/store"
)

// Role template IDs from catalogs/credential_reset.yaml (Learn,
// permissions-reference).
const (
	tmplHelpdesk  = "729827e3-9c14-49f7-bb1b-9608f156bbb8"
	tmplAuthAdmin = "c4e39bd9-1100-46d3-8c65-fb160da0071f" // gitleaks:allow public role template ID
	tmplPAA       = "7be44c8a-adaf-4e2a-84d6-ab2649e08a13"
)

// builtIn assigns a built-in role with its display name, so target
// classes match Learn's table.
func (b *builder) builtIn(principal, template, name, kind, scope string) *builder {
	def := "def-" + template
	found := false
	for _, d := range b.s.EntraRoleDefinitions {
		found = found || d.ID == def
	}
	if !found {
		b.s.EntraRoleDefinitions = append(b.s.EntraRoleDefinitions, store.EntraRoleDefinition{ID: def, TemplateID: template, DisplayName: name, IsBuiltIn: true})
	}
	b.s.EntraRoleAssignments = append(b.s.EntraRoleAssignments, store.EntraRoleAssignment{ID: principal + template + kind + scope, Kind: kind,
		PrincipalID: principal, RoleDefinitionID: def, DirectoryScopeID: scope})
	return b
}

func takeoverTenant() *builder {
	b := &builder{&store.Snapshot{}}
	// Approvers: plain (no role), helpdesk (Helpdesk Administrator),
	// global-reader (a role not in Learn's table), elig-ua (only eligible
	// for User Administrator), ra (in a role-assignable group), owner-ra
	// (owns a role-assignable group), off (disabled).
	b.users("plain", "helpdesk", "global-reader", "elig-ua", "ra", "owner-ra", "off",
		"hd-actor", "ua-actor", "aa-actor", "paa-actor", "elig-hd", "au-hd", "off-hd").
		group("APPROVERS", false, "plain", "helpdesk", "global-reader", "elig-ua", "ra", "owner-ra", "off").
		group("RA", true, "ra").group("RA2", true).
		builtIn("helpdesk", tmplHelpdesk, "Helpdesk Administrator", store.AssignmentActive, "/").
		builtIn("global-reader", "f2ef992c-3afb-46b9-b7cf-a126ee74c451", "Global Reader", store.AssignmentActive, "/").
		builtIn("elig-ua", tmplUserAdmin, "User Administrator", store.AssignmentEligible, "/").
		builtIn("hd-actor", tmplHelpdesk, "Helpdesk Administrator", store.AssignmentActive, "/").
		builtIn("ua-actor", tmplUserAdmin, "User Administrator", store.AssignmentActive, "/").
		builtIn("aa-actor", tmplAuthAdmin, "Authentication Administrator", store.AssignmentActive, "/").
		builtIn("paa-actor", tmplPAA, "Privileged Authentication Administrator", store.AssignmentActive, "/").
		builtIn("elig-hd", tmplHelpdesk, "Helpdesk Administrator", store.AssignmentEligible, "/").
		builtIn("au-hd", tmplHelpdesk, "Helpdesk Administrator", store.AssignmentActive, "/administrativeUnits/au1").
		builtIn("off-hd", tmplHelpdesk, "Helpdesk Administrator", store.AssignmentActive, "/").
		sp("pw-app", "User-PasswordProfile.ReadWrite.All").
		sp("am-app", "UserAuthenticationMethod.ReadWrite.All").
		sp("off-app", "UserAuthenticationMethod.ReadWrite.All").
		sp("read-app", "User.Read.All")
	for i := range b.s.Users {
		if b.s.Users[i].ID == "off" || b.s.Users[i].ID == "off-hd" {
			b.s.Users[i].AccountEnabled = false
		}
	}
	for i := range b.s.ServicePrincipals {
		b.s.ServicePrincipals[i].AccountEnabled = b.s.ServicePrincipals[i].ID != "off-app"
	}
	b.s.Owners = []store.Owner{{ObjectID: "RA2", OwnerID: "owner-ra", ObjectKind: "group", OwnerType: "user"}}
	b.s.MAAPolicies = []store.MAAPolicy{{ID: "P1", DisplayName: "Wipe", PolicyType: "deviceWipe", ApproverGroupIDs: []string{"APPROVERS"}}}
	return b
}

func TestTakeovers(t *testing.T) {
	r := analyze(takeoverTenant().s, mustCatalog(t))
	got := map[string]Takeover{}
	for _, x := range r.Takeovers {
		got[x.PrincipalID] = x
	}
	tests := []struct {
		actor     string
		approvers []string
		methods   bool
		eligible  bool
		scoped    bool
	}{
		// Helpdesk: no-role users, Helpdesk Administrators, and users only
		// eligible for a role (eligible roles do not protect, V-024).
		{"hd-actor", []string{"elig-ua", "helpdesk", "plain"}, false, false, false},
		// The helpdesk approver can reset the other two, not itself.
		{"helpdesk", []string{"elig-ua", "plain"}, false, false, false},
		{"ua-actor", []string{"elig-ua", "helpdesk", "plain"}, false, false, false},
		// Authentication Administrator cannot reset Helpdesk Administrators.
		{"aa-actor", []string{"elig-ua", "plain"}, true, false, false},
		// Privileged Authentication Administrator: everyone enabled,
		// including roles outside the table and role-assignable groups.
		{"paa-actor", []string{"elig-ua", "global-reader", "helpdesk", "owner-ra", "plain", "ra"}, true, false, false},
		{"elig-hd", []string{"elig-ua", "helpdesk", "plain"}, false, true, false},
		// An approver eligible for User Administrator can take over the
		// others after activation.
		{"elig-ua", []string{"helpdesk", "plain"}, false, true, false},
		{"au-hd", []string{"elig-ua", "helpdesk", "plain"}, false, false, true},
		// App permissions reach every user (V-026).
		{"pw-app", []string{"elig-ua", "global-reader", "helpdesk", "owner-ra", "plain", "ra"}, false, false, false},
		{"am-app", []string{"elig-ua", "global-reader", "helpdesk", "owner-ra", "plain", "ra"}, true, false, false},
	}
	for _, tt := range tests {
		x, ok := got[tt.actor]
		if !ok {
			t.Errorf("%s: no takeover", tt.actor)
			continue
		}
		if !reflect.DeepEqual(x.Approvers, tt.approvers) || x.Methods != tt.methods || x.Eligible != tt.eligible || x.Scoped != tt.scoped {
			t.Errorf("%s: approvers %v methods %v eligible %v scoped %v; want %v %v %v %v", tt.actor,
				x.Approvers, x.Methods, x.Eligible, x.Scoped, tt.approvers, tt.methods, tt.eligible, tt.scoped)
		}
		if x.Group == nil || x.Group.ID != "APPROVERS" {
			t.Errorf("%s: group %+v", tt.actor, x.Group)
		}
	}
	// Disabled actors, apps without a reset permission, and users with no
	// reset role take over nobody.
	for _, none := range []string{"off-hd", "off-app", "read-app", "plain", "global-reader", "ra"} {
		if x, ok := got[none]; ok {
			t.Errorf("%s should take over nobody: %+v", none, x)
		}
	}
	if len(r.Takeovers) != len(tests) {
		t.Errorf("%d takeovers, want %d", len(r.Takeovers), len(tests))
	}
}

// TestTakeoverRoleThroughGroup: a reset role assigned to a role-assignable
// group is held by its members.
// collectorShaped drops the direct membership rows of every group that is
// not an MAA approver group, as the collector does (it stores transitive
// rows for all groups, direct rows only for approver groups).
func collectorShaped(s *store.Snapshot) {
	approver := map[string]bool{}
	for _, p := range s.MAAPolicies {
		for _, g := range p.ApproverGroupIDs {
			approver[g] = true
		}
	}
	kept := s.GroupMembers[:0]
	for _, m := range s.GroupMembers {
		if m.Transitive || approver[m.GroupID] {
			kept = append(kept, m)
		}
	}
	s.GroupMembers = kept
}

// TestTakeoverRoleThroughGroupCollectorShape: a role held through a
// role-assignable group that is not an approver group. Its members are the
// actors and are protected; the group itself is never an actor.
func TestTakeoverRoleThroughGroupCollectorShape(t *testing.T) {
	b := &builder{&store.Snapshot{}}
	b.users("ann", "carl", "pia").
		group("APPROVERS", false, "ann", "carl").
		group("T0", true, "carl").group("HD", true, "pia").group("EMPTY", true).
		builtIn("T0", tmplGA, "Global Administrator", store.AssignmentActive, "/").
		builtIn("HD", tmplHelpdesk, "Helpdesk Administrator", store.AssignmentActive, "/").
		builtIn("EMPTY", tmplHelpdesk, "Helpdesk Administrator", store.AssignmentActive, "/")
	b.s.MAAPolicies = []store.MAAPolicy{{ID: "P1", DisplayName: "Wipe", PolicyType: "deviceWipe", ApproverGroupIDs: []string{"APPROVERS"}}}
	collectorShaped(b.s)
	r := analyze(b.s, mustCatalog(t))
	got := map[string][]string{}
	for _, x := range r.Takeovers {
		got[x.PrincipalID] = x.Approvers
	}
	for _, g := range []string{"T0", "HD", "EMPTY"} {
		if _, ok := got[g]; ok {
			t.Errorf("group %s reported as an actor: %+v", g, r.Takeovers)
		}
	}
	// pia (Helpdesk, through HD) can reset ann (no role) but not carl
	// (Global Administrator through T0, and in a role-assignable group).
	if !reflect.DeepEqual(got["pia"], []string{"ann"}) {
		t.Errorf("pia can reset %v, want [ann]; takeovers %+v", got["pia"], r.Takeovers)
	}
}

func TestTakeoverRoleThroughGroup(t *testing.T) {
	b := &builder{&store.Snapshot{}}
	b.users("approver", "member").group("APPROVERS", false, "approver").group("HD", true, "member").
		builtIn("HD", tmplHelpdesk, "Helpdesk Administrator", store.AssignmentActive, "/")
	b.s.MAAPolicies = []store.MAAPolicy{{ID: "P1", DisplayName: "Wipe", PolicyType: "deviceWipe", ApproverGroupIDs: []string{"APPROVERS"}}}
	r := analyze(b.s, mustCatalog(t))
	if len(r.Takeovers) != 1 || r.Takeovers[0].PrincipalID != "member" || !reflect.DeepEqual(r.Takeovers[0].Approvers, []string{"approver"}) {
		t.Errorf("takeovers = %+v", r.Takeovers)
	}
}
