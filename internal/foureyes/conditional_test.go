package foureyes

import (
	"reflect"
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/store"
)

func mfaPolicy(mod func(*store.ConditionalAccessPolicy)) store.ConditionalAccessPolicy {
	p := store.ConditionalAccessPolicy{ID: "p", DisplayName: "P", State: "enabled", IncludeUsers: []string{"All"},
		IncludeApplications: []string{"All"}, ClientAppTypes: []string{"all"}, Operator: "OR", BuiltInControls: []string{"mfa"}}
	if mod != nil {
		mod(&p)
	}
	return p
}

func TestCARequiresMFA(t *testing.T) {
	cases := []struct {
		name string
		mod  func(*store.ConditionalAccessPolicy)
		want bool
	}{
		{"mfa", nil, true},
		{"no client app types set", func(p *store.ConditionalAccessPolicy) { p.ClientAppTypes = nil }, true},
		{"authentication strength", func(p *store.ConditionalAccessPolicy) {
			p.BuiltInControls, p.AuthStrength = nil, "Phishing-resistant MFA"
		}, true},
		{"AND with a compliant device", func(p *store.ConditionalAccessPolicy) {
			p.Operator, p.BuiltInControls = "AND", []string{"mfa", "compliantDevice"}
		}, true},
		{"OR with a compliant device", func(p *store.ConditionalAccessPolicy) { p.BuiltInControls = []string{"mfa", "compliantDevice"} }, false},
		{"report-only", func(p *store.ConditionalAccessPolicy) { p.State = "enabledForReportingButNotEnforced" }, false},
		{"disabled", func(p *store.ConditionalAccessPolicy) { p.State = "disabled" }, false},
		{"one app", func(p *store.ConditionalAccessPolicy) {
			p.IncludeApplications = []string{"00000003-0000-0000-c000-000000000000"}
		}, false},
		{"app excluded", func(p *store.ConditionalAccessPolicy) { p.ExcludeApplications = []string{"x"} }, false},
		{"user action", func(p *store.ConditionalAccessPolicy) {
			p.IncludeUserActions = []string{"urn:user:registersecurityinfo"}
		}, false},
		{"browser only", func(p *store.ConditionalAccessPolicy) { p.ClientAppTypes = []string{"browser"} }, false},
		{"location condition", func(p *store.ConditionalAccessPolicy) { p.OtherConditions = []string{"locations"} }, false},
		{"block", func(p *store.ConditionalAccessPolicy) { p.BuiltInControls = []string{"block"} }, false},
		{"no grant", func(p *store.ConditionalAccessPolicy) { p.Operator, p.BuiltInControls = "", nil }, false},
	}
	for _, c := range cases {
		if got := caRequiresMFA(mfaPolicy(c.mod)); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestCAApplies(t *testing.T) {
	const roleTmpl = "role-template"
	snap := &store.Snapshot{
		Groups: []store.Group{{ID: "g"}, {ID: "rg", IsAssignableToRole: true}},
		GroupMembers: []store.GroupMember{
			{GroupID: "g", MemberID: "ann", Transitive: true},
			{GroupID: "rg", MemberID: "gus", Transitive: true},
		},
		EntraRoleDefinitions: []store.EntraRoleDefinition{{ID: "def", TemplateID: roleTmpl}},
		EntraRoleAssignments: []store.EntraRoleAssignment{
			{ID: "1", Kind: store.AssignmentActive, PrincipalID: "rob", RoleDefinitionID: "def", DirectoryScopeID: "/"},
			{ID: "2", Kind: store.AssignmentEligible, PrincipalID: "eli", RoleDefinitionID: "def", DirectoryScopeID: "/"},
			{ID: "3", Kind: store.AssignmentActive, PrincipalID: "aud", RoleDefinitionID: "def", DirectoryScopeID: "/administrativeUnits/x"},
			{ID: "4", Kind: store.AssignmentActive, PrincipalID: "rg", RoleDefinitionID: "def", DirectoryScopeID: "/"},
		},
	}
	byGroup := mfaPolicy(func(p *store.ConditionalAccessPolicy) { p.IncludeUsers, p.IncludeGroups = nil, []string{"g"} })
	byRole := mfaPolicy(func(p *store.ConditionalAccessPolicy) { p.IncludeUsers, p.IncludeRoles = nil, []string{roleTmpl} })
	allButRole := mfaPolicy(func(p *store.ConditionalAccessPolicy) { p.ExcludeRoles = []string{roleTmpl} })
	allButAnn := mfaPolicy(func(p *store.ConditionalAccessPolicy) { p.ExcludeUsers = []string{"ann"} })
	allButG := mfaPolicy(func(p *store.ConditionalAccessPolicy) { p.ExcludeGroups = []string{"g"} })
	c := newCAIndex(snap)
	cases := []struct {
		p    store.ConditionalAccessPolicy
		user string
		want bool
	}{
		{byGroup, "ann", true},
		{byGroup, "rob", false},
		{byRole, "rob", true},
		// Only an active, tenant-wide, direct assignment brings a user into
		// includeRoles (V-029).
		{byRole, "eli", false},
		{byRole, "aud", false},
		{byRole, "gus", false},
		// Any form of the role takes a user out through excludeRoles.
		{allButRole, "rob", false},
		{allButRole, "eli", false},
		{allButRole, "aud", false},
		{allButRole, "gus", false},
		{allButRole, "ann", true},
		{allButAnn, "ann", false},
		{allButAnn, "rob", true},
		{allButG, "ann", false},
	}
	for _, tc := range cases {
		if got := c.applies(tc.p, tc.user); got != tc.want {
			t.Errorf("policy %+v user %s: got %v, want %v", tc.p, tc.user, got, tc.want)
		}
	}
}

func TestConditionalAccessFillsTakeovers(t *testing.T) {
	snap := &store.Snapshot{
		ConditionalAccess: []store.ConditionalAccessPolicy{
			mfaPolicy(func(p *store.ConditionalAccessPolicy) { p.DisplayName, p.IncludeUsers = "B", []string{"ann", "bob"} }),
			mfaPolicy(func(p *store.ConditionalAccessPolicy) {
				p.ID, p.DisplayName, p.IncludeUsers = "q", "A", []string{"ann"}
			}),
			mfaPolicy(func(p *store.ConditionalAccessPolicy) { p.ID, p.DisplayName, p.State = "r", "Off", "disabled" }),
		},
		AuthMethods: []store.AuthMethods{{UserID: "ann", IsMfaRegistered: true}, {UserID: "bob"}},
	}
	r := &Result{Takeovers: []Takeover{{Approvers: []string{"ann", "bob", "cid"}}}}
	r.conditionalAccess(snap)
	x := r.Takeovers[0]
	if !r.ConditionalAccessCollected {
		t.Error("not collected")
	}
	if want := []string{"ann", "bob"}; !reflect.DeepEqual(x.MFACovered, want) {
		t.Errorf("covered = %v, want %v", x.MFACovered, want)
	}
	if want := []string{"ann"}; !reflect.DeepEqual(x.MFARegistered, want) {
		t.Errorf("registered = %v, want %v", x.MFARegistered, want)
	}
	if want := []string{"A", "B"}; !reflect.DeepEqual(x.MFAPolicies, want) {
		t.Errorf("policies = %v, want %v", x.MFAPolicies, want)
	}

	empty := &Result{Takeovers: []Takeover{{Approvers: []string{"ann"}}}}
	empty.conditionalAccess(&store.Snapshot{})
	if empty.ConditionalAccessCollected || empty.Takeovers[0].MFACovered != nil {
		t.Errorf("no policies read, got %+v", empty)
	}
}
