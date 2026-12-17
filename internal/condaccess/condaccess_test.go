package condaccess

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

func TestRequiresMFA(t *testing.T) {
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
		if got := RequiresMFA(mfaPolicy(c.mod)); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestApplies(t *testing.T) {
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
	c := New(snap)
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
		if got := c.Applies(tc.p, tc.user); got != tc.want {
			t.Errorf("policy %+v user %s: got %v, want %v", tc.p, tc.user, got, tc.want)
		}
	}
}

func TestGapAndGaps(t *testing.T) {
	gaps := map[string]func(*store.ConditionalAccessPolicy){
		"is report-only":        func(p *store.ConditionalAccessPolicy) { p.State = "enabledForReportingButNotEnforced" },
		"is turned off":         func(p *store.ConditionalAccessPolicy) { p.State = "disabled" },
		"excludes 1 app":        func(p *store.ConditionalAccessPolicy) { p.ExcludeApplications = []string{"x"} },
		"excludes 2 apps":       func(p *store.ConditionalAccessPolicy) { p.ExcludeApplications = []string{"x", "y"} },
		"covers only some apps": func(p *store.ConditionalAccessPolicy) { p.IncludeApplications = []string{"x"} },
		"has other conditions (locations, platforms)": func(p *store.ConditionalAccessPolicy) {
			p.OtherConditions = []string{"platforms", "locations"}
		},
		"can be satisfied without MFA": func(p *store.ConditionalAccessPolicy) { p.BuiltInControls = []string{"mfa", "compliantDevice"} },
		"":                             nil,
	}
	for want, mod := range gaps {
		if got := Gap(mfaPolicy(mod)); got != want {
			t.Errorf("Gap = %q, want %q", got, want)
		}
	}

	snap := &store.Snapshot{ConditionalAccess: []store.ConditionalAccessPolicy{
		mfaPolicy(func(p *store.ConditionalAccessPolicy) {
			p.ID, p.DisplayName, p.ExcludeApplications = "a", "B gap", []string{"x"}
		}),
		mfaPolicy(func(p *store.ConditionalAccessPolicy) { p.ID, p.DisplayName, p.State = "b", "A off", "disabled" }),
		// Never asks for MFA, so it says nothing about MFA.
		mfaPolicy(func(p *store.ConditionalAccessPolicy) {
			p.ID, p.DisplayName, p.BuiltInControls = "c", "Block", []string{"block"}
		}),
		mfaPolicy(func(p *store.ConditionalAccessPolicy) {
			p.ID, p.DisplayName, p.IncludeUsers = "d", "Bob only", []string{"bob"}
		}),
	}}
	idx := New(snap)
	want := []PolicyGap{{"A off", "is turned off"}, {"B gap", "excludes 1 app"}}
	if got := idx.Gaps("ann"); !reflect.DeepEqual(got, want) {
		t.Errorf("Gaps = %v, want %v", got, want)
	}
	if got := idx.Covering("ann"); got != nil {
		t.Errorf("Covering(ann) = %v", got)
	}
	if got := idx.Covering("bob"); !reflect.DeepEqual(got, []string{"Bob only"}) {
		t.Errorf("Covering(bob) = %v", got)
	}
}
