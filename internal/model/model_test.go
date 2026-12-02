package model

import (
	"slices"
	"strings"
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/store"
)

func TestCapabilities(t *testing.T) {
	for _, c := range Capabilities {
		if !c.Valid() || c.EdgeKind() == "" {
			t.Errorf("%s has no edge kind", c)
		}
	}
	if Capability("launch").Valid() {
		t.Error("unknown capability reported valid")
	}
	destroying := 0
	for _, c := range Capabilities {
		if c.DeviceDestroying() {
			destroying++
		}
	}
	if destroying != 3 {
		t.Errorf("wipe, retire and delete should be the device-destroying capabilities; got %d", destroying)
	}
}

func TestPrincipalKinds(t *testing.T) {
	for _, k := range []NodeKind{KindUser, KindServicePrincipal, KindManagedIdentity, KindAgentIdentity} {
		if !k.IsPrincipal() {
			t.Errorf("%s should be a principal", k)
		}
	}
	for _, k := range []NodeKind{KindGroup, KindApplication, KindEntraRole, KindIntuneRole, KindDeviceSet, KindTenant, KindMAAPolicy} {
		if k.IsPrincipal() {
			t.Errorf("%s should not be a principal", k)
		}
	}
}

func TestGraphBasics(t *testing.T) {
	g := New()
	g.AddNode(&Node{ID: "u", Kinds: []NodeKind{KindUser}})
	g.AddNode(&Node{ID: "g", Kinds: []NodeKind{KindGroup}})
	merged := g.AddNode(&Node{ID: "g", Kinds: []NodeKind{KindApproverGroup}})
	if !merged.Is(KindGroup) || !merged.Is(KindApproverGroup) || merged.Kind() != KindGroup {
		t.Errorf("kinds not merged: %v", merged.Kinds)
	}

	e1, err := g.AddEdge(&Edge{Kind: EdgeMemberOf, From: "u", To: "g"})
	if err != nil {
		t.Fatal(err)
	}
	e2, _ := g.AddEdge(&Edge{Kind: EdgeMemberOf, From: "u", To: "g"})
	if e1 != e2 || len(g.Edges()) != 1 {
		t.Error("duplicate edge not collapsed")
	}
	// Same ends, different assignment: a separate edge.
	if _, err := g.AddEdge(&Edge{Kind: EdgeMemberOf, From: "u", To: "g", Props: EdgeProps{AssignmentID: "a2"}}); err != nil {
		t.Fatal(err)
	}
	if len(g.Out("u", EdgeMemberOf)) != 2 || len(g.In("g")) != 2 || len(g.Out("u", EdgeOwnerOf)) != 0 {
		t.Error("adjacency wrong")
	}
	if _, err := g.AddEdge(&Edge{Kind: EdgeOwnerOf, From: "u", To: "missing"}); err == nil {
		t.Error("edge to a missing node accepted")
	}
	if g.Label("missing", KindAgentIdentity) {
		t.Error("labeled a missing node")
	}
	if got := g.Principals(); len(got) != 1 || got[0].ID != "u" {
		t.Errorf("principals = %v", got)
	}
}

func TestNodeIDsHaveNoColons(t *testing.T) {
	for _, id := range []string{EntraRoleID("x"), IntuneRoleID("x"), ScopeTagID("0"), MAAPolicyID("x"), TenantID("t")} {
		if strings.Contains(id, ":") {
			t.Errorf("node ID %q contains a colon; OpenGraph rejects it", id)
		}
	}
}

func buildSample() *Result {
	snap := &store.Snapshot{
		Users: []store.User{
			{ID: "u-nathan", UserPrincipalName: "nathan@bluebook.test", AccountEnabled: true},
			{ID: "u-jay", UserPrincipalName: "jay@bluebook.test", AccountEnabled: true},
			{ID: "u-agentuser", UserPrincipalName: "agent@bluebook.test", ODataType: ODataAgentUser},
		},
		Groups: []store.Group{
			{ID: "g-helpdesk", DisplayName: "Helpdesk-L2", SecurityEnabled: true},
			{ID: "g-approvers", DisplayName: "MAA-Approvers", SecurityEnabled: true},
			{ID: "g-devices", DisplayName: "Devices-EU", SecurityEnabled: true},
		},
		GroupMembers: []store.GroupMember{
			{GroupID: "g-helpdesk", MemberID: "u-jay", Transitive: true, MemberType: "user"},
			{GroupID: "g-helpdesk", MemberID: "u-jay", Transitive: false, MemberType: "user"},
			{GroupID: "g-devices", MemberID: "dev-1", Transitive: true, MemberType: "device"},
			{GroupID: "g-helpdesk", MemberID: "u-ghost", Transitive: true, MemberType: "user"},
		},
		ServicePrincipals: []store.ServicePrincipal{
			{ID: "sp-graph", AppID: "graph-app", DisplayName: "Microsoft Graph", ServicePrincipalType: "Application"},
			{ID: "sp-autopatch", AppID: "autopatch-app", DisplayName: "BlueBook Autopatch", ServicePrincipalType: "Application"},
			{ID: "sp-mi", DisplayName: "mi-runbook", ServicePrincipalType: SPTypeManagedIdentity},
			{ID: "sp-agent", DisplayName: "Agent One", ServicePrincipalType: SPTypeServiceIdentity, ODataType: ODataAgentIdentity},
			{ID: "sp-declared", DisplayName: "MCP Bot", ServicePrincipalType: "Application"},
		},
		Applications: []store.Application{{ID: "app-autopatch", AppID: "autopatch-app", DisplayName: "BlueBook Autopatch"}},
		Owners: []store.Owner{
			{ObjectID: "app-autopatch", OwnerID: "u-jay", ObjectKind: "application", OwnerType: "user"},
		},
		AppRoleAssignments: []store.AppRoleAssignment{
			{ID: "ara1", PrincipalID: "sp-autopatch", PrincipalType: "ServicePrincipal", ResourceID: "sp-graph", AppRoleID: "r1", PermissionName: "DeviceManagementManagedDevices.PrivilegedOperations.All"},
			{ID: "ara2", PrincipalID: "sp-mi", PrincipalType: "ServicePrincipal", ResourceID: "sp-graph", AppRoleID: "r-unknown"},
		},
		EntraRoleDefinitions: []store.EntraRoleDefinition{{ID: "rd-ga", TemplateID: "tpl-ga", DisplayName: "Global Administrator", IsBuiltIn: true}},
		EntraRoleAssignments: []store.EntraRoleAssignment{
			{ID: "era1", Kind: store.AssignmentActive, PrincipalID: "u-nathan", RoleDefinitionID: "rd-ga", DirectoryScopeID: "/", AssignmentType: "Assigned"},
			{ID: "era2", Kind: store.AssignmentEligible, PrincipalID: "u-jay", RoleDefinitionID: "rd-ga", DirectoryScopeID: "/"},
		},
		IntuneRoleDefinitions: []store.IntuneRoleDefinition{{ID: "ird1", DisplayName: "BlueBook Helpdesk L2"}},
		IntuneRoleAssignments: []store.IntuneRoleAssignment{
			{ID: "ira1", RoleDefinitionID: "ird1", Members: []string{"g-helpdesk"}, ResourceScopes: []string{"g-devices"}, ScopeTagIDs: []string{"1"}},
		},
		ScopeTags:         []store.ScopeTag{{ID: "1", DisplayName: "EU"}},
		MAAPolicies:       []store.MAAPolicy{{ID: "p1", DisplayName: "Wipe needs two", PolicyType: "deviceWipe", ApproverGroupIDs: []string{"g-approvers", "g-gone"}}},
		AgentDeclarations: []store.AgentDeclaration{{PrincipalID: "sp-declared", Source: "agents.yaml"}, {PrincipalID: "sp-missing", Source: "agents.yaml"}},
	}
	return Build(snap, "tenant-1")
}

func TestBuildNodes(t *testing.T) {
	r := buildSample()
	g := r.Graph
	tests := []struct {
		id      string
		primary NodeKind
		also    NodeKind
	}{
		{"u-nathan", KindUser, ""},
		{"u-agentuser", KindUser, KindAgentIdentity},
		{"sp-autopatch", KindServicePrincipal, ""},
		{"sp-mi", KindManagedIdentity, ""},
		{"sp-agent", KindAgentIdentity, ""},
		{"sp-declared", KindServicePrincipal, KindAgentIdentity},
		{"g-approvers", KindGroup, KindApproverGroup},
		{"app-autopatch", KindApplication, ""},
		{EntraRoleID("rd-ga"), KindEntraRole, ""},
		{IntuneRoleID("ird1"), KindIntuneRole, ""},
		{ScopeTagID("1"), KindScopeTag, ""},
		{MAAPolicyID("p1"), KindMAAPolicy, ""},
		{TenantID("tenant-1"), KindTenant, ""},
	}
	for _, tt := range tests {
		n := g.Node(tt.id)
		if n == nil {
			t.Errorf("node %s missing", tt.id)
			continue
		}
		if n.Kind() != tt.primary {
			t.Errorf("%s primary kind = %s, want %s", tt.id, n.Kind(), tt.primary)
		}
		if tt.also != "" && !n.Is(tt.also) {
			t.Errorf("%s should also be %s", tt.id, tt.also)
		}
	}
	if g.Node("sp-agent").Props.AgentSource != AgentSourceDocumented || g.Node("sp-declared").Props.AgentSource != AgentSourceDeclared {
		t.Error("agent source labels wrong")
	}
	if g.Node("dev-1") != nil {
		t.Error("devices must not become nodes")
	}
}

func TestBuildEdges(t *testing.T) {
	g := buildSample().Graph
	mem := g.Out("u-jay", EdgeMemberOf)
	if len(mem) != 1 || mem[0].To != "g-helpdesk" || !mem[0].Props.Direct {
		t.Errorf("MemberOf = %+v (want one direct edge)", mem)
	}
	if own := g.Out("u-jay", EdgeOwnerOf); len(own) != 1 || own[0].To != "app-autopatch" {
		t.Errorf("OwnerOf = %+v", own)
	}
	ga := g.Out("u-nathan", EdgeHasEntraRole)
	if len(ga) != 1 || ga[0].Props.DirectoryScope != "/" || ga[0].Props.AssignmentType != "Assigned" {
		t.Errorf("HasEntraRole = %+v", ga)
	}
	if el := g.Out("u-jay", EdgeEligibleForEntraRole); len(el) != 1 {
		t.Errorf("EligibleForEntraRole = %+v", el)
	}
	ir := g.Out("g-helpdesk", EdgeHasIntuneRole)
	if len(ir) != 1 || ir[0].Props.ScopeType != "resourceScope" || !slices.Equal(ir[0].Props.ScopeGroups, []string{"g-devices"}) || !slices.Equal(ir[0].Props.ScopeTags, []string{"1"}) {
		t.Errorf("HasIntuneRole = %+v", ir)
	}
	perm := g.Out("sp-autopatch", EdgeHasAppPermission)
	if len(perm) != 1 || perm[0].Props.Permission != "DeviceManagementManagedDevices.PrivilegedOperations.All" || perm[0].To != "sp-graph" {
		t.Errorf("HasAppPermission = %+v", perm)
	}
	if un := g.Out("sp-mi", EdgeHasAppPermission); len(un) != 1 || !strings.HasPrefix(un[0].Props.Permission, "appRole:") {
		t.Errorf("unresolved permission should stay visible: %+v", un)
	}
}

func TestBuildWarnsAboutDanglingReferences(t *testing.T) {
	r := buildSample()
	want := []string{"u-ghost", "g-gone", "sp-missing"}
	for _, w := range want {
		found := false
		for _, msg := range r.Warnings {
			if strings.Contains(msg, w) {
				found = true
			}
		}
		if !found {
			t.Errorf("no warning mentions %s: %v", w, r.Warnings)
		}
	}
	if !slices.IsSorted(r.Warnings) {
		t.Error("warnings should be sorted for deterministic output")
	}
}

func TestIsTenantWide(t *testing.T) {
	if !IsTenantWide("/") || !IsTenantWide("") || IsTenantWide("/administrativeUnits/1") {
		t.Error("IsTenantWide wrong")
	}
}

func TestAgentSources(t *testing.T) {
	snap := &store.Snapshot{
		Users: []store.User{{ID: "u-agent", ODataType: ODataAgentUser}, {ID: "u-human"}, {ID: "u-declared"}},
		ServicePrincipals: []store.ServicePrincipal{
			{ID: "sp-odata", ODataType: ODataAgentIdentity},
			{ID: "sp-type", ServicePrincipalType: SPTypeServiceIdentity},
			{ID: "sp-both", ServicePrincipalType: SPTypeServiceIdentity},
			{ID: "sp-copilot", DisplayName: "Copilot MCP Agent", ServicePrincipalType: "Application"},
		},
		AgentDeclarations: []store.AgentDeclaration{{PrincipalID: "u-declared"}, {PrincipalID: "sp-both"}},
	}
	want := map[string]string{
		"u-agent": AgentSourceDocumented, "u-declared": AgentSourceDeclared,
		"sp-odata": AgentSourceDocumented, "sp-type": AgentSourceDocumented,
		// A documented marker wins over a declaration.
		"sp-both": AgentSourceDocumented,
		// Names never make an agent.
	}
	got := AgentSources(snap)
	if len(got) != len(want) {
		t.Errorf("got %v, want %v", got, want)
	}
	for id, src := range want {
		if got[id] != src {
			t.Errorf("%s: %q, want %q", id, got[id], src)
		}
	}
}
