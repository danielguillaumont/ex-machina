package reach

import (
	"fmt"
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/model"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

const (
	tmplIntuneAdmin = "3a2c62db-5318-420d-8d74-23affee5d9d5"
	permPrivOps     = "DeviceManagementManagedDevices.PrivilegedOperations.All"
)

// TestExcludedAppWithEntraRoleIsUnprotected: an app excluded from the wipe
// policy keeps its bypass when it also holds an Entra role that the policy
// covers. It calls with the app permission, so no direct path is protected.
func TestExcludedAppWithEntraRoleIsUnprotected(t *testing.T) {
	b := newTB(4).entra("robot", tmplIntuneAdmin, false)
	b.s.ServicePrincipals = []store.ServicePrincipal{{ID: "robot", AppID: "app-robot", DisplayName: "Robot", AccountEnabled: true}}
	b.s.AppRoleAssignments = []store.AppRoleAssignment{{ID: "a", PrincipalID: "robot", ResourceID: "graph", PermissionName: permPrivOps}}
	b.s.MAAPolicies = []store.MAAPolicy{{ID: "p-wipe", PolicyType: "deviceWipe"}}
	b.s.MAAExclusions = []store.MAAExclusion{{PolicyID: "p-wipe", AppID: "app-robot"}}
	robot := Analyze(b.s, mustCatalog(t), Options{}).Principal("robot")
	for _, p := range robot.Paths[model.CapWipe] {
		if p.Escalation {
			continue
		}
		if len(p.ProtectedBy) != 0 {
			t.Errorf("direct wipe path %v protectedBy = %v, want none", stepKinds(p), p.ProtectedBy)
		}
		if k := stepKinds(p); len(k) != 1 || k[0] != model.EdgeHasAppPermission {
			t.Errorf("direct wipe path steps %v, want the excluded app permission", k)
		}
	}
}

// TestStandingPathReportsOnlyStandingDevices: standing wipe over 1 device
// and an eligible role over all 4. The standing path reaches 1 device; a
// second path, which needs PIM activation, reaches 4.
func TestStandingPathReportsOnlyStandingDevices(t *testing.T) {
	b := newTB(4).user("jay").entra("jay", tmplIntuneAdmin, true)
	for i, d := range b.s.ManagedDevices {
		b.s.ManagedDevices[i].AzureADDeviceID = "x" + d.ID
		b.s.EntraDevices = append(b.s.EntraDevices, store.EntraDevice{ID: "o" + d.ID, DeviceID: "x" + d.ID})
	}
	b.group("ops", false, "jay")
	b.s.Groups = append(b.s.Groups, store.Group{ID: "scope"})
	b.s.GroupMembers = append(b.s.GroupMembers, store.GroupMember{GroupID: "scope", MemberID: "od000", Transitive: true, MemberType: "device"})
	b.s.IntuneRoleDefinitions = append(b.s.IntuneRoleDefinitions, store.IntuneRoleDefinition{ID: "r", AllowedActions: []string{"Microsoft.Intune_RemoteTasks_Wipe"}})
	b.s.IntuneRoleAssignments = append(b.s.IntuneRoleAssignments, store.IntuneRoleAssignment{ID: "a", RoleDefinitionID: "r", Members: []string{"ops"}, ResourceScopes: []string{"scope"}})

	jay := Analyze(b.s, mustCatalog(t), Options{}).Principal("jay")
	var got []string
	for _, p := range jay.Paths[model.CapWipe] {
		if !p.Escalation {
			got = append(got, fmt.Sprintf("devices=%d standing=%v pim=%v", p.DeviceCount, p.Standing, p.RequiresPIMActivation))
		}
	}
	want := []string{"devices=1 standing=true pim=false", "devices=4 standing=false pim=true"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("direct wipe paths = %v, want %v", got, want)
	}
}

// TestSelfGrantedPermissionKeepsExclusion: an app excluded from the wipe
// policy that can grant itself app permissions gets no protection credit on
// the path through that grant.
func TestSelfGrantedPermissionKeepsExclusion(t *testing.T) {
	b := newTB(4)
	b.s.ServicePrincipals = []store.ServicePrincipal{{ID: "granter", AppID: "app-granter", DisplayName: "Granter", AccountEnabled: true}}
	b.s.AppRoleAssignments = []store.AppRoleAssignment{{ID: "a", PrincipalID: "granter", ResourceID: "graph", PermissionName: "AppRoleAssignment.ReadWrite.All"}}
	b.s.MAAPolicies = []store.MAAPolicy{{ID: "p-wipe", PolicyType: "deviceWipe"}}
	b.s.MAAExclusions = []store.MAAExclusion{{PolicyID: "p-wipe", AppID: "app-granter"}}
	g := Analyze(b.s, mustCatalog(t), Options{}).Principal("granter")
	found := false
	for _, p := range g.Paths[model.CapWipe] {
		last := p.Steps[len(p.Steps)-1]
		if last.To != GrantAppPermissionID && last.From != GrantAppPermissionID {
			continue
		}
		found = true
		if len(p.ProtectedBy) != 0 {
			t.Errorf("self-granted wipe path %v protectedBy = %v, want none", stepKinds(p), p.ProtectedBy)
		}
	}
	if !found {
		t.Fatalf("no wipe path through the app-permission grant: %+v", g.Paths[model.CapWipe])
	}
}
