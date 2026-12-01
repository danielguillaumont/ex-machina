package reach

import (
	"fmt"
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/store"
)

// largeTenant has 100,000 devices, 5,000 users in 50 help-desk groups each
// scoped to its own 2,000 devices, 20 Global Administrators, 5 Privileged
// Authentication Administrators, 5 Groups Administrators and 200 apps.
func largeTenant() *store.Snapshot {
	b := newTB(0)
	for i := 0; i < 100_000; i++ {
		id := fmt.Sprintf("d%06d", i)
		b.s.ManagedDevices = append(b.s.ManagedDevices, store.ManagedDevice{ID: id, OwnerType: "company", AzureADDeviceID: "x" + id})
		b.s.EntraDevices = append(b.s.EntraDevices, store.EntraDevice{ID: "o" + id, DeviceID: "x" + id})
	}
	for g := 0; g < 50; g++ {
		gid, scope := fmt.Sprintf("hd%02d", g), fmt.Sprintf("scope%02d", g)
		var members []string
		for u := 0; u < 100; u++ {
			uid := fmt.Sprintf("u%02d%03d", g, u)
			b.user(uid)
			members = append(members, uid)
		}
		b.group(gid, false, members...)
		b.s.Groups = append(b.s.Groups, store.Group{ID: scope})
		for d := g * 2000; d < (g+1)*2000; d++ {
			b.s.GroupMembers = append(b.s.GroupMembers, store.GroupMember{GroupID: scope, MemberID: fmt.Sprintf("od%06d", d), Transitive: true, MemberType: "device"})
		}
		b.s.IntuneRoleDefinitions = append(b.s.IntuneRoleDefinitions, store.IntuneRoleDefinition{ID: "r" + gid, AllowedActions: []string{"Microsoft.Intune_RemoteTasks_Wipe"}})
		b.s.IntuneRoleAssignments = append(b.s.IntuneRoleAssignments, store.IntuneRoleAssignment{ID: "a" + gid, RoleDefinitionID: "r" + gid, Members: []string{gid}, ResourceScopes: []string{scope}})
	}
	for i := 0; i < 20; i++ {
		b.user(fmt.Sprintf("ga%02d", i)).entra(fmt.Sprintf("ga%02d", i), tmplGA, false)
	}
	for i := 0; i < 5; i++ {
		b.user(fmt.Sprintf("paa%d", i)).entra(fmt.Sprintf("paa%d", i), tmplPAA, false)
		b.user(fmt.Sprintf("grp%d", i)).entra(fmt.Sprintf("grp%d", i), tmplGroupsAdmin, false)
	}
	for i := 0; i < 200; i++ {
		perms := []string{"DeviceManagementManagedDevices.Read.All"}
		if i%20 == 0 {
			perms = []string{permWipe}
		}
		b.sp(fmt.Sprintf("sp%03d", i), perms...)
	}
	return b.s
}

func BenchmarkAnalyzeLarge(b *testing.B) {
	snap := largeTenant()
	cat := mustCatalog(b)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Analyze(snap, cat, Options{})
	}
}
