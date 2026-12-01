package findings

import (
	"strings"
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/foureyes"
	"github.com/danielguillaumont/ex-machina/internal/reach"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

const privOps = "DeviceManagementManagedDevices.PrivilegedOperations.All"

func fourEyes(t *testing.T, snap *store.Snapshot) []Finding {
	t.Helper()
	cat := mustCatalog(t)
	return FourEyes(snap, reach.Analyze(snap, cat, reach.Options{}), foureyes.Analyze(snap, reach.Analyze(snap, cat, reach.Options{}), cat), cat, Options{Threshold: 10})
}

func devices(n int) []store.ManagedDevice {
	var out []store.ManagedDevice
	for i := 0; i < n; i++ {
		out = append(out, store.ManagedDevice{ID: string(rune('a'+i)) + "-dev", OwnerType: "company"})
	}
	return out
}

func TestCoverageFindings(t *testing.T) {
	snap := &store.Snapshot{
		ManagedDevices:     devices(4),
		ServicePrincipals:  []store.ServicePrincipal{{ID: "sp1", AppID: "a1", DisplayName: "Bot One"}, {ID: "sp2", AppID: "a2", DisplayName: "Bot Two"}},
		AppRoleAssignments: []store.AppRoleAssignment{{ID: "x", PrincipalID: "sp1", ResourceID: "graph", PermissionName: privOps}},
		MAAPolicies:        []store.MAAPolicy{{ID: "p1", DisplayName: "Wipe", PolicyType: "deviceWipe"}},
	}
	fs := fourEyes(t, snap)
	var got []string
	for _, f := range fs {
		got = append(got, f.ID+"/"+f.Capability)
	}
	want := "EXM-F-001/retire EXM-F-001/delete EXM-F-002/run_script EXM-F-003/deploy_app EXM-F-004/change_rbac"
	if strings.Join(got, " ") != want {
		t.Errorf("got %v, want %s", got, want)
	}
	// Bot One holds retire over every device through PrivilegedOperations.All.
	if f := find(fs, FourEyesNoDeviceActions, "", "retire"); f == nil || !strings.Contains(f.Detail, "1 principal can retire") || f.Severity != "high" {
		t.Errorf("retire finding: %+v", f)
	}
	if f := find(fs, FourEyesNoDeviceActions, "", "delete"); f == nil || !strings.Contains(f.Detail, "0 principals can delete") {
		t.Errorf("delete finding: %+v", f)
	}
}

func TestNoPolicyRaisesF005(t *testing.T) {
	fs := fourEyes(t, &store.Snapshot{})
	if f := find(fs, FourEyesNoPolicyChanges, "", ""); f == nil || f.Severity != "medium" || f.Title == "" {
		t.Errorf("EXM-F-005: %+v", f)
	}
	if len(fs) != 7 {
		t.Errorf("an empty tenant should get the 7 coverage findings, got %d", len(fs))
	}
}

func TestExclusionFindings(t *testing.T) {
	snap := &store.Snapshot{
		ManagedDevices:     devices(4),
		ServicePrincipals:  []store.ServicePrincipal{{ID: "sp1", AppID: "a1", DisplayName: "Bot One"}, {ID: "sp2", AppID: "a2", DisplayName: "Bot Two"}},
		AppRoleAssignments: []store.AppRoleAssignment{{ID: "x", PrincipalID: "sp1", ResourceID: "graph", PermissionName: privOps}},
		MAAPolicies:        []store.MAAPolicy{{ID: "p1", DisplayName: "Wipe", PolicyType: "deviceWipe"}, {ID: "p2", DisplayName: "Scripts", PolicyType: "script"}},
		MAAExclusions:      []store.MAAExclusion{{PolicyID: "p1", AppID: "a1"}, {PolicyID: "p1", AppID: "a2"}, {PolicyID: "p2", AppID: "a9"}},
	}
	fs := fourEyes(t, snap)
	one := find(fs, FourEyesExclusion, "Bot One", "wipe")
	if one == nil || one.Target != "Wipe" || one.Devices == nil || *one.Devices != 4 || one.PrincipalID != "sp1" ||
		!strings.Contains(one.Detail, "can wipe 4 devices") {
		t.Errorf("Bot One: %+v", one)
	}
	two := find(fs, FourEyesExclusion, "Bot Two", "wipe")
	if two == nil || two.Devices != nil || !strings.Contains(two.Detail, "holds no app permission") {
		t.Errorf("Bot Two: %+v", two)
	}
	unknown := find(fs, FourEyesExclusion, "a9", "run_script")
	if unknown == nil || unknown.Target != "Scripts" || !strings.Contains(unknown.Detail, "No service principal") {
		t.Errorf("uncollected app: %+v", unknown)
	}
}
