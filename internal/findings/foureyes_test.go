package findings

import (
	"strings"
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/foureyes"
	"github.com/danielguillaumont/ex-machina/internal/model"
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
	want := "EXM-F-001/delete EXM-F-001/retire EXM-F-002/ EXM-F-003/deploy_app EXM-F-004/change_rbac"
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
	unknown := find(fs, FourEyesExclusion, "a9", "run_platform_script")
	if unknown == nil || unknown.Target != "Scripts" || !strings.Contains(unknown.Detail, "No service principal") {
		t.Errorf("uncollected app: %+v", unknown)
	}
}

// Role template IDs (catalogs/entra_roles.yaml).
const (
	tmplIntuneAdmin = "3a2c62db-5318-420d-8d74-23affee5d9d5"
	tmplUserAdmin   = "fe930be7-5e62-47db-91af-98c3a49a38b1"
)

// forgeTenant: w holds Intune Administrator (wipe over every device) and
// User Administrator (create_user, add members to groups that are not
// role-assignable). The wipe policy's approvers are G1, which w can forge.
func forgeTenant() *store.Snapshot {
	s := &store.Snapshot{ManagedDevices: devices(10)}
	s.Users = []store.User{
		{ID: "w", UserPrincipalName: "w@t.test", AccountEnabled: true},
		{ID: "a1", UserPrincipalName: "a1@t.test", AccountEnabled: true},
		{ID: "bot", UserPrincipalName: "bot@t.test", AccountEnabled: true, ODataType: model.ODataAgentUser},
	}
	for _, tmpl := range []string{tmplIntuneAdmin, tmplUserAdmin} {
		s.EntraRoleDefinitions = append(s.EntraRoleDefinitions, store.EntraRoleDefinition{ID: "def-" + tmpl, TemplateID: tmpl, DisplayName: tmpl})
		s.EntraRoleAssignments = append(s.EntraRoleAssignments, store.EntraRoleAssignment{ID: "w" + tmpl, Kind: store.AssignmentActive,
			PrincipalID: "w", RoleDefinitionID: "def-" + tmpl, DirectoryScopeID: "/"})
	}
	s.Groups = []store.Group{{ID: "G1", DisplayName: "G1", SecurityEnabled: true}, {ID: "G2", DisplayName: "G2", SecurityEnabled: true, IsAssignableToRole: true}}
	for _, m := range []string{"a1", "bot"} {
		s.GroupMembers = append(s.GroupMembers, store.GroupMember{GroupID: "G1", MemberID: m, MemberType: "user"})
	}
	s.MAAPolicies = []store.MAAPolicy{{ID: "P1", DisplayName: "Wipe 1", PolicyType: "deviceWipe", ApproverGroupIDs: []string{"G1"}}}
	return s
}

func TestForgedKeyAnyCoveringPolicyIsEnough(t *testing.T) {
	s := forgeTenant()
	f := find(fourEyes(t, s), FourEyesForgedKey, "w@t.test", "")
	if f == nil || *f.Devices != 10 || !strings.Contains(f.Detail, "can wipe 10 of 10 devices") ||
		!strings.Contains(f.Detail, "wipe under Wipe 1 (approvers G1)") || !strings.Contains(f.Detail, "V-021") || len(f.Paths) == 0 {
		t.Fatalf("EXM-F-016: %+v", f)
	}
	// Retire and delete are not covered: they are EXM-R-001, not part of
	// this finding.
	if strings.Contains(f.Detail, "retire") {
		t.Errorf("uncovered actions in the detail: %s", f.Detail)
	}
	// A second wipe policy whose role-assignable approver group w cannot
	// change. The weakest reading (ADR-008 decision 9) is that one approval
	// through Wipe 1 is still enough, so the finding stays.
	s.MAAPolicies = append(s.MAAPolicies, store.MAAPolicy{ID: "P2", DisplayName: "Wipe 2", PolicyType: "deviceWipe", ApproverGroupIDs: []string{"G2"}})
	f = find(fourEyes(t, s), FourEyesForgedKey, "w@t.test", "")
	if f == nil || !strings.Contains(f.Detail, "Wipe 1 (approvers G1)") || strings.Contains(f.Detail, "Wipe 2") {
		t.Errorf("EXM-F-016 with a second, unforgeable policy: %+v", f)
	}
	// Only the unforgeable policy covers wipe: no finding, but w can still
	// forge G1 (EXM-F-012).
	s.MAAPolicies[0].PolicyType = "app"
	fs := fourEyes(t, s)
	if f := find(fs, FourEyesForgedKey, "w@t.test", ""); f != nil {
		t.Errorf("EXM-F-016 with no forgeable covering policy: %s", f.Detail)
	}
	if find(fs, FourEyesOwnSecondKey, "w@t.test", "") == nil {
		t.Error("w can still forge G1 (EXM-F-012)")
	}
}

func TestApproverChecks(t *testing.T) {
	s := forgeTenant()
	// The agent user is not human, so G1 has one approver.
	fs := fourEyes(t, s)
	if f := find(fs, FourEyesFewApprovers, "", ""); f == nil || f.Target != "G1" || !strings.Contains(f.Detail, "1 enabled human approver") {
		t.Errorf("EXM-F-015: %+v", f)
	}
	// No registration details at all: EXM-F-014 is skipped.
	if f := find(fs, FourEyesWeakMFA, "a1@t.test", ""); f != nil {
		t.Errorf("EXM-F-014 without auth methods: %+v", f)
	}
	s.AuthMethods = []store.AuthMethods{{UserID: "a1", IsMfaRegistered: true, MethodsRegistered: []string{"sms"}}}
	if f := find(fourEyes(t, s), FourEyesWeakMFA, "a1@t.test", ""); f == nil || !strings.Contains(f.Detail, "registered: sms") {
		t.Errorf("EXM-F-014: %+v", f)
	}
	s.AuthMethods[0].MethodsRegistered = []string{"sms", "passKeyDeviceBound"}
	if f := find(fourEyes(t, s), FourEyesWeakMFA, "a1@t.test", ""); f != nil {
		t.Errorf("EXM-F-014 with a passkey: %+v", f)
	}
}

func TestScriptChannels(t *testing.T) {
	cat := mustCatalog(t)
	// Bot One holds every script channel (DeviceManagementScripts.ReadWrite.All).
	snap := &store.Snapshot{
		ManagedDevices:     devices(2),
		ServicePrincipals:  []store.ServicePrincipal{{ID: "sp1", AppID: "a1", DisplayName: "Bot One"}},
		AppRoleAssignments: []store.AppRoleAssignment{{ID: "x", PrincipalID: "sp1", ResourceID: "graph", PermissionName: "DeviceManagementScripts.ReadWrite.All"}},
	}
	fs := fourEyes(t, snap)
	if f := find(fs, FourEyesNoScripts, "", ""); f == nil || !strings.Contains(f.Detail, "1 principal can deploy Windows platform scripts, Remediations or macOS shell scripts") {
		t.Errorf("EXM-F-002 without a script policy: %+v", f)
	}
	if find(fs, FourEyesScriptGap, "", "") != nil {
		t.Error("EXM-F-007 without a script policy")
	}

	snap.MAAPolicies = []store.MAAPolicy{{ID: "p", DisplayName: "Scripts", PolicyType: "script"}}
	fs = fourEyes(t, snap)
	if find(fs, FourEyesNoScripts, "", "") != nil {
		t.Error("EXM-F-002 with a script policy")
	}
	gap := find(fs, FourEyesScriptGap, "", "")
	for _, want := range []string{"(Scripts) cover Windows platform scripts, as Microsoft documents",
		"Remediations (coverage unverified, see V-022)", "macOS shell scripts (not listed: Microsoft says", "1 principal can use these channels"} {
		if gap == nil || !strings.Contains(gap.Detail, want) {
			t.Errorf("EXM-F-007 has no %q: %+v", want, gap)
		}
	}
	if gap != nil && gap.Severity != "high" {
		t.Errorf("EXM-F-007 severity %s", gap.Severity)
	}

	// If Microsoft confirms every channel (Session 2), the gap closes.
	st := cat.MAAPolicyTypes["script"]
	st.Protects, st.Unproven = model.ScriptChannels, nil
	cat.MAAPolicyTypes["script"] = st
	res := reach.Analyze(snap, cat, reach.Options{})
	fs = FourEyes(snap, res, foureyes.Analyze(snap, res, cat), cat, Options{Threshold: 10})
	if f := find(fs, FourEyesScriptGap, "", ""); f != nil {
		t.Errorf("EXM-F-007 with every channel covered: %s", f.Detail)
	}
}

func TestTakeoverMFA(t *testing.T) {
	x := foureyes.Takeover{Approvers: []string{"a", "b"}}
	cases := []struct {
		name     string
		ca, auth bool
		covered  []string
		reg      []string
		want     []string
		notWant  []string
	}{
		{name: "not collected", want: []string{"are not collected (V-025)"}},
		{name: "none cover", ca: true, want: []string{"No enabled Conditional Access policy", "counted as a takeover"}},
		{name: "some", ca: true, covered: []string{"a"}, want: []string{"for 1 of these 2 approvers (P)", "severity is unchanged"}, notWant: []string{"registered"}},
		{name: "all, registered", ca: true, auth: true, covered: []string{"a", "b"}, reg: []string{"a", "b"},
			want: []string{"for all 2 of these approvers", "2 of whom have an MFA method registered"}, notWant: []string{"V-030"}},
		{name: "all, one unregistered", ca: true, auth: true, covered: []string{"a", "b"}, reg: []string{"a"},
			want: []string{"1 of whom", "asked to register one at sign-in (V-030)"}},
	}
	for _, c := range cases {
		fe := &foureyes.Result{ConditionalAccessCollected: c.ca, AuthMethodsCollected: c.auth}
		x.MFACovered, x.MFARegistered, x.MFAPolicies = c.covered, c.reg, nil
		if c.covered != nil {
			x.MFAPolicies = []string{"P"}
		}
		got := takeoverMFA(fe, x)
		for _, w := range c.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: %q lacks %q", c.name, got, w)
			}
		}
		for _, w := range c.notWant {
			if strings.Contains(got, w) {
				t.Errorf("%s: %q has %q", c.name, got, w)
			}
		}
	}
	one := foureyes.Takeover{Approvers: []string{"a"}, MFACovered: []string{"a"}, MFAPolicies: []string{"P"}}
	got := takeoverMFA(&foureyes.Result{ConditionalAccessCollected: true, AuthMethodsCollected: true}, one)
	if !strings.Contains(got, "for this approver (P), who has no MFA method registered") {
		t.Errorf("single approver: %q", got)
	}
}
