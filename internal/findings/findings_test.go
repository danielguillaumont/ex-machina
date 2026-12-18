package findings

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/auth"
	"github.com/danielguillaumont/ex-machina/internal/bluebook"
	"github.com/danielguillaumont/ex-machina/internal/catalog"
	"github.com/danielguillaumont/ex-machina/internal/model"
	"github.com/danielguillaumont/ex-machina/internal/reach"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

const fixturesRoot = "../../fixtures"

func mustCatalog(t *testing.T) *catalog.Catalog {
	t.Helper()
	c, err := catalog.Default()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// fixtureSnapshot returns a fixture's oracle snapshot with the token audit
// that collect would record.
func fixtureSnapshot(t *testing.T, dir string) *store.Snapshot {
	t.Helper()
	tn, err := bluebook.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	snap := tn.Snapshot()
	raw, err := os.ReadFile(filepath.Join(dir, bluebook.TokenAuditFile))
	if err != nil {
		t.Fatal(err)
	}
	var a auth.Audit
	if err := json.Unmarshal(raw, &a); err != nil {
		t.Fatal(err)
	}
	snap.TokenAudits = []store.TokenAudit{{Principal: a.Principal, AppOnly: a.AppOnly, Permissions: a.Permissions,
		WritePermissions: auth.WritePermissionsOf(a.Permissions)}}
	return snap
}

func derive(t *testing.T, snap *store.Snapshot, threshold float64) []Finding {
	t.Helper()
	cat := mustCatalog(t)
	return Reach(snap, reach.Analyze(snap, cat, reach.Options{}), cat, Options{Threshold: threshold})
}

func asExpectations(fs []Finding) []bluebook.Expectation {
	var out []bluebook.Expectation
	for _, f := range fs {
		out = append(out, bluebook.Expectation{ID: f.ID, Principal: f.Principal, Capability: f.Capability, Role: f.Role,
			Target: f.Target, Devices: f.Devices, Personal: f.Personal, Detail: f.Detail})
	}
	return out
}

// TestAnswerKeys is the answer-key gate at package level: every fixture's
// Reach and Four Eyes findings match its answer key exactly. `exmachina fixtures verify` runs
// the same check through replay and the store.
func TestAnswerKeys(t *testing.T) {
	dirs, err := bluebook.Dirs(fixturesRoot)
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range dirs {
		t.Run(filepath.Base(dir), func(t *testing.T) {
			key, err := bluebook.LoadAnswerKey(filepath.Join(dir, bluebook.AnswerKeyFile))
			if err != nil {
				t.Fatal(err)
			}
			got := Analyze(fixtureSnapshot(t, dir), mustCatalog(t), Options{Threshold: key.Threshold}).Findings
			for _, p := range key.Check(asExpectations(got)) {
				t.Error(p)
			}
		})
	}
}

func find(fs []Finding, id, principal, capability string) *Finding {
	for i := range fs {
		if fs[i].ID == id && fs[i].Principal == principal && fs[i].Capability == capability {
			return &fs[i]
		}
	}
	return nil
}

func TestFindingContent(t *testing.T) {
	fs := derive(t, fixtureSnapshot(t, filepath.Join(fixturesRoot, "bluebook-small")), 10)
	cat := mustCatalog(t)
	// Findings whose severity follows the case (ADR-026, ADR-028).
	varies := map[string][]string{ReachAdminMFA: {"critical"}, ReachPipeline: {"critical", "medium"}, ReachPIMNoApproval: {"critical"}, ReachDeviceSecrets: {"medium"}}
	for _, f := range fs {
		def := cat.Findings[f.ID]
		sevOK := f.Severity == def.Severity || slices.Contains(varies[f.ID], f.Severity)
		if f.Title != def.Title || !sevOK || f.Detail == "" {
			t.Errorf("%s %s: title/severity/detail not set: %+v", f.ID, f.Principal, f)
		}
	}

	caleb := find(fs, ReachEscalation, "caleb@bluebook.test", "wipe")
	if caleb == nil || len(caleb.Paths) == 0 {
		t.Fatal("caleb escalation finding has no path")
	}
	var names []string
	for _, s := range caleb.Paths[0].Steps {
		names = append(names, s.FromName+" -"+s.Kind+"-> "+s.ToName)
	}
	want := "caleb@bluebook.test -OwnerOf-> BlueBook Autopatch | caleb@bluebook.test -CanBecome-> BlueBook Autopatch | BlueBook Autopatch -HasAppPermission-> Microsoft Graph"
	if got := strings.Join(names, " | "); got != want {
		t.Errorf("caleb path:\n got  %s\n want %s", got, want)
	}
	if caleb.Paths[0].Hops != 1 || !strings.Contains(caleb.Detail, "in 1 step at the shortest") {
		t.Errorf("caleb hops %d, detail %q", caleb.Paths[0].Hops, caleb.Detail)
	}
	if caleb.Score != 86.7 {
		t.Errorf("caleb score = %v, want 86.7 (docs/methodology.md section 5)", caleb.Score)
	}

	// EXM-R-001 keeps direct paths only; EXM-R-003 escalation paths only.
	for _, p := range find(fs, ReachUnprotected, "nathan@bluebook.test", "wipe").Paths {
		if len(p.Steps) != 1 {
			t.Errorf("nathan R-001 path has %d steps", len(p.Steps))
		}
	}
	if f := find(fs, ReachUnprotected, "jay@bluebook.test", "wipe"); f.Score != 78.5 || !strings.Contains(f.Detail, "95 of 300 devices (31.7%), 5 of them personal") {
		t.Errorf("jay R-001: score %v, detail %q", f.Score, f.Detail)
	}
	if f := find(fs, ReachStandingAdmin, "nathan@bluebook.test", ""); f == nil || f.Role != "Global Administrator" {
		t.Errorf("nathan R-005 = %+v", f)
	}
	for i := 1; i < len(fs); i++ {
		if less(fs[i], fs[i-1]) {
			t.Fatalf("findings not sorted at %d: %s %s after %s %s", i, fs[i].ID, fs[i].Principal, fs[i-1].ID, fs[i-1].Principal)
		}
	}
}

func TestThreshold(t *testing.T) {
	snap := fixtureSnapshot(t, filepath.Join(fixturesRoot, "bluebook-scoped"))
	// nina reaches 12 of 120 devices: exactly 10%.
	if find(derive(t, snap, 10), ReachUnprotected, "nina@scoped.bluebook.test", "wipe") == nil {
		t.Error("12 of 120 at a 10% threshold should be reported")
	}
	if find(derive(t, snap, 10.1), ReachUnprotected, "nina@scoped.bluebook.test", "wipe") != nil {
		t.Error("12 of 120 at a 10.1% threshold should not be reported")
	}
}

func TestMAAProtectionSuppressesR001(t *testing.T) {
	snap := fixtureSnapshot(t, filepath.Join(fixturesRoot, "bluebook-small"))
	snap.MAAPolicies = []store.MAAPolicy{{ID: "wipe-policy", DisplayName: "Wipe needs approval", PolicyType: "deviceWipe"}}
	fs := derive(t, snap, 10)
	if find(fs, ReachUnprotected, "nathan@bluebook.test", "wipe") != nil {
		t.Error("wipe is protected by an MAA policy; EXM-R-001 must not be reported")
	}
	if find(fs, ReachUnprotected, "nathan@bluebook.test", "retire") == nil {
		t.Error("retire is not protected; EXM-R-001 must still be reported")
	}
	// The app-only finding does not depend on MAA, and its paths say what
	// protects them.
	f := find(fs, ReachAppOnly, "BlueBook Autopatch", "wipe")
	if f == nil || len(f.Paths) == 0 || len(f.Paths[0].ProtectedBy) != 1 {
		t.Errorf("Autopatch R-002 = %+v", f)
	}
}

func TestStandingAdminThroughGroup(t *testing.T) {
	const ga = "62e90394-69f5-4237-9190-012177145e10"
	snap := &store.Snapshot{
		Users:                []store.User{{ID: "u", UserPrincipalName: "u@t.test"}},
		Groups:               []store.Group{{ID: "g", DisplayName: "Tier0", IsAssignableToRole: true}},
		GroupMembers:         []store.GroupMember{{GroupID: "g", MemberID: "u", Transitive: true, MemberType: "user"}},
		EntraRoleDefinitions: []store.EntraRoleDefinition{{ID: "d", TemplateID: ga, DisplayName: "Global Administrator"}},
		EntraRoleAssignments: []store.EntraRoleAssignment{
			{ID: "a1", Kind: store.AssignmentActive, PrincipalID: "g", RoleDefinitionID: "d", DirectoryScopeID: "/"},
			{ID: "a2", Kind: store.AssignmentActive, PrincipalID: "u", RoleDefinitionID: "d", DirectoryScopeID: "/", AssignmentType: "Activated"},
		},
	}
	fs := derive(t, snap, 10)
	f := find(fs, ReachStandingAdmin, "u@t.test", "")
	if f == nil || !strings.Contains(f.Detail, "through the group Tier0") {
		t.Fatalf("R-005 = %+v", f)
	}
	n := 0
	for _, x := range fs {
		if x.ID == ReachStandingAdmin {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d R-005 findings, want 1 (one per principal and role)", n)
	}
}

func TestBroadScopeNameFallback(t *testing.T) {
	snap := &store.Snapshot{
		ManagedDevices:        []store.ManagedDevice{{ID: "d1"}},
		IntuneRoleDefinitions: []store.IntuneRoleDefinition{{ID: "r", DisplayName: "Wiper", AllowedActions: []string{"Microsoft.Intune_RemoteTasks_Wipe"}}},
		IntuneRoleAssignments: []store.IntuneRoleAssignment{{ID: "assignment-1", RoleDefinitionID: "r", ScopeType: reach.ScopeAllLicensedUsers}},
	}
	f := find(derive(t, snap, 10), ReachBroadScope, "assignment-1", "")
	if f == nil || *f.Devices != 0 || !strings.Contains(f.Detail, "Wiper (wipe) with scope allLicensedUsers") {
		t.Errorf("R-006 = %+v", f)
	}
}

func TestNoDevicesNoFleetFindings(t *testing.T) {
	const ga = "62e90394-69f5-4237-9190-012177145e10"
	snap := &store.Snapshot{
		Users:                []store.User{{ID: "u", UserPrincipalName: "u@t.test"}},
		EntraRoleDefinitions: []store.EntraRoleDefinition{{ID: "d", TemplateID: ga}},
		EntraRoleAssignments: []store.EntraRoleAssignment{{ID: "a", Kind: store.AssignmentActive, PrincipalID: "u", RoleDefinitionID: "d", DirectoryScopeID: "/"}},
	}
	for _, f := range derive(t, snap, 10) {
		if f.ID != ReachStandingAdmin {
			t.Errorf("empty fleet produced %s for %s", f.ID, f.Principal)
		}
	}
}

func TestVerbAndPolicyList(t *testing.T) {
	for c, want := range map[model.Capability]string{
		model.CapWipe: "wipe", model.CapRetire: "retire", model.CapDelete: "delete",
		model.CapRunRemediation: "run Remediations on", model.CapDeployApp: "deploy apps to",
	} {
		if got := verb(c); got != want {
			t.Errorf("verb(%s) = %q, want %q", c, got, want)
		}
	}
	if got := policyList([]string{"Wipe needs approval"}); got != `MAA policy "Wipe needs approval" lists it` {
		t.Errorf("one policy: %s", got)
	}
	if got := policyList([]string{"A", "B", "C"}); got != `MAA policies "A", "B" and "C" list it` {
		t.Errorf("three policies: %s", got)
	}
	// The MAA sentence of EXM-R-007 uses the capability's own verb.
	for c, want := range map[model.Capability]string{
		model.CapWipe: "wipe", model.CapDelete: "delete", model.CapRunRemediation: "run Remediations",
		model.CapDeployApp: "deploy apps", model.CapChangeRBAC: "change Intune RBAC for",
	} {
		if got := brakeVerb(c); got != want {
			t.Errorf("brakeVerb(%s) = %q, want %q", c, got, want)
		}
	}
}

// TestPercent: whole numbers have no decimals, others one (approved by the
// repo owner, 2026-12-01).
func TestPercent(t *testing.T) {
	for _, tt := range []struct {
		n, of int
		want  string
	}{
		{40, 40, "100%"}, {10, 40, "25%"}, {3, 8, "37.5%"}, {1, 3, "33.3%"},
		{2, 3, "66.7%"}, {0, 40, "0%"}, {0, 0, "0%"}, {9999, 10000, "100%"}, {1, 1000, "0.1%"},
	} {
		if got := Percent(tt.n, tt.of); got != tt.want {
			t.Errorf("Percent(%d, %d) = %q, want %q", tt.n, tt.of, got, tt.want)
		}
	}
}

// TestAgentFindingWording covers the EXM-R-007 forms no fixture raises: a
// declared agent that MAA covers once its exclusion is gone, and a
// documented marker that wins over a declaration.
func TestAgentFindingWording(t *testing.T) {
	snap := fixtureSnapshot(t, filepath.Join(fixturesRoot, "bluebook-agents"))
	snap.MAAExclusions = nil
	var fleetAgent string
	for _, sp := range snap.ServicePrincipals {
		if sp.DisplayName == "BlueBook Fleet Agent" {
			fleetAgent = sp.ID
		}
	}
	snap.AgentDeclarations = append(snap.AgentDeclarations, store.AgentDeclaration{PrincipalID: fleetAgent, Source: "file:agents.yaml"})
	fs := derive(t, snap, 10)

	mcp := find(fs, ReachAgent, "BlueBook MCP Automation", "wipe")
	if mcp == nil || !strings.HasSuffix(mcp.Detail, `This is covered by MAA policy "Wipe needs approval": a second admin must approve each wipe.`) {
		t.Errorf("covered agent: %+v", mcp)
	}
	if !mcp.Experimental {
		t.Error("EXM-R-007 must be marked experimental")
	}
	fa := find(fs, ReachAgent, "BlueBook Fleet Agent", "delete")
	if fa == nil || !strings.HasPrefix(fa.Detail, "(Experimental) BlueBook Fleet Agent is a Microsoft Entra agent identity") {
		t.Errorf("documented and declared agent: %+v", fa)
	}
}
