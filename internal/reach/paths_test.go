package reach

import (
	"fmt"
	"reflect"
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/catalog"
	"github.com/danielguillaumont/ex-machina/internal/model"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

// tmplGA is the Global Administrator template ID (catalogs/entra_roles.yaml).
const tmplGA = "62e90394-69f5-4237-9190-012177145e10"

// pathFixture returns the Reach result for a bluebook fixture with its
// answer-key principal names.
func pathFixture(t *testing.T, name string) (fixture, *Result) {
	t.Helper()
	f := loadFixture(t, name)
	return f, Analyze(f.snap, mustCatalog(t), Options{})
}

func stepKinds(p Path) []model.EdgeKind {
	var out []model.EdgeKind
	for _, s := range p.Steps {
		out = append(out, s.Kind)
	}
	return out
}

// wantPath is the expected first wipe path of a principal.
type wantPath struct {
	steps             []model.EdgeKind
	escalation, pim   bool
	human, standing   bool
	devices, personal int
	score             float64
}

func checkWipePaths(t *testing.T, f fixture, res *Result, cases map[string]wantPath) {
	t.Helper()
	for who, w := range cases {
		p := res.Principal(f.ids[who])
		paths := p.Paths[model.CapWipe]
		if len(paths) == 0 {
			t.Errorf("%s: no wipe path", who)
			continue
		}
		got := paths[0]
		if !reflect.DeepEqual(stepKinds(got), w.steps) || got.Escalation != w.escalation || got.RequiresPIMActivation != w.pim ||
			got.RequiresHumanSignIn != w.human || got.Standing != w.standing || got.DeviceCount != w.devices || got.Personal != w.personal || got.Score != w.score {
			t.Errorf("%s wipe path:\n got  %v esc=%v pim=%v human=%v standing=%v %d/%d score=%v\n want %v esc=%v pim=%v human=%v standing=%v %d/%d score=%v",
				who, stepKinds(got), got.Escalation, got.RequiresPIMActivation, got.RequiresHumanSignIn, got.Standing, got.DeviceCount, got.Personal, got.Score,
				w.steps, w.escalation, w.pim, w.human, w.standing, w.devices, w.personal, w.score)
		}
	}
}

func TestSmallDirectPaths(t *testing.T) {
	f, res := pathFixture(t, "bluebook-small")
	checkWipePaths(t, f, res, map[string]wantPath{
		// 100 * (0.45 + 0.15 + 0.15 + 0.10 + 0 + 0.05/1) = 90
		"nathan@bluebook.test": {[]model.EdgeKind{model.EdgeHasEntraRole}, false, false, true, true, 300, 20, 90},
		// PIM-eligible: no standing weight. 100 * (0.45 + 0.15 + 0.15 + 0.05) = 80
		"ava@bluebook.test": {[]model.EdgeKind{model.EdgeEligibleForEntraRole}, false, true, true, false, 300, 20, 80},
		// App-only: every weight. 100
		"BlueBook Autopatch": {[]model.EdgeKind{model.EdgeHasAppPermission}, false, false, false, true, 300, 20, 100},
		// 0.45 * log10(96)/log10(301) = 0.35990; + 0.15 + 0.15 + 0.10 + 0.05/2 = 0.78490
		"jay@bluebook.test": {[]model.EdgeKind{model.EdgeMemberOf, model.EdgeHasIntuneRole}, false, false, true, true, 95, 5, 78.5},
	})
	if d := res.Principal(f.ids["audrey@bluebook.test"]); len(d.Any) != 0 {
		t.Errorf("audrey (read-only) reaches %v", d.Any)
	}
}

func TestScoreBounds(t *testing.T) {
	w := mustCatalog(t).Weights
	// Empty fleet and path: blast 0, personal 0, no brake 0.15, standing 0,
	// app-only 0.10, closeness 0.05 (steps count as 1) -> 30.
	if s := Score(w, Path{}, 0); s != 30 {
		t.Errorf("empty path score = %v, want 30", s)
	}
	heavy := catalog.Weights{BlastShare: 1, Personal: 1, NoBrake: 1, Standing: 1, AppOnly: 1, Closeness: 1}
	if s := Score(heavy, Path{DeviceCount: 10, Personal: 1, Standing: true}, 10); s != 100 {
		t.Errorf("score is not clamped: %v", s)
	}
}

// tb builds small synthetic tenants for escalation rules.
type tb struct{ s *store.Snapshot }

func newTB(devices int) *tb {
	b := &tb{&store.Snapshot{}}
	for i := 0; i < devices; i++ {
		b.s.ManagedDevices = append(b.s.ManagedDevices, store.ManagedDevice{ID: fmt.Sprintf("d%03d", i), OwnerType: "company"})
	}
	return b
}

func (b *tb) user(ids ...string) *tb {
	for _, id := range ids {
		b.s.Users = append(b.s.Users, store.User{ID: id, UserPrincipalName: id + "@t.test"})
	}
	return b
}

func (b *tb) entra(principal, template string, eligible bool) *tb {
	def := "def-" + template
	if !hasDef(b.s, def) {
		b.s.EntraRoleDefinitions = append(b.s.EntraRoleDefinitions, store.EntraRoleDefinition{ID: def, TemplateID: template})
	}
	kind := store.AssignmentActive
	if eligible {
		kind = store.AssignmentEligible
	}
	b.s.EntraRoleAssignments = append(b.s.EntraRoleAssignments, store.EntraRoleAssignment{
		ID: principal + "/" + template, Kind: kind, PrincipalID: principal, RoleDefinitionID: def, DirectoryScopeID: "/"})
	return b
}

func hasDef(s *store.Snapshot, id string) bool {
	for _, d := range s.EntraRoleDefinitions {
		if d.ID == id {
			return true
		}
	}
	return false
}

func TestDirectPathAndProtection(t *testing.T) {
	b := newTB(4).user("u").entra("u", tmplGA, false)
	b.s.MAAPolicies = []store.MAAPolicy{{ID: "p-wipe", PolicyType: "deviceWipe"}, {ID: "p-app", PolicyType: "app"}}
	res := Analyze(b.s, mustCatalog(t), Options{})
	u := res.Principal("u")
	first := u.Paths[model.CapWipe][0]
	if first.Escalation || len(first.Steps) != 1 {
		t.Errorf("GA's first wipe path should be the direct role: %v", stepKinds(first))
	}
	if !reflect.DeepEqual(first.ProtectedBy, []string{"p-wipe"}) {
		t.Errorf("wipe protectedBy = %v", first.ProtectedBy)
	}
	if got := u.Paths[model.CapRetire][0].ProtectedBy; len(got) != 0 {
		t.Errorf("retire protectedBy = %v, want none", got)
	}
}

func TestExclusionBypassesProtectionForAppOnlyPaths(t *testing.T) {
	b := newTB(4).user("u").entra("u", tmplGA, false)
	b.s.ServicePrincipals = []store.ServicePrincipal{{ID: "sp", AppID: "app-sp", DisplayName: "sp"}}
	b.s.AppRoleAssignments = []store.AppRoleAssignment{{ID: "a", PrincipalID: "sp", ResourceID: "graph", PermissionName: "DeviceManagementManagedDevices.PrivilegedOperations.All"}}
	b.s.MAAPolicies = []store.MAAPolicy{{ID: "p-wipe", PolicyType: "deviceWipe"}}
	b.s.MAAExclusions = []store.MAAExclusion{{PolicyID: "p-wipe", AppID: "app-sp"}}
	res := Analyze(b.s, mustCatalog(t), Options{})
	if got := res.Principal("sp").Paths[model.CapWipe][0].ProtectedBy; len(got) != 0 {
		t.Errorf("excluded app's wipe protectedBy = %v, want none", got)
	}
	// Exclusions apply only to app-only calls: the GA user is still protected.
	if got := res.Principal("u").Paths[model.CapWipe][0].ProtectedBy; !reflect.DeepEqual(got, []string{"p-wipe"}) {
		t.Errorf("user's wipe protectedBy = %v, want [p-wipe]", got)
	}
}

// TestScriptProtectionCreditIsPerChannel: a script access policy protects
// Windows platform scripts only. Remediations and macOS shell scripts get no
// protection credit until coverage is proven (ADR-009).
func TestScriptProtectionCreditIsPerChannel(t *testing.T) {
	b := newTB(4).user("u").entra("u", tmplGA, false)
	b.s.MAAPolicies = []store.MAAPolicy{{ID: "p-script", PolicyType: "script"}}
	u := Analyze(b.s, mustCatalog(t), Options{}).Principal("u")
	if got := u.Paths[model.CapRunPlatformScript][0].ProtectedBy; !reflect.DeepEqual(got, []string{"p-script"}) {
		t.Errorf("platform script protectedBy = %v", got)
	}
	for _, c := range []model.Capability{model.CapRunRemediation, model.CapRunShellScript} {
		p := u.Paths[c][0]
		if len(p.ProtectedBy) != 0 {
			t.Errorf("%s protectedBy = %v, want none", c, p.ProtectedBy)
		}
		if p.Score <= u.Paths[model.CapRunPlatformScript][0].Score {
			t.Errorf("%s score %v should exceed the protected channel's %v", c, p.Score, u.Paths[model.CapRunPlatformScript][0].Score)
		}
	}
}
