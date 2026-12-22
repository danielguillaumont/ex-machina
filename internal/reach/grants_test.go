package reach

import (
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/bluebook"
	"github.com/danielguillaumont/ex-machina/internal/catalog"
	"github.com/danielguillaumont/ex-machina/internal/model"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

const fixturesRoot = "../../fixtures"

func mustCatalog(t testing.TB) *catalog.Catalog {
	t.Helper()
	c, err := catalog.Default()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

type fixture struct {
	snap  *store.Snapshot
	key   *bluebook.AnswerKey
	ids   map[string]string // answer-key principal -> object ID
	users map[string]bool
}

func loadFixture(t *testing.T, name string) fixture {
	t.Helper()
	dir := filepath.Join(fixturesRoot, name)
	tn, err := bluebook.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	key, err := bluebook.LoadAnswerKey(filepath.Join(dir, bluebook.AnswerKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	snap := tn.Snapshot()
	f := fixture{snap: snap, key: key, ids: map[string]string{}, users: map[string]bool{}}
	for _, u := range snap.Users {
		f.ids[u.UserPrincipalName] = u.ID
		f.users[u.ID] = true
	}
	for _, sp := range snap.ServicePrincipals {
		f.ids[sp.DisplayName] = sp.ID
	}
	return f
}

func fixtureNames(t *testing.T) []string {
	t.Helper()
	dirs, err := bluebook.Dirs(fixturesRoot)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, d := range dirs {
		out = append(out, filepath.Base(d))
	}
	return out
}

// TestDirectReachMatchesAnswerKeys checks every EXM-R-001 expectation's
// device counts against direct holdings, before any finding logic exists.
func TestDirectReachMatchesAnswerKeys(t *testing.T) {
	cat := mustCatalog(t)
	for _, name := range fixtureNames(t) {
		t.Run(name, func(t *testing.T) {
			f := loadFixture(t, name)
			fleet := NewFleet(f.snap)
			if fleet.Size() != f.key.Fleet.Devices || fleet.PersonalSize() != f.key.Fleet.Personal {
				t.Fatalf("fleet %d/%d, answer key %d/%d", fleet.Size(), fleet.PersonalSize(), f.key.Fleet.Devices, f.key.Fleet.Personal)
			}
			grants := BuildGrants(f.snap, fleet, cat)
			threshold := int(float64(fleet.Size())*f.key.Threshold/100 + 0.999999)
			reach := func(principal, capability string) (int, int) {
				id, ok := f.ids[principal]
				if !ok {
					t.Fatalf("unknown principal %q", principal)
				}
				r := ByCapability(grants.Holdings(id, f.users[id]))[model.Capability(capability)]
				if r == nil {
					return 0, 0
				}
				return fleet.Count(r.Devices)
			}
			for _, e := range f.key.MustFind {
				if e.ID != "EXM-R-001" {
					continue
				}
				d, p := reach(e.Principal, e.Capability)
				if d != *e.Devices || p != *e.Personal {
					t.Errorf("%s %s: %d devices (%d personal), answer key %d (%d)", e.Principal, e.Capability, d, p, *e.Devices, *e.Personal)
				}
				if d < threshold {
					t.Errorf("%s %s: %d devices is below the threshold %d", e.Principal, e.Capability, d, threshold)
				}
			}
			// A must-not-find EXM-R-001 can also hold because MAA covers the
			// capability (ADR-006); the findings tests check that case.
			covered := map[string]bool{}
			for _, c := range model.Capabilities {
				for _, p := range f.snap.MAAPolicies {
					if slices.Contains(cat.Protection(c), p.PolicyType) {
						covered[string(c)] = true
					}
				}
			}
			for _, e := range f.key.MustNotFind {
				if e.ID != "EXM-R-001" || e.Capability == "" || covered[e.Capability] {
					continue
				}
				// EXM-R-001 never fires on an empty fleet: there is no
				// share to take (findings.unprotected, ADR-038).
				if d, _ := reach(e.Principal, e.Capability); d >= threshold && f.key.Fleet.Devices > 0 {
					t.Errorf("%s %s: direct reach %d meets the threshold %d, but the answer key rules it out", e.Principal, e.Capability, d, threshold)
				}
			}
		})
	}
}

func TestEligibleAndActivatedAreNotStanding(t *testing.T) {
	cat := mustCatalog(t)
	f := loadFixture(t, "bluebook-small")
	grants := BuildGrants(f.snap, NewFleet(f.snap), cat)
	ava := ByCapability(grants.Holdings(f.ids["ava@bluebook.test"], true))[model.CapWipe]
	kyoko := ByCapability(grants.Holdings(f.ids["kyoko@bluebook.test"], true))[model.CapWipe]
	if ava == nil || ava.Standing {
		t.Errorf("ava (PIM-eligible) wipe: %+v, want held and not standing", ava)
	}
	if kyoko == nil || !kyoko.Standing {
		t.Errorf("kyoko (standing) wipe: %+v", kyoko)
	}
	if (Origin{Activated: true}).Standing() {
		t.Error("an activated assignment must not be standing")
	}
}

func TestPowersFromCatalog(t *testing.T) {
	cat := mustCatalog(t)
	f := loadFixture(t, "bluebook-small")
	grants := BuildGrants(f.snap, NewFleet(f.snap), cat)
	if got := Powers(grants.Holdings(f.ids["sam@bluebook.test"], true)); !reflect.DeepEqual(got, []catalog.Power{catalog.PowerAddGroupMember}) {
		t.Errorf("sam powers = %v", got)
	}
	if got := Powers(grants.Holdings(f.ids["jay@bluebook.test"], true)); len(got) != 0 {
		t.Errorf("jay powers = %v", got)
	}
}

// tiny builds a hand-made snapshot for rule tests.
func tiny() *store.Snapshot {
	s := &store.Snapshot{}
	for i, d := range []struct {
		owner, user string
		tags        []string
	}{
		{"company", "", []string{"t1"}}, // 0
		{"company", "", nil},            // 1: untagged -> Default
		{"personal", "u1", []string{"t2"}},
		{"personal", "", []string{"t1", "t2"}},
	} {
		id := string(rune('a' + i))
		s.ManagedDevices = append(s.ManagedDevices, store.ManagedDevice{ID: id, OwnerType: d.owner, UserID: d.user, ScopeTagIDs: d.tags, AzureADDeviceID: "dev-" + id})
		s.EntraDevices = append(s.EntraDevices, store.EntraDevice{ID: "obj-" + id, DeviceID: "dev-" + id})
	}
	s.GroupMembers = []store.GroupMember{
		{GroupID: "g", MemberID: "obj-a", Transitive: true, MemberType: "device"},
		{GroupID: "g", MemberID: "obj-b", Transitive: true, MemberType: "device"},
		{GroupID: "g", MemberID: "obj-unmanaged", Transitive: true, MemberType: "device"},
		{GroupID: "users", MemberID: "u1", Transitive: true, MemberType: "user"},
	}
	return s
}

func TestForAssignmentRules(t *testing.T) {
	f := NewFleet(tiny())
	count := func(a store.IntuneRoleAssignment) [2]int {
		d, p := f.Count(f.ForAssignment(a))
		return [2]int{d, p}
	}
	cases := []struct {
		name string
		a    store.IntuneRoleAssignment
		want [2]int
	}{
		{"group, no tags", store.IntuneRoleAssignment{ResourceScopes: []string{"g"}}, [2]int{2, 0}},
		{"empty scope type is resourceScope", store.IntuneRoleAssignment{ScopeType: "", ResourceScopes: []string{"g"}}, [2]int{2, 0}},
		{"group and tag", store.IntuneRoleAssignment{ResourceScopes: []string{"g"}, ScopeTagIDs: []string{"t1"}}, [2]int{1, 0}},
		{"untagged counts as Default", store.IntuneRoleAssignment{ResourceScopes: []string{"g"}, ScopeTagIDs: []string{"0"}}, [2]int{1, 0}},
		{"user group reaches primary devices", store.IntuneRoleAssignment{ResourceScopes: []string{"users"}}, [2]int{1, 1}},
		{"all devices", store.IntuneRoleAssignment{ScopeType: ScopeAllDevices}, [2]int{4, 2}},
		{"all devices and a tag", store.IntuneRoleAssignment{ScopeType: ScopeAllDevices, ScopeTagIDs: []string{"t2"}}, [2]int{2, 2}},
		{"all licensed users", store.IntuneRoleAssignment{ScopeType: ScopeAllLicensedUsers}, [2]int{1, 1}},
		{"unknown group", store.IntuneRoleAssignment{ResourceScopes: []string{"nope"}}, [2]int{0, 0}},
	}
	for _, c := range cases {
		if got := count(c.a); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	if !strings.Contains(strings.Join(f.Warnings(), "\n"), "not Intune-managed") {
		t.Errorf("warnings = %v, want a note about the unmanaged device", f.Warnings())
	}
	f.ForAssignment(store.IntuneRoleAssignment{ID: "x", ScopeType: "unknownFutureValue"})
	if !strings.Contains(strings.Join(f.Warnings(), "\n"), "unknownFutureValue") {
		t.Error("unknown scope type not reported")
	}
}

func TestSet(t *testing.T) {
	var a, b Set
	for _, i := range []int{0, 63, 64, 200} {
		a.Add(i)
	}
	b.Add(64)
	b.Add(300)
	if a.Len() != 4 || !a.Has(200) || a.Has(1) || a.Has(10_000) {
		t.Fatal("Add/Has/Len")
	}
	if u := a.Union(b); u.Len() != 5 || !u.Has(300) {
		t.Fatalf("union = %d", u.Len())
	}
	if x := a.Intersect(b); x.Len() != 1 || !x.Has(64) {
		t.Fatalf("intersect = %d", x.Len())
	}
	var got []int
	a.Each(func(i int) { got = append(got, i) })
	if !reflect.DeepEqual(got, []int{0, 63, 64, 200}) {
		t.Fatalf("Each = %v", got)
	}
	var c Set
	c.Add(64)
	if !c.Equal(a.Intersect(b)) || c.Equal(a) || !(Set{}).Equal(Set{w: make([]uint64, 3)}) {
		t.Fatal("Equal")
	}
}

func TestNonTenantWideEntraRoleIsWarned(t *testing.T) {
	cat := mustCatalog(t)
	s := &store.Snapshot{
		EntraRoleDefinitions: []store.EntraRoleDefinition{{ID: "ia", TemplateID: "3a2c62db-5318-420d-8d74-23affee5d9d5", DisplayName: "Intune Administrator"}},
		EntraRoleAssignments: []store.EntraRoleAssignment{{ID: "x", Kind: store.AssignmentActive, PrincipalID: "u", RoleDefinitionID: "ia", DirectoryScopeID: "/administrativeUnits/au1"}},
	}
	g := BuildGrants(s, NewFleet(s), cat)
	if len(g.Holdings("u", true)) != 0 {
		t.Error("AU-scoped role was counted")
	}
	if !strings.Contains(strings.Join(g.Warnings(), "\n"), "administrativeUnits") {
		t.Errorf("warnings = %v", g.Warnings())
	}
}

func TestServicePrincipalsGetNoIntuneGrants(t *testing.T) {
	cat := mustCatalog(t)
	s := &store.Snapshot{
		ManagedDevices:        []store.ManagedDevice{{ID: "d"}},
		IntuneRoleDefinitions: []store.IntuneRoleDefinition{{ID: "r", AllowedActions: []string{"Microsoft.Intune_RemoteTasks_Wipe"}}},
		IntuneRoleAssignments: []store.IntuneRoleAssignment{{ID: "a", RoleDefinitionID: "r", Members: []string{"admins"}, ScopeType: ScopeAllDevices}},
		GroupMembers:          []store.GroupMember{{GroupID: "admins", MemberID: "sp", Transitive: true, MemberType: "servicePrincipal"}},
	}
	g := BuildGrants(s, NewFleet(s), cat)
	if len(g.Holdings("sp", false)) != 0 {
		t.Error("service principal got an Intune grant")
	}
	if len(g.Holdings("sp", true)) != 1 {
		t.Error("the same membership as a user should grant wipe")
	}
}
