package reach

// Metamorphic tests. The answer-key tests check Reach against expectations
// written by hand for each BlueBook tenant, so they can only find bugs the
// author thought of. These tests need no expected values: they change a
// tenant in a way whose effect on the result is known in direction only,
// and check that direction, many times with random changes.
//
//   - Order: shuffling every collected list changes nothing.
//   - Irrelevance: adding a principal that holds nothing changes nobody else.
//   - Monotonicity: adding a role assignment, an app permission, an owner or
//     a group membership never lowers anyone's reach or lengthens their
//     shortest path. Removing one never raises reach.
//
// Seeds are fixed so a failure reproduces; the failing seed is in the
// message.

import (
	"fmt"
	"math/rand/v2"
	"reflect"
	"slices"
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/catalog"
	"github.com/danielguillaumont/ex-machina/internal/model"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

// metamorphicRuns is the number of random changes per fixture and relation.
const metamorphicRuns = 60

// capReach is one principal's result for one capability.
type capReach struct {
	devices int // union of devices over every path
	hops    int // depth of the shortest path; -1 if none
}

type summary map[string]map[model.Capability]capReach

func summarize(r *Result) summary {
	out := summary{}
	for _, p := range r.Principals {
		m := map[model.Capability]capReach{}
		for _, c := range model.Capabilities {
			cr := capReach{hops: -1}
			cr.devices, _ = r.Fleet.Count(p.Any[c])
			if ps := p.Paths[c]; len(ps) > 0 {
				cr.hops = ps[0].Hops
				for _, x := range ps {
					cr.hops = min(cr.hops, x.Hops)
				}
			}
			m[c] = cr
		}
		out[p.ID] = m
	}
	return out
}

// clone deep-copies the top-level lists of a snapshot, so a change to one
// copy never reaches the fixture.
func clone(s *store.Snapshot) *store.Snapshot {
	c := *s
	v := reflect.ValueOf(&c).Elem()
	for i := 0; i < v.NumField(); i++ {
		f := v.Field(i)
		if f.Kind() == reflect.Slice && !f.IsNil() {
			n := reflect.MakeSlice(f.Type(), f.Len(), f.Len())
			reflect.Copy(n, f)
			f.Set(n)
		}
	}
	return &c
}

func shuffleAll(rng *rand.Rand, s *store.Snapshot) {
	v := reflect.ValueOf(s).Elem()
	for i := 0; i < v.NumField(); i++ {
		if f := v.Field(i); f.Kind() == reflect.Slice {
			rng.Shuffle(f.Len(), reflect.Swapper(f.Interface()))
		}
	}
}

func TestMetamorphicOrder(t *testing.T) {
	cat := mustCatalog(t)
	for _, name := range fixtureNames(t) {
		base := loadFixture(t, name).snap
		want := summarize(Analyze(base, cat, Options{}))
		for seed := range uint64(metamorphicRuns) {
			s := clone(base)
			shuffleAll(rand.New(rand.NewPCG(seed, 1)), s)
			if got := summarize(Analyze(s, cat, Options{})); !reflect.DeepEqual(got, want) {
				t.Fatalf("%s, seed %d: shuffling the collected lists changed the result%s", name, seed, firstDiff(want, got))
			}
		}
	}
}

func TestMetamorphicIrrelevantPrincipal(t *testing.T) {
	cat := mustCatalog(t)
	for _, name := range fixtureNames(t) {
		base := loadFixture(t, name).snap
		want := summarize(Analyze(base, cat, Options{}))
		s := clone(base)
		s.Users = append(s.Users, store.User{ID: "metamorphic-user", UserPrincipalName: "new@bluebook.test", AccountEnabled: true, UserType: "Member"})
		s.ServicePrincipals = append(s.ServicePrincipals, store.ServicePrincipal{ID: "metamorphic-sp", AppID: "metamorphic-app", DisplayName: "New app"})
		got := summarize(Analyze(s, cat, Options{}))
		for _, id := range []string{"metamorphic-user", "metamorphic-sp"} {
			for c, r := range got[id] {
				if r.devices != 0 || r.hops != -1 {
					t.Errorf("%s: %s holds nothing but reaches %d devices with %s", name, id, r.devices, c)
				}
			}
			delete(got, id)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: adding a principal that holds nothing changed others%s", name, firstDiff(want, got))
		}
	}
}

func TestMetamorphicMonotonic(t *testing.T) {
	cat := mustCatalog(t)
	for _, name := range fixtureNames(t) {
		base := loadFixture(t, name).snap
		before := summarize(Analyze(base, cat, Options{}))
		changed := map[string]int{}
		for seed := range uint64(metamorphicRuns) {
			rng := rand.New(rand.NewPCG(seed, 2))
			s := clone(base)
			what := addRandom(rng, s, cat)
			if what == "" {
				continue
			}
			after := summarize(Analyze(s, cat, Options{}))
			if msg := lower(before, after); msg != "" {
				t.Fatalf("%s, seed %d: after %s, %s", name, seed, what, msg)
			}
			if !reflect.DeepEqual(before, after) {
				changed["add"]++
			}

			s = clone(base)
			what = removeRandom(rng, s)
			if what == "" {
				continue
			}
			after = summarize(Analyze(s, cat, Options{}))
			if msg := lower(after, before); msg != "" {
				t.Fatalf("%s, seed %d: after %s, the tenant before it has %s", name, seed, what, msg)
			}
			if !reflect.DeepEqual(before, after) {
				changed["remove"]++
			}
		}
		// A relation that no change ever tests passes vacuously.
		t.Logf("%s: %d of %d additions and %d removals changed the result", name, changed["add"], metamorphicRuns, changed["remove"])
		if changed["add"] < metamorphicRuns/4 || changed["remove"] == 0 {
			t.Errorf("%s: too few changes had any effect (%v); the relation is barely tested", name, changed)
		}
	}
}

// lower describes the first principal whose reach in after is below before,
// or whose shortest path got longer; "" if none.
func lower(before, after summary) string {
	for id, caps := range before {
		for c, b := range caps {
			a := after[id][c]
			if a.devices < b.devices {
				return fmt.Sprintf("%s reaches %d devices with %s, down from %d", id, a.devices, c, b.devices)
			}
			if b.hops >= 0 && (a.hops < 0 || a.hops > b.hops) {
				return fmt.Sprintf("%s's shortest %s path went from %d to %d hops", id, c, b.hops, a.hops)
			}
		}
	}
	return ""
}

// addRandom adds one grant or relationship and says what it added.
func addRandom(rng *rand.Rand, s *store.Snapshot, cat *catalog.Catalog) string {
	if len(s.Users) == 0 {
		return ""
	}
	u := s.Users[rng.IntN(len(s.Users))]
	switch rng.IntN(4) {
	case 0: // a standing, tenant-wide Entra role the catalog knows
		var defs []store.EntraRoleDefinition
		for _, d := range s.EntraRoleDefinitions {
			if _, ok := cat.EntraRoles[d.TemplateID]; ok {
				defs = append(defs, d)
			}
		}
		if len(defs) == 0 {
			return ""
		}
		d := defs[rng.IntN(len(defs))]
		s.EntraRoleAssignments = append(s.EntraRoleAssignments, store.EntraRoleAssignment{
			ID: "metamorphic-ra", Kind: store.AssignmentActive, PrincipalID: u.ID, RoleDefinitionID: d.ID, DirectoryScopeID: "/"})
		return fmt.Sprintf("assigning %s to %s", d.DisplayName, u.ID)
	case 1: // ownership of a group, application or service principal
		type obj struct{ id, kind string }
		var objs []obj
		for _, g := range s.Groups {
			objs = append(objs, obj{g.ID, "group"})
		}
		for _, a := range s.Applications {
			objs = append(objs, obj{a.ID, "application"})
		}
		for _, sp := range s.ServicePrincipals {
			objs = append(objs, obj{sp.ID, "servicePrincipal"})
		}
		if len(objs) == 0 {
			return ""
		}
		o := objs[rng.IntN(len(objs))]
		s.Owners = append(s.Owners, store.Owner{ObjectID: o.id, OwnerID: u.ID, ObjectKind: o.kind, OwnerType: "user"})
		return fmt.Sprintf("making %s an owner of %s %s", u.ID, o.kind, o.id)
	case 2: // membership of a group that is in no other group, so the
		// transitive lists stay consistent
		nested := map[string]bool{}
		for _, m := range s.GroupMembers {
			if m.MemberType == "group" {
				nested[m.MemberID] = true
			}
		}
		var gs []store.Group
		for _, g := range s.Groups {
			if !nested[g.ID] && !g.IsDynamic() {
				gs = append(gs, g)
			}
		}
		if len(gs) == 0 {
			return ""
		}
		g := gs[rng.IntN(len(gs))]
		s.GroupMembers = append(s.GroupMembers,
			store.GroupMember{GroupID: g.ID, MemberID: u.ID, MemberType: "user"},
			store.GroupMember{GroupID: g.ID, MemberID: u.ID, MemberType: "user", Transitive: true})
		return fmt.Sprintf("adding %s to group %s", u.ID, g.ID)
	default: // an app permission the catalog maps, to a service principal
		var perms []string
		for p := range cat.AppPermissions {
			perms = append(perms, p)
		}
		if len(perms) == 0 || len(s.ServicePrincipals) == 0 {
			return ""
		}
		slices.Sort(perms)
		p := perms[rng.IntN(len(perms))]
		sp := s.ServicePrincipals[rng.IntN(len(s.ServicePrincipals))]
		s.AppRoleAssignments = append(s.AppRoleAssignments, store.AppRoleAssignment{
			ID: "metamorphic-ara", PrincipalID: sp.ID, PrincipalType: "ServicePrincipal", PermissionName: p})
		return fmt.Sprintf("granting %s to %s", p, sp.ID)
	}
}

// removeRandom removes one Entra role assignment, app permission or owner.
func removeRandom(rng *rand.Rand, s *store.Snapshot) string {
	switch rng.IntN(3) {
	case 0:
		if n := len(s.EntraRoleAssignments); n > 0 {
			i := rng.IntN(n)
			a := s.EntraRoleAssignments[i]
			s.EntraRoleAssignments = slices.Delete(s.EntraRoleAssignments, i, i+1)
			return fmt.Sprintf("removing Entra role assignment %s of %s", a.ID, a.PrincipalID)
		}
	case 1:
		if n := len(s.AppRoleAssignments); n > 0 {
			i := rng.IntN(n)
			a := s.AppRoleAssignments[i]
			s.AppRoleAssignments = slices.Delete(s.AppRoleAssignments, i, i+1)
			return fmt.Sprintf("removing %s from %s", a.PermissionName, a.PrincipalID)
		}
	default:
		if n := len(s.Owners); n > 0 {
			i := rng.IntN(n)
			o := s.Owners[i]
			s.Owners = slices.Delete(s.Owners, i, i+1)
			return fmt.Sprintf("removing %s as owner of %s", o.OwnerID, o.ObjectID)
		}
	}
	return ""
}

func firstDiff(want, got summary) string {
	for id, caps := range want {
		for c, w := range caps {
			if g := got[id][c]; g != w {
				return fmt.Sprintf(": %s %s was %+v, now %+v", id, c, w, g)
			}
		}
	}
	for id := range got {
		if _, ok := want[id]; !ok {
			return ": new principal " + id
		}
	}
	return ""
}
