package reach

import (
	"fmt"
	"reflect"
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/model"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

// Built-in Entra role template IDs and Graph permissions used by the
// synthetic tenants below. Source: catalogs/.
const (
	tmplGroupsAdmin = "fdd7a751-b60b-444a-984c-02652fe8fa1c"
	tmplPRA         = "e8611ab8-c189-46e8-94e1-60213ab1f814"
	tmplPAA         = "7be44c8a-adaf-4e2a-84d6-ab2649e08a13"
	tmplAppAdmin    = "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3"

	permWipe    = "DeviceManagementManagedDevices.PrivilegedOperations.All"
	permOwnedBy = "Application.ReadWrite.OwnedBy"
	permMembers = "GroupMember.ReadWrite.All"
	permUsers   = "User.ReadWrite.All"
	permRoles   = "RoleManagement.ReadWrite.Directory"
	permAppPerm = "AppRoleAssignment.ReadWrite.All"
	permAppCred = "Application.ReadWrite.All"
)

func anyCount(r *Result, p *Principal, c model.Capability) (int, int) {
	return r.Fleet.Count(p.Any[c])
}

// TestEscalationMatchesAnswerKeys checks the EXM-R-003 and EXM-R-004
// expectations of every fixture against the paths found.
func TestEscalationMatchesAnswerKeys(t *testing.T) {
	for _, name := range fixtureNames(t) {
		t.Run(name, func(t *testing.T) {
			f, res := pathFixture(t, name)
			get := func(principal string) *Principal {
				p := res.Principal(f.ids[principal])
				if p == nil {
					t.Fatalf("no result for %q", principal)
				}
				return p
			}
			escalates := func(p *Principal, c model.Capability) bool {
				var direct Set
				if r := p.Direct[c]; r != nil {
					direct = r.Devices
				}
				return !p.Any[c].Union(direct).Equal(direct)
			}
			personal := func(p *Principal) int {
				var all Set
				for _, c := range model.Capabilities {
					if c.DeviceDestroying() {
						all = all.Union(p.Any[c])
					}
				}
				_, n := res.Fleet.Count(all)
				return n
			}
			for _, e := range f.key.MustFind {
				switch e.ID {
				case "EXM-R-003":
					p, c := get(e.Principal), model.Capability(e.Capability)
					if !escalates(p, c) {
						t.Errorf("%s %s: no escalation beyond direct holdings", e.Principal, c)
					}
					if d, n := anyCount(res, p, c); d != *e.Devices || n != *e.Personal {
						t.Errorf("%s %s: escalated reach %d (%d personal), answer key %d (%d)", e.Principal, c, d, n, *e.Devices, *e.Personal)
					}
				case "EXM-R-004":
					if n := personal(get(e.Principal)); n != *e.Personal {
						t.Errorf("%s: %d personal devices in a destructive radius, answer key %d", e.Principal, n, *e.Personal)
					}
				}
			}
			for _, e := range f.key.MustNotFind {
				switch e.ID {
				case "EXM-R-003":
					if escalates(get(e.Principal), model.Capability(e.Capability)) {
						t.Errorf("%s %s: escalation found, answer key rules it out", e.Principal, e.Capability)
					}
				case "EXM-R-004":
					if n := personal(get(e.Principal)); n != 0 {
						t.Errorf("%s: %d personal devices, answer key rules it out", e.Principal, n)
					}
				}
			}
		})
	}
}

func TestSmallEscalationPaths(t *testing.T) {
	f, res := pathFixture(t, "bluebook-small")
	checkWipePaths(t, f, res, map[string]wantPath{
		// Owner of the Autopatch registration adds a credential.
		// 0.45 + 0.15 + 0.15 + 0.10 + 0.05/3 = 0.86667
		"caleb@bluebook.test": {[]model.EdgeKind{model.EdgeOwnerOf, model.EdgeCanBecome, model.EdgeHasAppPermission}, true, false, true, true, 300, 20, 86.7},
		// Groups Administrator joins Helpdesk-L2.
		// 0.35990 + 0.15 + 0.15 + 0.10 + 0.05/3 = 0.77656
		"sam@bluebook.test": {[]model.EdgeKind{model.EdgeCanAddMember, model.EdgeMemberOf, model.EdgeHasIntuneRole}, true, false, true, true, 95, 5, 77.7},
	})
	// The CanBecome step names caleb and the Autopatch service principal.
	caleb := res.Principal(f.ids["caleb@bluebook.test"]).Paths[model.CapWipe][0]
	if s := caleb.Steps[1]; s.From != f.ids["caleb@bluebook.test"] || s.To != f.ids["BlueBook Autopatch"] {
		t.Errorf("caleb CanBecome step = %+v", s)
	}
}

func (b *tb) app(id, spID string) *tb {
	b.s.Applications = append(b.s.Applications, store.Application{ID: id, AppID: "app-" + spID, DisplayName: id})
	return b
}

func (b *tb) owner(object, kind, owner string) *tb {
	b.s.Owners = append(b.s.Owners, store.Owner{ObjectID: object, ObjectKind: kind, OwnerID: owner})
	return b
}

func TestEscalationRules(t *testing.T) {
	cases := []struct {
		name  string
		b     *tb
		who   string
		steps []model.EdgeKind // nil: no wipe path
		human bool
		pim   bool
	}{
		{
			name:  "Application Administrator becomes a wiping app",
			b:     newTB(5).user("u").entra("u", tmplAppAdmin, false).sp("wiper", permWipe),
			who:   "u",
			steps: []model.EdgeKind{model.EdgeCanBecome, model.EdgeHasAppPermission}, human: true,
		},
		{
			name:  "eligible Application Administrator needs PIM",
			b:     newTB(5).user("u").entra("u", tmplAppAdmin, true).sp("wiper", permWipe),
			who:   "u",
			steps: []model.EdgeKind{model.EdgeCanBecome, model.EdgeHasAppPermission}, human: true, pim: true,
		},
		{
			name:  "app-only add_app_credential stays app-only",
			b:     newTB(5).sp("cred", permAppCred).sp("wiper", permWipe),
			who:   "cred",
			steps: []model.EdgeKind{model.EdgeCanBecome, model.EdgeHasAppPermission},
		},
		{
			name: "a service principal owner without OwnedBy cannot add a credential",
			b:    newTB(5).sp("owner").sp("wiper", permWipe).app("wiper-app", "wiper").owner("wiper-app", "application", "owner"),
			who:  "owner",
		},
		{
			name:  "a service principal owner with OwnedBy can",
			b:     newTB(5).sp("owner", permOwnedBy).sp("wiper", permWipe).app("wiper-app", "wiper").owner("wiper-app", "application", "owner"),
			who:   "owner",
			steps: []model.EdgeKind{model.EdgeOwnerOf, model.EdgeCanBecome, model.EdgeHasAppPermission},
		},
		{
			name:  "a service principal owner of a service principal",
			b:     newTB(5).user("u").sp("wiper", permWipe).owner("wiper", "servicePrincipal", "u"),
			who:   "u",
			steps: []model.EdgeKind{model.EdgeOwnerOf, model.EdgeCanBecome, model.EdgeHasAppPermission}, human: true,
		},
		{
			name:  "group owner adds themself",
			b:     newTB(5).user("u").group("ops", false).wipeGroup("ops").owner("ops", "group", "u"),
			who:   "u",
			steps: []model.EdgeKind{model.EdgeOwnerOf, model.EdgeCanAddMember, model.EdgeMemberOf, model.EdgeHasIntuneRole}, human: true,
		},
		{
			name: "Groups Administrator cannot join a role-assignable group",
			b:    newTB(5).user("u").entra("u", tmplGroupsAdmin, false).group("ops", true).wipeGroup("ops"),
			who:  "u",
		},
		{
			name:  "Privileged Role Administrator can join a role-assignable group, or grant a role",
			b:     newTB(5).user("u").entra("u", tmplPRA, false).group("ops", true).wipeGroup("ops"),
			who:   "u",
			steps: []model.EdgeKind{model.EdgeCanAddMember, model.EdgeMemberOf, model.EdgeHasIntuneRole}, human: true,
		},
		{
			name: "a service principal joining an Intune admin group gets nothing",
			b:    newTB(5).sp("m", permMembers).group("ops", false).wipeGroup("ops"),
			who:  "m",
		},
		{
			name:  "unless it can create a user a human signs in with",
			b:     newTB(5).sp("m", permMembers, permUsers).group("ops", false).wipeGroup("ops"),
			who:   "m",
			steps: []model.EdgeKind{model.EdgeCanAddMember, model.EdgeMemberOf, model.EdgeHasIntuneRole}, human: true,
		},
		{
			name:  "Privileged Authentication Administrator becomes a wiping user",
			b:     newTB(5).user("u", "admin").entra("u", tmplPAA, false).group("ops", false, "admin").wipeGroup("ops"),
			who:   "u",
			steps: []model.EdgeKind{model.EdgeCanBecome, model.EdgeMemberOf, model.EdgeHasIntuneRole}, human: true,
		},
		{
			name: "password reset is not supported app-only",
			b:    newTB(5).user("admin").sp("s").entra("s", tmplPAA, false).group("ops", false, "admin").wipeGroup("ops"),
			who:  "s",
		},
		{
			name:  "RoleManagement.ReadWrite.Directory grants itself an Entra role",
			b:     newTB(5).sp("r", permRoles),
			who:   "r",
			steps: []model.EdgeKind{model.EdgeCanGrant},
		},
		{
			name:  "AppRoleAssignment.ReadWrite.All grants itself a Graph permission",
			b:     newTB(5).sp("r", permAppPerm),
			who:   "r",
			steps: []model.EdgeKind{model.EdgeCanGrant},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := c.b.wipePath(t, c.who, Options{})
			if c.steps == nil {
				if got != nil {
					t.Fatalf("unexpected wipe path %v", stepKinds(*got))
				}
				return
			}
			if got == nil {
				t.Fatal("no wipe path")
			}
			if !reflect.DeepEqual(stepKinds(*got), c.steps) || got.RequiresHumanSignIn != c.human || got.RequiresPIMActivation != c.pim || !got.Escalation {
				t.Errorf("got %v human=%v pim=%v escalation=%v, want %v human=%v pim=%v", stepKinds(*got), got.RequiresHumanSignIn, got.RequiresPIMActivation, got.Escalation, c.steps, c.human, c.pim)
			}
			if got.Standing == c.pim {
				t.Errorf("standing = %v with pim = %v", got.Standing, c.pim)
			}
		})
	}
}

func TestDepthLimitAndAlternatives(t *testing.T) {
	// A chain of owned service principals, four hops: u owns s1, s1 owns
	// s2, s2 owns s3, s3 owns s4, and s4 holds wipe. Each owner after u
	// needs Application.ReadWrite.OwnedBy.
	b := newTB(3).user("u").sp("s1", permOwnedBy).sp("s2", permOwnedBy).sp("s3", permOwnedBy).sp("s4", permWipe).
		owner("s1", "servicePrincipal", "u").owner("s2", "servicePrincipal", "s1").
		owner("s3", "servicePrincipal", "s2").owner("s4", "servicePrincipal", "s3")
	if p := b.wipePath(t, "u", Options{MaxDepth: 3}); p != nil {
		t.Errorf("depth 3 found a 4-hop path: %v", stepKinds(*p))
	}
	if p := b.wipePath(t, "u", Options{}); p == nil || len(p.Steps) != 9 || p.Hops != 4 {
		t.Errorf("depth 4 path = %v", p)
	}

	// Six groups the Groups Administrator can join: shortest plus 3.
	b = newTB(3).user("u").entra("u", tmplGroupsAdmin, false)
	for i := 0; i < 6; i++ {
		g := fmt.Sprintf("g%d", i)
		b.group(g, false).wipeGroup(g)
	}
	res := Analyze(b.s, mustCatalog(t), Options{})
	if n := len(res.Principal("u").Paths[model.CapWipe]); n != 4 {
		t.Errorf("kept %d paths, want 4", n)
	}
	res = Analyze(b.s, mustCatalog(t), Options{Alternatives: -1})
	if n := len(res.Principal("u").Paths[model.CapWipe]); n != 1 {
		t.Errorf("kept %d paths with no alternatives, want 1", n)
	}
}

func (b *tb) sp(id string, perms ...string) *tb {
	b.s.ServicePrincipals = append(b.s.ServicePrincipals, store.ServicePrincipal{ID: id, AppID: "app-" + id, DisplayName: id, ServicePrincipalType: "Application"})
	for _, p := range perms {
		b.s.AppRoleAssignments = append(b.s.AppRoleAssignments, store.AppRoleAssignment{ID: id + "/" + p, PrincipalID: id, ResourceID: "graph", PermissionName: p})
	}
	return b
}

func (b *tb) group(id string, roleAssignable bool, members ...string) *tb {
	b.s.Groups = append(b.s.Groups, store.Group{ID: id, DisplayName: id, IsAssignableToRole: roleAssignable, SecurityEnabled: true})
	for _, m := range members {
		b.s.GroupMembers = append(b.s.GroupMembers,
			store.GroupMember{GroupID: id, MemberID: m, MemberType: "user"},
			store.GroupMember{GroupID: id, MemberID: m, MemberType: "user", Transitive: true})
	}
	return b
}

// wipeGroup gives the group's users wipe over every device through an
// Intune role.
func (b *tb) wipeGroup(group string) *tb {
	b.s.IntuneRoleDefinitions = append(b.s.IntuneRoleDefinitions, store.IntuneRoleDefinition{ID: "wipe-" + group, DisplayName: "Wipe " + group,
		AllowedActions: []string{"Microsoft.Intune_RemoteTasks_Wipe"}})
	b.s.IntuneRoleAssignments = append(b.s.IntuneRoleAssignments, store.IntuneRoleAssignment{ID: "a-" + group,
		RoleDefinitionID: "wipe-" + group, Members: []string{group}, ScopeType: ScopeAllDevices})
	return b
}

func (b *tb) wipePath(t *testing.T, who string, opts Options) *Path {
	t.Helper()
	res := Analyze(b.s, mustCatalog(t), opts)
	p := res.Principal(who)
	if p == nil {
		t.Fatalf("no principal %s", who)
	}
	if ps := p.Paths[model.CapWipe]; len(ps) > 0 {
		return &ps[0]
	}
	return nil
}
