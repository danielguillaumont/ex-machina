package reach

import (
	"fmt"
	"slices"
	"sort"

	"github.com/danielguillaumont/ex-machina/internal/catalog"
	"github.com/danielguillaumont/ex-machina/internal/model"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

// Node IDs used in paths that are not collected objects.
const (
	// NewUserID stands for a user account a service principal creates
	// (create_user) so that a human can sign in with it.
	NewUserID = "new-user"
	// GrantEntraRoleID, GrantAppPermissionID and GrantIntuneRoleID stand for
	// a role or permission the principal assigns to itself (CanGrant).
	GrantEntraRoleID     = "grant.entra-role"
	GrantAppPermissionID = "grant.app-permission"
	GrantIntuneRoleID    = "grant.intune-role"
)

// escalation indexes the hop targets of the path search
// (docs/methodology.md section 4).
type escalation struct {
	groups  map[string]store.Group
	owned   map[string][]store.Owner // owner -> owned objects, sorted
	appSP   map[string]string        // application object ID -> service principal ID
	virtual map[string][]Grant       // GrantEntraRoleID etc. -> what the self-assignment holds

	// Only objects that hold something or own something can extend a
	// path, so others are not hop targets.
	users, sps, groupIDs []string
}

func (a *analyzer) indexEscalation(snap *store.Snapshot) {
	a.groups, a.owned, a.appSP = map[string]store.Group{}, map[string][]store.Owner{}, map[string]string{}
	for _, o := range snap.Owners {
		a.owned[o.OwnerID] = append(a.owned[o.OwnerID], o)
	}
	for k := range a.owned {
		sort.Slice(a.owned[k], func(i, j int) bool { return a.owned[k][i].ObjectID < a.owned[k][j].ObjectID })
	}
	spByAppID := map[string]string{}
	for _, sp := range snap.ServicePrincipals {
		spByAppID[sp.AppID] = sp.ID
	}
	for _, app := range snap.Applications {
		if id, ok := spByAppID[app.AppID]; ok {
			a.appSP[app.ID] = id
		}
	}
	for _, u := range snap.Users {
		if a.useful(u.ID, true) {
			a.users = append(a.users, u.ID)
		}
	}
	for _, sp := range snap.ServicePrincipals {
		// Credentials cannot be added to a managed identity.
		if spKind(sp) != model.KindManagedIdentity && a.useful(sp.ID, false) {
			a.sps = append(a.sps, sp.ID)
		}
	}
	for _, g := range snap.Groups {
		a.groups[g.ID] = g
		// Members of a dynamic group are set by its rule, not added.
		if !g.IsDynamic() && len(a.grants.Holdings(g.ID, true)) > 0 {
			a.groupIDs = append(a.groupIDs, g.ID)
		}
	}
	sort.Strings(a.users)
	sort.Strings(a.sps)
	sort.Strings(a.groupIDs)
	a.virtual = a.selfGrants()
}

func (a *analyzer) useful(id string, user bool) bool {
	return len(a.grants.Holdings(id, user)) > 0 || len(a.owned[id]) > 0
}

// selfGrants returns what a principal holds after assigning itself any
// Entra role, any Graph app permission or any Intune role (over all
// devices): the union of the catalog entries of that kind.
func (a *analyzer) selfGrants() map[string][]Grant {
	all := a.fleet.All()
	out := map[string][]Grant{}
	add := func(id, kind, name string, caps []model.Capability, powers []catalog.Power) {
		o := Origin{Kind: kind, Name: name, RoleID: id, Holder: id}
		for _, c := range caps {
			if !slices.ContainsFunc(out[id], func(g Grant) bool { return g.Capability == c }) {
				out[id] = append(out[id], Grant{Capability: c, Devices: all, Origin: o})
			}
		}
		for _, p := range powers {
			if !slices.ContainsFunc(out[id], func(g Grant) bool { return g.Power == p }) {
				out[id] = append(out[id], Grant{Power: p, Origin: o})
			}
		}
	}
	var tmpl []string
	for t := range a.cat.EntraRoles {
		tmpl = append(tmpl, t)
	}
	sort.Strings(tmpl)
	for _, t := range tmpl {
		r := a.cat.EntraRoles[t]
		add(GrantEntraRoleID, OriginEntraRole, "any Entra role", r.Capabilities, r.Powers)
	}
	var perms []string
	for p := range a.cat.AppPermissions {
		perms = append(perms, p)
	}
	sort.Strings(perms)
	for _, name := range perms {
		p := a.cat.AppPermissions[name]
		add(GrantAppPermissionID, OriginAppPermission, "any Graph app permission", p.Capabilities, p.Powers)
	}
	for _, r := range a.cat.IntuneRules {
		var caps []model.Capability
		var powers []catalog.Power
		if r.Capability != "" {
			caps = append(caps, r.Capability)
		}
		if r.Power != "" {
			powers = append(powers, r.Power)
		}
		add(GrantIntuneRoleID, OriginIntuneRole, "any Intune role, all devices", caps, powers)
	}
	return out
}

// next returns the positions one escalation hop from s that are not in
// seen yet, in a stable order, and marks them seen (docs/methodology.md
// section 4).
func (a *analyzer) next(s *state, hold *held, seen map[position]bool) []*state {
	powers := hold.powers
	var out []*state
	hop := func(at position, actor string, human bool, o *Origin, steps ...Step) {
		if seen[at] {
			return
		}
		seen[at] = true
		n := &state{at: at, actor: actor, parent: s, hop: steps, depth: s.depth + 1, escalation: true,
			pim: s.pim, activated: s.activated, human: s.human || human}
		if o != nil {
			n.pim = n.pim || o.Eligible
			n.activated = n.activated || o.Activated
		}
		out = append(out, n)
	}
	via := func(p catalog.Power, o Origin) string { return fmt.Sprintf("%s (%s)", p, o.Name) }
	power := func(p catalog.Power) (Origin, bool) { o, ok := powers[p]; return o, ok }

	// Ownership: an owner can add a credential to an app or service
	// principal it owns, and add members to a group it owns. A service
	// principal needs Application.ReadWrite.OwnedBy to act on what it owns.
	if s.at.kind == 'p' {
		ownedOrigin, spCanOwn := power(catalog.PowerAddOwnedAppCredential)
		for _, o := range a.owned[s.at.id] {
			switch o.ObjectKind {
			case "application", "servicePrincipal":
				if !s.at.user && !spCanOwn {
					continue
				}
				target := o.ObjectID
				if o.ObjectKind == "application" {
					target = a.appSP[o.ObjectID]
				}
				if target == "" || target == s.at.id {
					continue
				}
				var org *Origin
				reason := "owner adds a credential"
				if !s.at.user {
					org, reason = &ownedOrigin, via(catalog.PowerAddOwnedAppCredential, ownedOrigin)
				}
				hop(position{'p', target, false}, target, false, org,
					Step{Kind: model.EdgeOwnerOf, From: s.actor, To: o.ObjectID},
					Step{Kind: model.EdgeCanBecome, From: s.actor, To: target, Via: reason})
			case "group":
				g, ok := a.groups[o.ObjectID]
				if !ok || g.IsDynamic() || !s.at.user {
					continue
				}
				hop(position{'g', g.ID, true}, s.actor, false, nil,
					Step{Kind: model.EdgeOwnerOf, From: s.actor, To: g.ID},
					Step{Kind: model.EdgeCanAddMember, From: s.actor, To: g.ID, Via: "group owner"},
					Step{Kind: model.EdgeMemberOf, From: s.actor, To: g.ID})
			}
		}
	}

	// Become another service principal by adding a credential to it.
	if o, ok := power(catalog.PowerAddAppCredential); ok {
		reason := via(catalog.PowerAddAppCredential, o)
		for _, sp := range a.sps {
			if at := (position{'p', sp, false}); sp != s.actor && !seen[at] {
				hop(at, sp, false, &o, Step{Kind: model.EdgeCanBecome, From: s.actor, To: sp, Via: reason})
			}
		}
	}
	// Become another user by resetting their password and MFA methods.
	// Password reset is not supported app-only, so only users can.
	if o, ok := power(catalog.PowerResetAnyAuthMethod); ok && s.at.user {
		reason := via(catalog.PowerResetAnyAuthMethod, o)
		for _, u := range a.users {
			if at := (position{'p', u, true}); u != s.actor && !seen[at] {
				hop(at, u, true, &o, Step{Kind: model.EdgeCanBecome, From: s.actor, To: u, Via: reason})
			}
		}
	}

	// Join a group: as itself, or, for a service principal that can create
	// users, as a new user a human signs in with.
	_, canCreate := power(catalog.PowerCreateUser)
	for _, gid := range a.groupIDs {
		if seen[position{'g', gid, s.at.user}] && (s.at.user || !canCreate || seen[position{'g', gid, true}]) {
			continue
		}
		p, o, ok := a.memberPower(a.groups[gid], powers)
		if !ok {
			continue
		}
		o2 := o
		add := Step{Kind: model.EdgeCanAddMember, From: s.actor, To: gid, Via: via(p, o2)}
		hop(position{'g', gid, s.at.user}, s.actor, false, &o2, add,
			Step{Kind: model.EdgeMemberOf, From: s.actor, To: gid})
		if !s.at.user && canCreate {
			created := Step{Kind: model.EdgeMemberOf, From: NewUserID, To: gid, Via: string(catalog.PowerCreateUser)}
			hop(position{'g', gid, true}, NewUserID, true, &o2, add, created)
		}
	}

	// Assign itself a role or permission.
	if o, ok := power(catalog.PowerGrantEntraRole); ok {
		hop(position{'v', GrantEntraRoleID, s.at.user}, s.actor, false, &o,
			Step{Kind: model.EdgeCanGrant, From: s.actor, To: GrantEntraRoleID, Via: via(catalog.PowerGrantEntraRole, o)})
	}
	if o, ok := power(catalog.PowerGrantAppPermission); ok && !s.at.user {
		hop(position{'v', GrantAppPermissionID, false}, s.actor, false, &o,
			Step{Kind: model.EdgeCanGrant, From: s.actor, To: GrantAppPermissionID, Via: via(catalog.PowerGrantAppPermission, o)})
	}
	if o, ok := power(catalog.PowerGrantIntuneRole); ok && s.at.user {
		hop(position{'v', GrantIntuneRoleID, true}, s.actor, false, &o,
			Step{Kind: model.EdgeCanGrant, From: s.actor, To: GrantIntuneRoleID, Via: via(catalog.PowerGrantIntuneRole, o)})
	}
	return out
}

// MemberPowers returns the powers that let their holder add members to g:
// add_role_assignable_group_member for a role-assignable group, otherwise
// add_group_member, plus add_security_group_member for a security group
// (docs/methodology.md section 4). Four Eyes uses the same rule.
func MemberPowers(g store.Group) []catalog.Power {
	if g.IsAssignableToRole {
		return []catalog.Power{catalog.PowerAddRoleAssignableGroupMember}
	}
	if g.SecurityEnabled {
		return []catalog.Power{catalog.PowerAddGroupMember, catalog.PowerAddSecurityGroupMember}
	}
	return []catalog.Power{catalog.PowerAddGroupMember}
}

// memberPower returns the power that lets its holder add members to g.
func (a *analyzer) memberPower(g store.Group, powers map[catalog.Power]Origin) (catalog.Power, Origin, bool) {
	options := MemberPowers(g)
	var found []catalog.Power
	var origins []Origin
	for _, p := range options {
		if o, ok := powers[p]; ok {
			found = append(found, p)
			origins = append(origins, o)
		}
	}
	if len(found) == 0 {
		return "", Origin{}, false
	}
	o := best(origins)
	return found[slices.IndexFunc(origins, func(x Origin) bool { return x == o })], o, true
}
