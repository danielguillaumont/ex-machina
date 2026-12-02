package reach

import (
	"fmt"
	"sort"

	"github.com/danielguillaumont/ex-machina/internal/catalog"
	"github.com/danielguillaumont/ex-machina/internal/model"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

// Origin kinds: how a grant is held.
const (
	OriginEntraRole     = "entra_role"
	OriginIntuneRole    = "intune_role"
	OriginAppPermission = "app_permission"
)

// Origin says where a grant comes from.
type Origin struct {
	Kind         string
	Name         string // role or permission name
	RoleID       string // model node ID of the role, or of the resource service principal for app permissions
	AssignmentID string
	Holder       string // node ID the assignment names: a principal or a group
	// Eligible is true for a PIM-eligible Entra role: it must be activated.
	Eligible bool
	// Activated is true for an Entra role that is active only through a
	// PIM activation (assignmentType Activated), so it is not standing.
	Activated bool
	ScopeType string // Intune assignments
}

// Standing reports whether the grant is usable without PIM.
func (o Origin) Standing() bool { return !o.Eligible && !o.Activated }

// Grant is one capability (with the devices it reaches) or one power, held
// through one origin.
type Grant struct {
	Capability model.Capability
	Power      catalog.Power
	Devices    Set
	Origin     Origin
}

// Grants indexes what every holder holds directly, and who is a member of
// which groups.
type Grants struct {
	fleet    *Fleet
	byHolder map[string][]Grant
	memberOf map[string][]string // member -> groups (transitive), sorted
	warnings []string
}

// BuildGrants derives every grant in snap using the catalog.
func BuildGrants(snap *store.Snapshot, fleet *Fleet, cat *catalog.Catalog) *Grants {
	g := &Grants{fleet: fleet, byHolder: map[string][]Grant{}, memberOf: map[string][]string{}}
	g.entra(snap, cat)
	g.intune(snap, cat)
	g.apps(snap, cat)
	for _, m := range snap.GroupMembers {
		if m.Transitive {
			g.memberOf[m.MemberID] = append(g.memberOf[m.MemberID], m.GroupID)
		}
	}
	for k := range g.memberOf {
		sort.Strings(g.memberOf[k])
	}
	return g
}

func (g *Grants) add(holder string, caps []model.Capability, powers []catalog.Power, devices Set, o Origin) {
	o.Holder = holder
	for _, c := range caps {
		g.byHolder[holder] = append(g.byHolder[holder], Grant{Capability: c, Devices: devices, Origin: o})
	}
	for _, p := range powers {
		g.byHolder[holder] = append(g.byHolder[holder], Grant{Power: p, Origin: o})
	}
}

func (g *Grants) entra(snap *store.Snapshot, cat *catalog.Catalog) {
	defs := map[string]store.EntraRoleDefinition{}
	for _, d := range snap.EntraRoleDefinitions {
		defs[d.ID] = d
	}
	for _, a := range snap.EntraRoleAssignments {
		def, ok := defs[a.RoleDefinitionID]
		if !ok {
			continue
		}
		role, ok := cat.EntraRoles[def.TemplateID]
		if !ok {
			continue // not a role that grants capabilities or powers
		}
		if !model.IsTenantWide(a.DirectoryScopeID) {
			// Intune capabilities and the cataloged powers are tenant-wide;
			// a role scoped to an administrative unit or object is not
			// modelled.
			g.warnings = append(g.warnings, fmt.Sprintf("%s assignment %s is scoped to %s; not counted", role.Name, a.ID, a.DirectoryScopeID))
			continue
		}
		g.add(a.PrincipalID, role.Capabilities, role.Powers, g.fleet.All(), Origin{
			Kind: OriginEntraRole, Name: role.Name, RoleID: model.EntraRoleID(a.RoleDefinitionID), AssignmentID: a.ID,
			Eligible: a.Kind == store.AssignmentEligible, Activated: a.AssignmentType == "Activated",
		})
	}
}

func (g *Grants) intune(snap *store.Snapshot, cat *catalog.Catalog) {
	defs := map[string]store.IntuneRoleDefinition{}
	for _, d := range snap.IntuneRoleDefinitions {
		defs[d.ID] = d
	}
	for _, a := range snap.IntuneRoleAssignments {
		def, ok := defs[a.RoleDefinitionID]
		if !ok {
			continue
		}
		caps, powers := cat.IntuneGrants(def.AllowedActions)
		if len(caps)+len(powers) == 0 {
			continue
		}
		devices := g.fleet.ForAssignment(a)
		for _, member := range a.Members {
			g.add(member, caps, powers, devices, Origin{Kind: OriginIntuneRole, Name: def.DisplayName, RoleID: model.IntuneRoleID(def.ID), AssignmentID: a.ID, ScopeType: a.ScopeType})
		}
	}
}

func (g *Grants) apps(snap *store.Snapshot, cat *catalog.Catalog) {
	for _, a := range snap.AppRoleAssignments {
		p, ok := cat.AppPermissions[a.PermissionName]
		if !ok {
			continue
		}
		g.add(a.PrincipalID, p.Capabilities, p.Powers, g.fleet.All(), Origin{Kind: OriginAppPermission, Name: p.Permission, RoleID: a.ResourceID, AssignmentID: a.ID})
	}
}

// Warnings returns notes about grants that were not counted.
func (g *Grants) Warnings() []string {
	return append(append([]string(nil), g.fleet.Warnings()...), g.warnings...)
}

// Holders returns every principal or group that holds a grant directly,
// sorted.
func (g *Grants) Holders() []string {
	out := make([]string, 0, len(g.byHolder))
	for h := range g.byHolder {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// Held returns the grants an assignment names holder for, without the
// grants of its groups.
func (g *Grants) Held(holder string) []Grant { return g.byHolder[holder] }

// MemberOf returns the groups id is a transitive member of.
func (g *Grants) MemberOf(id string) []string { return g.memberOf[id] }

// Holdings returns the grants a holder can use directly: its own, and those
// of every group it is a transitive member of.
//
// Intune role assignments apply to admin users, so a non-user (a service
// principal in an admin group) does not get Intune grants.
func (g *Grants) Holdings(id string, isUser bool) []Grant {
	var out []Grant
	add := func(holder string) {
		for _, gr := range g.byHolder[holder] {
			if gr.Origin.Kind == OriginIntuneRole && !isUser {
				continue
			}
			out = append(out, gr)
		}
	}
	add(id)
	for _, grp := range g.memberOf[id] {
		add(grp)
	}
	return out
}

// Reach sums grants per capability: the union of devices, and whether any
// grant is standing.
type Reach struct {
	Devices  Set
	Standing bool // at least one grant needs no PIM activation
	Origins  []Origin
	// OriginDevices[i] is the devices Origins[i] reaches.
	OriginDevices []Set
}

// ByCapability groups grants by capability.
func ByCapability(grants []Grant) map[model.Capability]*Reach {
	out := map[model.Capability]*Reach{}
	for _, gr := range grants {
		if gr.Capability == "" {
			continue
		}
		r := out[gr.Capability]
		if r == nil {
			r = &Reach{}
			out[gr.Capability] = r
		}
		r.Devices = r.Devices.Union(gr.Devices)
		r.Standing = r.Standing || gr.Origin.Standing()
		r.Origins = append(r.Origins, gr.Origin)
		r.OriginDevices = append(r.OriginDevices, gr.Devices)
	}
	return out
}

// Powers returns the distinct powers in grants, in catalog order.
func Powers(grants []Grant) []catalog.Power {
	have := map[catalog.Power]bool{}
	for _, gr := range grants {
		if gr.Power != "" {
			have[gr.Power] = true
		}
	}
	var out []catalog.Power
	for _, p := range catalog.Powers {
		if have[p] {
			out = append(out, p)
		}
	}
	return out
}
