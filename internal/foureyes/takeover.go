package foureyes

import (
	"slices"
	"sort"

	"github.com/danielguillaumont/ex-machina/internal/catalog"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

// Takeover is a principal that can reset the credentials of approvers in an
// approver group, sign in as one of them and approve a request
// (EXM-F-017). The rules are catalogs/credential_reset.yaml.
type Takeover struct {
	PrincipalID string
	Group       *ApproverGroup
	// Approvers are the enabled approvers it can take over, by user ID.
	Approvers []string
	// Vias are the roles and app permissions that allow it, sorted.
	Vias []string
	// Methods is true when some via resets authentication methods, not
	// only the password.
	Methods bool
	// Eligible is true when every via is a PIM-eligible role that must be
	// activated first.
	Eligible bool
	// Scoped is true when every via is a role assigned at an
	// administrative-unit scope, whose membership is not collected.
	Scoped bool

	// MFACovered are the Approvers that an enabled Conditional Access
	// policy requires MFA for on every sign-in, by user ID (ADR-024).
	MFACovered []string
	// MFARegistered are the MFACovered approvers with an MFA method
	// registered. Empty when registration details were not read.
	MFARegistered []string
	// MFAPolicies names the policies that cover them, sorted.
	MFAPolicies []string
}

// resetter is one actor grant: a principal and the rule it holds.
type resetter struct {
	principalID string
	rule        catalog.ResetRule
	via         string
	eligible    bool
	scoped      bool
}

// takeovers finds, for every approver group, the principals that can reset
// an enabled approver's credentials.
//
// A target's protection comes from its active Entra roles and from being a
// member or owner of a role-assignable group (Learn, "Who can reset
// passwords"). Eligible roles are not counted as protection (V-024), and
// a role assigned at an administrative-unit scope is assumed to cover the
// approvers (V-026): the weakest readings, ADR-008 decision 14.
func (r *Result) takeovers(snap *store.Snapshot, cat *catalog.Catalog) {
	cr := cat.CredentialReset
	defs := map[string]store.EntraRoleDefinition{}
	for _, d := range snap.EntraRoleDefinitions {
		defs[d.ID] = d
	}
	enabled := map[string]bool{}
	for _, u := range snap.Users {
		enabled[u.ID] = u.AccountEnabled
	}
	for _, sp := range snap.ServicePrincipals {
		enabled[sp.ID] = sp.AccountEnabled
	}
	roleAssignable := map[string]bool{}
	isGroup := map[string]bool{}
	for _, g := range snap.Groups {
		roleAssignable[g.ID] = g.IsAssignableToRole
		isGroup[g.ID] = true
	}
	// Members of each group, from the transitive rows: the collector stores
	// those for every group, but direct rows only for MAA approver groups.
	// Role-assignable groups cannot nest, so for them the two are the same.
	members := map[string][]string{}
	inRoleAssignable := map[string]bool{}
	for _, m := range snap.GroupMembers {
		if !m.Transitive {
			continue
		}
		members[m.GroupID] = append(members[m.GroupID], m.MemberID)
		if roleAssignable[m.GroupID] {
			inRoleAssignable[m.MemberID] = true
		}
	}
	for _, o := range snap.Owners {
		if o.ObjectKind == "group" && roleAssignable[o.ObjectID] {
			inRoleAssignable[o.OwnerID] = true
		}
	}

	// Who holds which role, directly or through a group, and the target
	// classes each active role puts its holder in.
	var actors []resetter
	classes := map[string][]string{}
	addClass := func(id, c string) {
		if !slices.Contains(classes[id], c) {
			classes[id] = append(classes[id], c)
		}
	}
	for _, a := range snap.EntraRoleAssignments {
		def, ok := defs[a.RoleDefinitionID]
		if !ok {
			continue
		}
		// A role held by a group is held by each of its members; a group
		// with no members gives the role to nobody.
		holders := []string{a.PrincipalID}
		if isGroup[a.PrincipalID] {
			holders = members[a.PrincipalID]
		}
		eligible := a.Kind == store.AssignmentEligible
		for _, h := range holders {
			if !eligible {
				class := catalog.TargetOtherRoles
				if def.IsBuiltIn && slices.Contains(cr.TargetRoles, def.DisplayName) {
					class = def.DisplayName
				}
				addClass(h, class)
			}
			if rule, ok := cr.Roles[def.TemplateID]; ok {
				actors = append(actors, resetter{principalID: h, rule: rule, via: rule.Name, eligible: eligible,
					scoped: a.DirectoryScopeID != "" && a.DirectoryScopeID != "/"})
			}
		}
	}
	for _, a := range snap.AppRoleAssignments {
		if rule, ok := cr.AppPermissions[a.PermissionName]; ok {
			actors = append(actors, resetter{principalID: a.PrincipalID, rule: rule, via: a.PermissionName})
		}
	}
	targetClasses := func(userID string) []string {
		cs := slices.Clone(classes[userID])
		if inRoleAssignable[userID] {
			cs = append(cs, catalog.TargetRoleAssignableGroup)
		}
		if len(cs) == 0 {
			cs = []string{catalog.TargetNoAdminRole}
		}
		return cs
	}

	for _, g := range r.Groups {
		byActor := map[string]*Takeover{}
		for _, x := range actors {
			if e, known := enabled[x.principalID]; known && !e {
				continue
			}
			var can []string
			for _, ap := range g.Approvers {
				if ap.Enabled && ap.ID != x.principalID && x.rule.Allows(targetClasses(ap.ID)) {
					can = append(can, ap.ID)
				}
			}
			if len(can) == 0 {
				continue
			}
			t := byActor[x.principalID]
			if t == nil {
				t = &Takeover{PrincipalID: x.principalID, Group: g, Eligible: true, Scoped: true}
				byActor[x.principalID] = t
			}
			for _, id := range can {
				if !slices.Contains(t.Approvers, id) {
					t.Approvers = append(t.Approvers, id)
				}
			}
			if !slices.Contains(t.Vias, x.via) {
				t.Vias = append(t.Vias, x.via)
			}
			t.Methods = t.Methods || slices.Contains(x.rule.Resets, catalog.ResetMethods)
			t.Eligible = t.Eligible && x.eligible
			t.Scoped = t.Scoped && x.scoped
		}
		for _, t := range byActor {
			sort.Strings(t.Approvers)
			sort.Strings(t.Vias)
			r.Takeovers = append(r.Takeovers, *t)
		}
	}
	sort.Slice(r.Takeovers, func(i, j int) bool {
		a, b := r.Takeovers[i], r.Takeovers[j]
		if a.Group.ID != b.Group.ID {
			return a.Group.ID < b.Group.ID
		}
		return a.PrincipalID < b.PrincipalID
	})
}
