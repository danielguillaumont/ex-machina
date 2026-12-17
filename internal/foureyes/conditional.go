package foureyes

import (
	"slices"
	"sort"

	"github.com/danielguillaumont/ex-machina/internal/store"
)

// Conditional Access is read only to annotate approver takeover (ADR-024).
// A policy counts as requiring MFA for a user only when nothing in it can
// leave a sign-in uncovered: it is enabled, targets all applications with no
// exclusions, all client app types and no other condition, and every way to
// satisfy its grant includes MFA. Each doubt is read against the defender,
// because a false "covered" would hide a real takeover.

// Conditional Access values.
// Source: https://learn.microsoft.com/graph/api/resources/conditionalaccessusers?view=graph-rest-1.0
// and conditionalaccessgrantcontrols, conditionalaccessapplications.
const (
	caAll     = "All" // includeUsers and includeApplications
	caAllApps = "all" // clientAppTypes
	caEnabled = "enabled"
	caMFA     = "mfa"
	caOR      = "OR"
)

// caIndex answers "which policies require MFA for this user".
type caIndex struct {
	policies []store.ConditionalAccessPolicy
	groups   map[string][]string // user -> groups, transitive
	// active holds role template IDs from active assignments at tenant
	// scope; anyRole holds every role the user has in any form.
	active, anyRole map[string][]string
}

func newCAIndex(snap *store.Snapshot) *caIndex {
	c := &caIndex{groups: map[string][]string{}, active: map[string][]string{}, anyRole: map[string][]string{}}
	for _, p := range snap.ConditionalAccess {
		if caRequiresMFA(p) {
			c.policies = append(c.policies, p)
		}
	}
	isGroup := map[string]bool{}
	for _, g := range snap.Groups {
		isGroup[g.ID] = true
	}
	members := map[string][]string{}
	for _, m := range snap.GroupMembers {
		if m.Transitive {
			c.groups[m.MemberID] = append(c.groups[m.MemberID], m.GroupID)
			members[m.GroupID] = append(members[m.GroupID], m.MemberID)
		}
	}
	tmpl := map[string]string{}
	for _, d := range snap.EntraRoleDefinitions {
		tmpl[d.ID] = d.TemplateID
		if tmpl[d.ID] == "" {
			tmpl[d.ID] = d.ID
		}
	}
	for _, a := range snap.EntraRoleAssignments {
		t, ok := tmpl[a.RoleDefinitionID]
		if !ok {
			continue
		}
		if isGroup[a.PrincipalID] {
			// A role held through a group may or may not bring the
			// member into a policy's includeRoles (V-029). It always
			// counts for excludeRoles.
			for _, m := range members[a.PrincipalID] {
				c.anyRole[m] = append(c.anyRole[m], t)
			}
			continue
		}
		c.anyRole[a.PrincipalID] = append(c.anyRole[a.PrincipalID], t)
		if a.Kind == store.AssignmentActive && (a.DirectoryScopeID == "" || a.DirectoryScopeID == "/") {
			c.active[a.PrincipalID] = append(c.active[a.PrincipalID], t)
		}
	}
	return c
}

// caRequiresMFA reports whether p, when it applies, requires MFA on every
// sign-in to every app.
func caRequiresMFA(p store.ConditionalAccessPolicy) bool {
	if p.State != caEnabled || len(p.OtherConditions) > 0 || len(p.IncludeUserActions) > 0 || len(p.ExcludeApplications) > 0 {
		return false
	}
	if !slices.Contains(p.IncludeApplications, caAll) {
		return false
	}
	if len(p.ClientAppTypes) > 0 && !slices.Contains(p.ClientAppTypes, caAllApps) {
		return false
	}
	strength := p.AuthStrength != ""
	if p.Operator == caOR {
		// Any one control satisfies the policy, so each must be MFA.
		for _, b := range p.BuiltInControls {
			if b != caMFA {
				return false
			}
		}
		return len(p.BuiltInControls) > 0 || strength
	}
	// AND, or a single control: MFA must be one of them.
	return strength || slices.Contains(p.BuiltInControls, caMFA)
}

// covering returns the names of the policies that require MFA for userID,
// sorted.
func (c *caIndex) covering(userID string) []string {
	var out []string
	for _, p := range c.policies {
		if c.applies(p, userID) {
			name := p.DisplayName
			if name == "" {
				name = p.ID
			}
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return slices.Compact(out)
}

func (c *caIndex) applies(p store.ConditionalAccessPolicy, userID string) bool {
	if slices.Contains(p.ExcludeUsers, userID) || overlaps(p.ExcludeGroups, c.groups[userID]) || overlaps(p.ExcludeRoles, c.anyRole[userID]) {
		return false
	}
	return slices.Contains(p.IncludeUsers, caAll) || slices.Contains(p.IncludeUsers, userID) ||
		overlaps(p.IncludeGroups, c.groups[userID]) || overlaps(p.IncludeRoles, c.active[userID])
}

func overlaps(a, b []string) bool {
	for _, x := range a {
		if slices.Contains(b, x) {
			return true
		}
	}
	return false
}

// conditionalAccess fills the MFA fields of each takeover.
func (r *Result) conditionalAccess(snap *store.Snapshot) {
	r.ConditionalAccessCollected = len(snap.ConditionalAccess) > 0
	if !r.ConditionalAccessCollected {
		return
	}
	idx := newCAIndex(snap)
	registered := map[string]bool{}
	for _, m := range snap.AuthMethods {
		registered[m.UserID] = m.IsMfaRegistered
	}
	for i := range r.Takeovers {
		x := &r.Takeovers[i]
		var names []string
		for _, id := range x.Approvers {
			ps := idx.covering(id)
			if len(ps) == 0 {
				continue
			}
			x.MFACovered = append(x.MFACovered, id)
			names = append(names, ps...)
			if registered[id] {
				x.MFARegistered = append(x.MFARegistered, id)
			}
		}
		sort.Strings(names)
		x.MFAPolicies = slices.Compact(names)
	}
}
