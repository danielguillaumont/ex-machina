// Package condaccess answers one question from collected Conditional Access
// policies: which enabled policies require MFA for a user on every sign-in to
// every app (ADR-024). Four Eyes uses it for approver takeover (EXM-F-017)
// and Reach for admin MFA coverage (EXM-R-009).
//
// A policy counts only when nothing in it can leave a sign-in uncovered: it
// is enabled, targets all applications with no exclusions, all client app
// types and no other condition, and every way to satisfy its grant includes
// MFA. Each doubt is read against the defender, because a false "covered"
// would hide a real risk.
package condaccess

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/danielguillaumont/ex-machina/internal/store"
)

// Conditional Access values.
// Source: https://learn.microsoft.com/graph/api/resources/conditionalaccessusers?view=graph-rest-1.0
// and conditionalaccessgrantcontrols, conditionalaccessapplications.
const (
	all       = "All" // includeUsers and includeApplications
	allClient = "all" // clientAppTypes
	enabled   = "enabled"
	mfa       = "mfa"
	or        = "OR"
)

// Index answers "which policies require MFA for this user".
type Index struct {
	policies []store.ConditionalAccessPolicy
	groups   map[string][]string // user -> groups, transitive
	// active holds role template IDs from active assignments at tenant
	// scope; anyRole holds every role the user has in any form.
	active, anyRole map[string][]string
}

// New indexes the Conditional Access policies, groups and roles of snap.
func New(snap *store.Snapshot) *Index {
	c := &Index{policies: snap.ConditionalAccess, groups: map[string][]string{}, active: map[string][]string{}, anyRole: map[string][]string{}}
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

// RequiresMFA reports whether p, when it applies, requires MFA on every
// sign-in to every app.
func RequiresMFA(p store.ConditionalAccessPolicy) bool { return Gap(p) == "" }

// Gap says why p, when it applies, can leave a sign-in without MFA, or ""
// when it cannot. The reasons are written for finding details.
func Gap(p store.ConditionalAccessPolicy) string {
	switch {
	case p.State != enabled:
		if p.State == "enabledForReportingButNotEnforced" {
			return "is report-only"
		}
		return "is turned off"
	case len(p.IncludeUserActions) > 0:
		return "applies to a user action, not to sign-ins"
	case !slices.Contains(p.IncludeApplications, all):
		return "covers only some apps"
	case len(p.ExcludeApplications) > 0:
		return fmt.Sprintf("excludes %s", count(len(p.ExcludeApplications), "app"))
	case len(p.ClientAppTypes) > 0 && !slices.Contains(p.ClientAppTypes, allClient):
		return "covers only some client app types"
	case len(p.OtherConditions) > 0:
		return "has other conditions (" + joinSorted(p.OtherConditions) + ")"
	}
	strength := p.AuthStrength != ""
	if p.Operator == or {
		// Any one control satisfies the policy, so each must be MFA.
		for _, b := range p.BuiltInControls {
			if b != mfa {
				return "can be satisfied without MFA"
			}
		}
		if len(p.BuiltInControls) > 0 || strength {
			return ""
		}
		return "does not require MFA"
	}
	// AND, or a single control: MFA must be one of them.
	if strength || slices.Contains(p.BuiltInControls, mfa) {
		return ""
	}
	return "does not require MFA"
}

func count(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

func joinSorted(s []string) string {
	s = slices.Clone(s)
	sort.Strings(s)
	return strings.Join(s, ", ")
}

// Covering returns the names of the policies that require MFA for userID,
// sorted.
func (c *Index) Covering(userID string) []string {
	var out []string
	for _, p := range c.policies {
		if RequiresMFA(p) && c.Applies(p, userID) {
			out = append(out, name(p))
		}
	}
	sort.Strings(out)
	return slices.Compact(out)
}

// PolicyGap is a policy that applies to a user but can leave a sign-in
// without MFA.
type PolicyGap struct {
	Policy string
	Gap    string
}

// Gaps returns the policies that apply to userID and that a sign-in can
// pass without MFA, sorted by name. Only policies whose grant involves MFA
// are listed: a policy that never asked for MFA says nothing about it.
func (c *Index) Gaps(userID string) []PolicyGap {
	var out []PolicyGap
	for _, p := range c.policies {
		if !asksMFA(p) || RequiresMFA(p) || !c.Applies(p, userID) {
			continue
		}
		out = append(out, PolicyGap{Policy: name(p), Gap: Gap(p)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Policy < out[j].Policy })
	return out
}

func asksMFA(p store.ConditionalAccessPolicy) bool {
	return p.AuthStrength != "" || slices.Contains(p.BuiltInControls, mfa)
}

func name(p store.ConditionalAccessPolicy) string {
	if p.DisplayName == "" {
		return p.ID
	}
	return p.DisplayName
}

// Applies reports whether p's user conditions include userID.
func (c *Index) Applies(p store.ConditionalAccessPolicy, userID string) bool {
	if slices.Contains(p.ExcludeUsers, userID) || overlaps(p.ExcludeGroups, c.groups[userID]) || overlaps(p.ExcludeRoles, c.anyRole[userID]) {
		return false
	}
	return slices.Contains(p.IncludeUsers, all) || slices.Contains(p.IncludeUsers, userID) ||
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
