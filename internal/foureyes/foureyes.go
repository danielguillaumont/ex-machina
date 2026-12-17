// Package foureyes analyzes Intune Multi Admin Approval (MAA): which actions
// access policies cover, which apps are excluded from them, and who can
// forge the second key. It reports facts; internal/findings turns them into
// EXM-F findings. The model is in docs/adr/008-four-eyes-model.md.
package foureyes

import (
	"fmt"
	"slices"
	"sort"

	"github.com/danielguillaumont/ex-machina/internal/catalog"
	"github.com/danielguillaumont/ex-machina/internal/model"
	"github.com/danielguillaumont/ex-machina/internal/reach"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

// Policy is a collected MAA access policy.
type Policy struct {
	ID, Name, Type string
	// Protects and ProtectsPowers come from catalogs/maa_policy_types.yaml.
	Protects       []model.Capability
	ProtectsPowers []catalog.Power
	// Unproven lists capabilities the policy type is not proven to cover
	// (EXM-F-007).
	Unproven         []catalog.Unproven
	ApproverGroupIDs []string
}

// Exclusion is an app excluded from a policy. It bypasses the policy for
// app-only calls.
type Exclusion struct {
	Policy *Policy
	AppID  string
	// SPID is the service principal with that app ID, or "" when none was
	// collected.
	SPID string
}

// Result is the Four Eyes analysis of one snapshot.
type Result struct {
	// Policies are sorted by name, then ID.
	Policies []*Policy
	// Exclusions are in policy order, then by app ID.
	Exclusions []Exclusion
	// Groups are the approver groups, sorted by name. Groups, Forgers and
	// EligibleRoles are empty when the tenant has no access policy.
	Groups  []*ApproverGroup
	Forgers []Forger
	// Takeovers can reset approvers' credentials (EXM-F-017).
	Takeovers     []Takeover
	EligibleRoles []*EligibleRole
	// AuthMethodsCollected is true when registration details were read.
	AuthMethodsCollected bool
	// ConditionalAccessCollected is true when Conditional Access policies
	// were read.
	ConditionalAccessCollected bool
	Warnings                   []string

	covered map[model.Capability][]*Policy
}

// Analyze builds the Four Eyes model of snap. res is the Reach result for
// the same snapshot; it supplies each principal's holdings.
func Analyze(snap *store.Snapshot, res *reach.Result, cat *catalog.Catalog) *Result {
	r := &Result{covered: map[model.Capability][]*Policy{}}
	byID := map[string]*Policy{}
	for _, sp := range snap.MAAPolicies {
		p := &Policy{ID: sp.ID, Name: sp.DisplayName, Type: sp.PolicyType, ApproverGroupIDs: slices.Clone(sp.ApproverGroupIDs)}
		if p.Name == "" {
			p.Name = p.ID
		}
		if t, ok := cat.MAAPolicyTypes[sp.PolicyType]; ok {
			p.Protects, p.ProtectsPowers, p.Unproven = t.Protects, t.ProtectsPowers, t.Unproven
		} else {
			r.Warnings = append(r.Warnings, fmt.Sprintf("MAA policy %s has type %q, which is not in catalogs/maa_policy_types.yaml; it is treated as covering nothing", p.Name, sp.PolicyType))
		}
		byID[p.ID] = p
		r.Policies = append(r.Policies, p)
	}
	sort.Slice(r.Policies, func(i, j int) bool {
		a, b := r.Policies[i], r.Policies[j]
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.ID < b.ID
	})
	for _, p := range r.Policies {
		for _, c := range p.Protects {
			r.covered[c] = append(r.covered[c], p)
		}
	}

	spByAppID := map[string]string{}
	for _, sp := range snap.ServicePrincipals {
		spByAppID[sp.AppID] = sp.ID
	}
	for _, x := range snap.MAAExclusions {
		p := byID[x.PolicyID]
		if p == nil {
			r.Warnings = append(r.Warnings, fmt.Sprintf("MAA exclusion of app %s names policy %s, which was not collected", x.AppID, x.PolicyID))
			continue
		}
		r.Exclusions = append(r.Exclusions, Exclusion{Policy: p, AppID: x.AppID, SPID: spByAppID[x.AppID]})
	}
	if len(r.Policies) > 0 && len(snap.MAAExclusions) == 0 {
		r.Warnings = append(r.Warnings, "No MAA exclusions were recorded. Graph does not expose them: if any access policy excludes apps, list them in a file and pass it to collect --maa-exclusions (EXM-F-006).")
	}
	order := map[*Policy]int{}
	for i, p := range r.Policies {
		order[p] = i
	}
	sort.SliceStable(r.Exclusions, func(i, j int) bool {
		a, b := r.Exclusions[i], r.Exclusions[j]
		if a.Policy != b.Policy {
			return order[a.Policy] < order[b.Policy]
		}
		return a.AppID < b.AppID
	})
	r.forgery(snap, res)
	r.takeovers(snap, cat)
	r.conditionalAccess(snap)
	return r
}

// CoveredBy returns the policies that cover capability c, in policy order.
func (r *Result) CoveredBy(c model.Capability) []*Policy { return r.covered[c] }

// HasPolicies reports whether the tenant has any access policy. Forgery
// checks run only when it does (ADR-008).
func (r *Result) HasPolicies() bool { return len(r.Policies) > 0 }
