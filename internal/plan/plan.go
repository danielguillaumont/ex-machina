// Package plan finds a short list of changes that shrinks a tenant's
// unprotected destructive reach, and proves each one by re-running the full
// analysis on a changed copy of the snapshot (ADR-025).
//
// Changes are proposals. Nothing here talks to a tenant: the package works
// on an in-memory snapshot and imports no Graph client.
package plan

import (
	"errors"
	"fmt"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/danielguillaumont/ex-machina/internal/catalog"
	"github.com/danielguillaumont/ex-machina/internal/findings"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

// Change kinds.
const (
	RemoveIntuneAssignment = "remove_intune_assignment"
	MakeRoleEligible       = "make_role_eligible"
	RemoveAppPermission    = "remove_app_permission"
	RemoveMAAExclusion     = "remove_maa_exclusion"
	AddMAAPolicy           = "add_maa_policy"
)

// Change is one proposed edit to the tenant, named by the record it touches.
type Change struct {
	Kind string `json:"kind" yaml:"kind"`
	// ID is the record: an Intune role assignment, an Entra role assignment,
	// an app role assignment, "policyID/appID" for an exclusion, or the MAA
	// policy type to add.
	ID string `json:"id" yaml:"id"`
	// ApproverGroupID is the approver group for AddMAAPolicy.
	ApproverGroupID string `json:"approverGroupId,omitempty" yaml:"approver_group_id,omitempty"`
	// Summary says the change in words. Set by the planner.
	Summary string `json:"summary,omitempty" yaml:"-"`
}

// Key identifies a change.
func (c Change) Key() string { return c.Kind + ":" + c.ID }

// Metrics measure a tenant state. Lower is better, compared in field order.
type Metrics struct {
	// Unprotected is the sum of devices over EXM-R-001 findings: reach to
	// wipe, retire or delete with no Multi Admin Approval.
	Unprotected int `json:"unprotected"`
	// Worst is the largest single EXM-R-001 reach, in devices.
	Worst    int `json:"worst"`
	Critical int `json:"critical"`
	High     int `json:"high"`
	Findings int `json:"findings"`
}

func (m Metrics) less(o Metrics) bool {
	a := []int{m.Unprotected, m.Worst, m.Critical, m.High, m.Findings}
	b := []int{o.Unprotected, o.Worst, o.Critical, o.High, o.Findings}
	return slices.Compare(a, b) < 0
}

func measure(a *findings.Analysis) Metrics {
	m := Metrics{Findings: len(a.Findings)}
	for _, f := range a.Findings {
		switch f.Severity {
		case "critical":
			m.Critical++
		case "high":
			m.High++
		}
		if f.ID == findings.ReachUnprotected && f.Devices != nil {
			m.Unprotected += *f.Devices
			m.Worst = max(m.Worst, *f.Devices)
		}
	}
	return m
}

// Step is one accepted change and the state after it.
type Step struct {
	Change Change  `json:"change"`
	After  Metrics `json:"after"`
	// Resolved are the findings present before this step and gone after it.
	Resolved []string `json:"resolved"`
	// Added are findings that appear because of this step.
	Added []string `json:"added,omitempty"`
}

// Plan is the planner's result.
type Plan struct {
	Fleet     int     `json:"fleet"`
	Threshold float64 `json:"threshold"`
	Before    Metrics `json:"before"`
	Steps     []Step  `json:"steps"`
	// Done is true when no EXM-R-001 finding is left.
	Done bool `json:"done"`
	// Candidates is how many changes were tried in the first round.
	Candidates int `json:"candidates"`
}

// Options tune the planner.
type Options struct {
	Threshold float64
	// MaxSteps caps the plan length. Zero means 10.
	MaxSteps int
}

// Make plans changes for snap. It never modifies snap.
func Make(snap *store.Snapshot, cat *catalog.Catalog, opts Options) (*Plan, error) {
	if opts.MaxSteps <= 0 {
		opts.MaxSteps = 10
	}
	fo := findings.Options{Threshold: opts.Threshold}
	cur := findings.Analyze(snap, cat, fo)
	p := &Plan{Fleet: cur.Fleet.Devices, Threshold: opts.Threshold, Before: measure(cur)}
	cands := Candidates(snap, cat)
	p.Candidates = len(cands)
	var applied []Change
	curM := p.Before
	for len(p.Steps) < opts.MaxSteps && (curM.Unprotected > 0 || curM.Critical > 0) {
		results, err := evaluate(snap, cat, fo, applied, cands)
		if err != nil {
			return nil, err
		}
		var best *Change
		var bestM Metrics
		var useful []Change
		for i, r := range results {
			m := r.m
			// Once no unprotected reach is left, only a step that removes
			// a critical finding is worth proposing.
			if !m.less(curM) || (curM.Unprotected == 0 && m.Critical >= curM.Critical) {
				continue
			}
			useful = append(useful, cands[i])
			if best == nil || m.less(bestM) {
				c := cands[i]
				best, bestM = &c, m
			}
		}
		if best == nil {
			break
		}
		best.Summary = Describe(snap, *best)
		changed, err := Apply(snap, append(slices.Clone(applied), *best))
		if err != nil {
			return nil, err
		}
		bestA := findings.Analyze(changed, cat, fo)
		resolved, added := diff(cur, bestA)
		p.Steps = append(p.Steps, Step{Change: *best, After: bestM, Resolved: resolved, Added: added})
		applied = append(applied, *best)
		cur, curM = bestA, bestM
		// A change that helped nothing on its own this round is dropped:
		// reach only shrinks as changes accumulate (TestMetamorphic*), so
		// it is unlikely to help later. ADR-025 records this limit.
		cands = slices.DeleteFunc(useful, func(c Change) bool { return c.Key() == best.Key() })
	}
	p.Done = curM.Unprotected == 0
	return p, nil
}

// result keeps only the metrics, so a large tenant does not hold one full
// analysis per candidate in memory.
type result struct {
	m Metrics
}

// evaluate analyzes the snapshot with applied plus each candidate, in
// parallel. Results are in candidate order, so the choice is deterministic.
func evaluate(snap *store.Snapshot, cat *catalog.Catalog, fo findings.Options, applied, cands []Change) ([]result, error) {
	out := make([]result, len(cands))
	errs := make([]error, len(cands))
	next := make(chan int)
	var wg sync.WaitGroup
	for range min(runtime.GOMAXPROCS(0), len(cands)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				changed, err := Apply(snap, append(slices.Clone(applied), cands[i]))
				if err != nil {
					errs[i] = err
					continue
				}
				out[i] = result{m: measure(findings.Analyze(changed, cat, fo))}
			}
		}()
	}
	for i := range cands {
		next <- i
	}
	close(next)
	wg.Wait()
	return out, errors.Join(errs...)
}

func findingKey(f findings.Finding) string {
	k := f.ID + " " + f.Principal
	for _, s := range []string{f.Capability, f.Role, f.Target} {
		if s != "" {
			k += " " + s
		}
	}
	return k
}

func diff(before, after *findings.Analysis) (resolved, added []string) {
	b, a := map[string]bool{}, map[string]bool{}
	for _, f := range before.Findings {
		b[findingKey(f)] = true
	}
	for _, f := range after.Findings {
		a[findingKey(f)] = true
	}
	for k := range b {
		if !a[k] {
			resolved = append(resolved, k)
		}
	}
	for k := range a {
		if !b[k] {
			added = append(added, k)
		}
	}
	sort.Strings(resolved)
	sort.Strings(added)
	return resolved, added
}

// Candidates lists every change the planner may propose for snap: each
// Intune role assignment, each standing Entra role assignment of a role in
// the catalog, each app permission grant in the catalog, each MAA exclusion,
// and an MAA policy for each catalog policy type the tenant lacks, using the
// approver group with the most enabled members.
func Candidates(snap *store.Snapshot, cat *catalog.Catalog) []Change {
	var out []Change
	for _, a := range snap.IntuneRoleAssignments {
		out = append(out, Change{Kind: RemoveIntuneAssignment, ID: a.ID})
	}
	tmpl := map[string]string{}
	for _, d := range snap.EntraRoleDefinitions {
		tmpl[d.ID] = d.TemplateID
	}
	for _, a := range snap.EntraRoleAssignments {
		if a.Kind != store.AssignmentActive || a.AssignmentType == "Activated" {
			continue
		}
		if _, ok := cat.EntraRoles[tmpl[a.RoleDefinitionID]]; ok {
			out = append(out, Change{Kind: MakeRoleEligible, ID: a.ID})
		}
	}
	for _, a := range snap.AppRoleAssignments {
		if _, ok := cat.AppPermissions[a.PermissionName]; ok {
			out = append(out, Change{Kind: RemoveAppPermission, ID: a.ID})
		}
	}
	for _, x := range snap.MAAExclusions {
		out = append(out, Change{Kind: RemoveMAAExclusion, ID: x.PolicyID + "/" + x.AppID})
	}
	g := approverGroup(snap)
	if g == "" {
		g = NewApproverGroup
	}
	{
		have := map[string]bool{}
		for _, p := range snap.MAAPolicies {
			have[p.PolicyType] = true
		}
		types := make([]string, 0, len(cat.MAAPolicyTypes))
		for t := range cat.MAAPolicyTypes {
			if !have[t] {
				types = append(types, t)
			}
		}
		sort.Strings(types)
		for _, t := range types {
			out = append(out, Change{Kind: AddMAAPolicy, ID: t, ApproverGroupID: g})
		}
	}
	return out
}

// NewApproverGroup stands for an approver group that does not exist yet. A
// plan that uses it adds a role-assignable group with two enabled, human
// members, all marked as planned.
const NewApproverGroup = "new"

const plannedGroupID = "planned-approver-group"

// approverGroup picks the existing approver group with the most enabled
// direct user members, or "" when the tenant has none.
func approverGroup(snap *store.Snapshot) string {
	enabled := map[string]bool{}
	for _, u := range snap.Users {
		enabled[u.ID] = u.AccountEnabled
	}
	groups := map[string]int{}
	for _, p := range snap.MAAPolicies {
		for _, g := range p.ApproverGroupIDs {
			groups[g] += 0
		}
	}
	for _, m := range snap.GroupMembers {
		if _, ok := groups[m.GroupID]; ok && !m.Transitive && enabled[m.MemberID] {
			groups[m.GroupID]++
		}
	}
	best, n := "", -1
	for g, c := range groups {
		if c > n || (c == n && g < best) {
			best, n = g, c
		}
	}
	return best
}

// Apply returns a copy of snap with the changes made. It fails on a change
// that names no record, so a hand-written change list cannot silently do
// nothing.
func Apply(snap *store.Snapshot, changes []Change) (*store.Snapshot, error) {
	c := *snap
	c.IntuneRoleAssignments = slices.Clone(snap.IntuneRoleAssignments)
	c.EntraRoleAssignments = slices.Clone(snap.EntraRoleAssignments)
	c.AppRoleAssignments = slices.Clone(snap.AppRoleAssignments)
	c.MAAExclusions = slices.Clone(snap.MAAExclusions)
	c.MAAPolicies = slices.Clone(snap.MAAPolicies)
	newGroup := false
	for _, ch := range changes {
		n := 0
		switch ch.Kind {
		case RemoveIntuneAssignment:
			c.IntuneRoleAssignments = slices.DeleteFunc(c.IntuneRoleAssignments, func(a store.IntuneRoleAssignment) bool {
				if a.ID == ch.ID {
					n++
				}
				return a.ID == ch.ID
			})
		case MakeRoleEligible:
			for i, a := range c.EntraRoleAssignments {
				if a.ID == ch.ID && a.Kind == store.AssignmentActive {
					c.EntraRoleAssignments[i].Kind = store.AssignmentEligible
					c.EntraRoleAssignments[i].AssignmentType = ""
					n++
				}
			}
		case RemoveAppPermission:
			c.AppRoleAssignments = slices.DeleteFunc(c.AppRoleAssignments, func(a store.AppRoleAssignment) bool {
				if a.ID == ch.ID {
					n++
				}
				return a.ID == ch.ID
			})
		case RemoveMAAExclusion:
			c.MAAExclusions = slices.DeleteFunc(c.MAAExclusions, func(x store.MAAExclusion) bool {
				if x.PolicyID+"/"+x.AppID == ch.ID {
					n++
				}
				return x.PolicyID+"/"+x.AppID == ch.ID
			})
		case AddMAAPolicy:
			if ch.ApproverGroupID == "" {
				return nil, fmt.Errorf("plan: %s needs an approver group", ch.Key())
			}
			group := ch.ApproverGroupID
			if group == NewApproverGroup {
				group = plannedGroupID
				if !newGroup {
					newGroup = true
					addPlannedGroup(&c)
				}
			}
			c.MAAPolicies = append(c.MAAPolicies, store.MAAPolicy{ID: "planned-" + ch.ID, DisplayName: "Planned: " + ch.ID,
				PolicyType: ch.ID, PolicyPlatform: "notApplicable", ApproverGroupIDs: []string{group}})
			n++
		default:
			return nil, fmt.Errorf("plan: unknown change kind %q", ch.Kind)
		}
		if n == 0 {
			return nil, fmt.Errorf("plan: %s matches nothing in the snapshot", ch.Key())
		}
	}
	return &c, nil
}

// addPlannedGroup adds the new approver group and two planned approvers.
func addPlannedGroup(c *store.Snapshot) {
	c.Users = slices.Clone(c.Users)
	c.Groups = append(slices.Clone(c.Groups), store.Group{ID: plannedGroupID, DisplayName: "New approver group (planned)", IsAssignableToRole: true})
	c.GroupMembers = slices.Clone(c.GroupMembers)
	for i := 1; i <= 2; i++ {
		id := fmt.Sprintf("planned-approver-%d", i)
		c.Users = append(c.Users, store.User{ID: id, UserPrincipalName: id, DisplayName: fmt.Sprintf("Planned approver %d", i), AccountEnabled: true, UserType: "Member"})
		for _, transitive := range []bool{false, true} {
			c.GroupMembers = append(c.GroupMembers, store.GroupMember{GroupID: plannedGroupID, MemberID: id, Transitive: transitive, MemberType: "user"})
		}
	}
}

// Describe says a change in words, with names from the snapshot.
func Describe(snap *store.Snapshot, ch Change) string {
	names := map[string]string{}
	for _, u := range snap.Users {
		names[u.ID] = u.UserPrincipalName
	}
	for _, g := range snap.Groups {
		names[g.ID] = g.DisplayName
	}
	for _, sp := range snap.ServicePrincipals {
		names[sp.ID] = sp.DisplayName
		names[sp.AppID] = sp.DisplayName
	}
	for _, d := range snap.EntraRoleDefinitions {
		names[d.ID] = d.DisplayName
	}
	for _, d := range snap.IntuneRoleDefinitions {
		names[d.ID] = d.DisplayName
	}
	for _, p := range snap.MAAPolicies {
		names[p.ID] = p.DisplayName
	}
	name := func(id string) string {
		if n := names[id]; n != "" {
			return n
		}
		return id
	}
	switch ch.Kind {
	case RemoveIntuneAssignment:
		for _, a := range snap.IntuneRoleAssignments {
			if a.ID == ch.ID {
				var ms []string
				for _, m := range a.Members {
					ms = append(ms, name(m))
				}
				return fmt.Sprintf("Remove the Intune role assignment %q (%s for %s), or narrow its scope", a.DisplayName, name(a.RoleDefinitionID), strings.Join(ms, ", "))
			}
		}
	case MakeRoleEligible:
		for _, a := range snap.EntraRoleAssignments {
			if a.ID == ch.ID {
				return fmt.Sprintf("Make %s's standing %s assignment PIM-eligible", name(a.PrincipalID), name(a.RoleDefinitionID))
			}
		}
	case RemoveAppPermission:
		for _, a := range snap.AppRoleAssignments {
			if a.ID == ch.ID {
				return fmt.Sprintf("Remove %s from %s", a.PermissionName, name(a.PrincipalID))
			}
		}
	case RemoveMAAExclusion:
		pol, app, _ := strings.Cut(ch.ID, "/")
		return fmt.Sprintf("Remove %s from the exclusions of MAA policy %q", name(app), name(pol))
	case AddMAAPolicy:
		if ch.ApproverGroupID == NewApproverGroup {
			return fmt.Sprintf("Add a Multi Admin Approval access policy of type %s, approved by a new role-assignable group of at least two admins", ch.ID)
		}
		return fmt.Sprintf("Add a Multi Admin Approval access policy of type %s, approved by %s", ch.ID, name(ch.ApproverGroupID))
	}
	return ch.Key()
}

// WhatIf applies a hand-written change list in order and measures the state
// after each change, the same way Make proves its own steps.
func WhatIf(snap *store.Snapshot, cat *catalog.Catalog, changes []Change, threshold float64) (*Plan, error) {
	fo := findings.Options{Threshold: threshold}
	cur := findings.Analyze(snap, cat, fo)
	p := &Plan{Fleet: cur.Fleet.Devices, Threshold: threshold, Before: measure(cur), Candidates: len(changes)}
	for i := range changes {
		next, err := Apply(snap, changes[:i+1])
		if err != nil {
			return nil, err
		}
		a := findings.Analyze(next, cat, fo)
		ch := changes[i]
		ch.Summary = Describe(snap, ch)
		resolved, added := diff(cur, a)
		p.Steps = append(p.Steps, Step{Change: ch, After: measure(a), Resolved: resolved, Added: added})
		cur = a
	}
	p.Done = measure(cur).Unprotected == 0
	return p, nil
}
