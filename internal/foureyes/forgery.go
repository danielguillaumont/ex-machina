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

// ApproverGroup is a group named as approvers by at least one access policy.
type ApproverGroup struct {
	ID, Name string
	// Found is false when the group was not collected.
	Found                    bool
	RoleAssignable, Security bool
	// Policies are the access policies this group approves, in policy order.
	Policies []*Policy
	// Approvers are the direct user members (ADR-008 decision 4).
	Approvers []Approver
	// Adders can add members now: user owners and active holders of a
	// member power. One per principal, owners first, then by principal ID.
	Adders []Adder
	// Eligible hold a member power only through a PIM-eligible role.
	Eligible []Adder
}

// Approver is a direct user member of an approver group.
type Approver struct {
	ID      string
	Enabled bool
	// Human is false for agent users.
	Human bool
	// Methods are the registered authentication methods. Known is false
	// when no registration details were collected for the user.
	Methods []string
	Known   bool
}

// Adder can add members to an approver group.
type Adder struct {
	PrincipalID string
	// Owner is true for a group owner. Otherwise Power and Origin say how.
	Owner  bool
	Power  catalog.Power
	Origin reach.Origin
	// Member is true when the adder is a direct member (an approver).
	Member bool
}

// Via describes how the adder adds members, for finding details.
func (a Adder) Via() string {
	if a.Owner {
		return "group owner"
	}
	return fmt.Sprintf("%s through %s", a.Power, a.Origin.Name)
}

// Forger can create an account and make it an approver (EXM-F-012).
type Forger struct {
	PrincipalID string
	Group       *ApproverGroup
	// Create is the active grant of create_user.
	Create reach.Origin
	Add    Adder
}

// EligibleRole is a PIM-eligible role that would let a principal add
// approvers or change access policies (EXM-F-013).
type EligibleRole struct {
	PrincipalID string
	Role        string
	// Groups are the approver groups the role can add members to.
	Groups []*ApproverGroup
	// ManageMAA is true when the role can change access policies.
	ManageMAA bool
}

// forgery fills the approver-group part of r (ADR-008 decisions 3 to 9).
// It runs only when the tenant has access policies.
func (r *Result) forgery(snap *store.Snapshot, res *reach.Result) {
	if !r.HasPolicies() {
		return
	}
	groups := map[string]store.Group{}
	for _, g := range snap.Groups {
		groups[g.ID] = g
	}
	byID := map[string]*ApproverGroup{}
	for _, p := range r.Policies {
		for _, gid := range p.ApproverGroupIDs {
			ag := byID[gid]
			if ag == nil {
				g, ok := groups[gid]
				ag = &ApproverGroup{ID: gid, Name: g.DisplayName, Found: ok, RoleAssignable: g.IsAssignableToRole, Security: g.SecurityEnabled}
				if ag.Name == "" {
					ag.Name = gid
				}
				if !ok {
					r.Warnings = append(r.Warnings, fmt.Sprintf("MAA policy %s names approver group %s, which was not collected", p.Name, gid))
				}
				byID[gid] = ag
				r.Groups = append(r.Groups, ag)
			}
			if !slices.Contains(ag.Policies, p) {
				ag.Policies = append(ag.Policies, p)
			}
		}
		if len(p.ApproverGroupIDs) == 0 {
			r.Warnings = append(r.Warnings, fmt.Sprintf("MAA policy %s has no approver group", p.Name))
		}
	}
	sort.Slice(r.Groups, func(i, j int) bool {
		a, b := r.Groups[i], r.Groups[j]
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.ID < b.ID
	})

	r.approvers(snap, byID)
	r.adders(snap, res, groups)
	r.forgers(res)
	r.eligibleRoles(res)
}

func (r *Result) approvers(snap *store.Snapshot, byID map[string]*ApproverGroup) {
	users := map[string]store.User{}
	for _, u := range snap.Users {
		users[u.ID] = u
	}
	methods := map[string][]string{}
	for _, m := range snap.AuthMethods {
		methods[m.UserID] = m.MethodsRegistered
	}
	r.AuthMethodsCollected = len(snap.AuthMethods) > 0
	for _, m := range snap.GroupMembers {
		ag := byID[m.GroupID]
		if ag == nil || m.Transitive || m.MemberType != "user" {
			continue
		}
		u, ok := users[m.MemberID]
		if !ok {
			continue
		}
		ms, known := methods[u.ID]
		ag.Approvers = append(ag.Approvers, Approver{ID: u.ID, Enabled: u.AccountEnabled,
			Human: u.ODataType != model.ODataAgentUser, Methods: ms, Known: known})
	}
	for _, ag := range r.Groups {
		sort.Slice(ag.Approvers, func(i, j int) bool { return ag.Approvers[i].ID < ag.Approvers[j].ID })
		if r.AuthMethodsCollected {
			for _, a := range ag.Approvers {
				if a.Enabled && !a.Known {
					r.Warnings = append(r.Warnings, fmt.Sprintf("no authentication method registration details for approver %s", a.ID))
				}
			}
		}
	}
}

func (r *Result) adders(snap *store.Snapshot, res *reach.Result, groups map[string]store.Group) {
	for _, ag := range r.Groups {
		member := map[string]bool{}
		for _, a := range ag.Approvers {
			member[a.ID] = true
		}
		active := map[string]bool{}
		// Only a user owner can add members as itself (the Reach rule).
		for _, o := range snap.Owners {
			if o.ObjectID == ag.ID && o.ObjectKind == "group" && o.OwnerType == "user" && !active[o.OwnerID] {
				active[o.OwnerID] = true
				ag.Adders = append(ag.Adders, Adder{PrincipalID: o.OwnerID, Owner: true, Member: member[o.OwnerID]})
			}
		}
		sort.SliceStable(ag.Adders, func(i, j int) bool { return ag.Adders[i].PrincipalID < ag.Adders[j].PrincipalID })
		if !ag.Found {
			continue
		}
		powers := reach.MemberPowers(groups[ag.ID])
		var holders, eligible []Adder
		eligibleSeen := map[string]bool{}
		for _, p := range res.Principals {
			for _, g := range p.Holdings {
				if g.Power == "" || !slices.Contains(powers, g.Power) {
					continue
				}
				a := Adder{PrincipalID: p.ID, Power: g.Power, Origin: g.Origin, Member: member[p.ID]}
				if g.Origin.Eligible {
					if k := p.ID + "|" + g.Origin.Name; !eligibleSeen[k] {
						eligibleSeen[k] = true
						eligible = append(eligible, a)
					}
					continue
				}
				if !active[p.ID] {
					active[p.ID] = true
					holders = append(holders, a)
				}
			}
		}
		ag.Adders = append(ag.Adders, holders...)
		ag.Eligible = eligible
	}
}

// forgers finds principals that hold create_user actively and can add
// members to an approver group (ADR-008 decision 8).
func (r *Result) forgers(res *reach.Result) {
	for _, ag := range r.Groups {
		for _, a := range ag.Adders {
			p := res.Principal(a.PrincipalID)
			if p == nil {
				continue
			}
			for _, g := range p.Holdings {
				if g.Power == catalog.PowerCreateUser && !g.Origin.Eligible {
					r.Forgers = append(r.Forgers, Forger{PrincipalID: p.ID, Group: ag, Create: g.Origin, Add: a})
					break
				}
			}
		}
	}
}

// eligibleRoles groups PIM-eligible grants that would add approvers or
// change access policies by principal and role.
func (r *Result) eligibleRoles(res *reach.Result) {
	index := map[string]*EligibleRole{}
	get := func(pid, role string) *EligibleRole {
		k := pid + "|" + role
		if e := index[k]; e != nil {
			return e
		}
		e := &EligibleRole{PrincipalID: pid, Role: role}
		index[k] = e
		r.EligibleRoles = append(r.EligibleRoles, e)
		return e
	}
	for _, ag := range r.Groups {
		for _, a := range ag.Eligible {
			e := get(a.PrincipalID, a.Origin.Name)
			if !slices.Contains(e.Groups, ag) {
				e.Groups = append(e.Groups, ag)
			}
		}
	}
	for _, p := range res.Principals {
		for _, g := range p.Holdings {
			if g.Power == catalog.PowerManageMAA && g.Origin.Eligible {
				get(p.ID, g.Origin.Name).ManageMAA = true
			}
		}
	}
	sort.Slice(r.EligibleRoles, func(i, j int) bool {
		a, b := r.EligibleRoles[i], r.EligibleRoles[j]
		if a.PrincipalID != b.PrincipalID {
			return a.PrincipalID < b.PrincipalID
		}
		return a.Role < b.Role
	})
}

// CanForge reports whether principal id can supply its own approval for
// policy p: it is a forger of at least one of p's approver groups.
func (r *Result) CanForge(id string, p *Policy) (Forger, bool) {
	for _, f := range r.Forgers {
		if f.PrincipalID == id && slices.Contains(p.ApproverGroupIDs, f.Group.ID) {
			return f, true
		}
	}
	return Forger{}, false
}

// Policy returns the policy with the given ID, or nil.
func (r *Result) Policy(id string) *Policy {
	for _, p := range r.Policies {
		if p.ID == id {
			return p
		}
	}
	return nil
}
