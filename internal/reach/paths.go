package reach

import (
	"slices"
	"sort"

	"github.com/danielguillaumont/ex-machina/internal/catalog"
	"github.com/danielguillaumont/ex-machina/internal/model"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

// Options tunes the path search.
type Options struct {
	// MaxDepth is the most escalation hops (CanBecome, CanAddMember,
	// CanGrant) in a path. Default 4 (BUILD_PLAN.md §1.9).
	MaxDepth int
	// Alternatives is how many paths are kept per (principal, capability)
	// after the shortest. Default 3.
	Alternatives int
}

func (o Options) withDefaults() Options {
	if o.MaxDepth <= 0 {
		o.MaxDepth = 4
	}
	if o.Alternatives < 0 {
		o.Alternatives = 0
	} else if o.Alternatives == 0 {
		o.Alternatives = 3
	}
	return o
}

// Step is one edge of a path.
type Step struct {
	Kind model.EdgeKind
	From string // node ID
	To   string // node ID
	Via  string // the role, permission or power that allows the step
}

// Path is one way a principal can use a capability.
type Path struct {
	Capability model.Capability
	// Steps lead from the principal to the role or permission that holds
	// the capability. The capability edge itself is not a step.
	Steps       []Step
	Devices     Set
	DeviceCount int
	Personal    int
	Escalation  bool // the path uses CanBecome, CanAddMember or CanGrant
	// Hops is the number of escalation hops (0 for a direct path, at most
	// Options.MaxDepth). One hop can take several steps.
	Hops                  int
	RequiresPIMActivation bool
	RequiresHumanSignIn   bool
	Standing              bool // no PIM activation, now or earlier
	ProtectedBy           []string
	Score                 float64
}

// Principal is the Reach result for one principal.
type Principal struct {
	ID   string
	Name string // UPN for users, display name otherwise
	Kind model.NodeKind
	User bool // signs in as a user; false means app-only
	// Holdings are the grants the principal holds without escalation.
	Holdings []Grant
	// Direct sums Holdings per capability.
	Direct map[model.Capability]*Reach
	// Any is the union of devices per capability over every path found,
	// direct holdings included.
	Any map[model.Capability]Set
	// Paths are the shortest path and up to Options.Alternatives more per
	// capability, in breadth-first order.
	Paths map[model.Capability][]Path
}

// Result is the Reach analysis of one snapshot.
type Result struct {
	Fleet      *Fleet
	Principals []*Principal // sorted by ID
	Warnings   []string
	// Grants are the grants each holder holds directly (exports use them).
	Grants *Grants

	protection map[model.Capability][]string
	excluded   map[string]map[string]bool
}

// ProtectedBy returns the IDs of the MAA policies that cover capability c
// when used through origin o. Exclusions remove a policy only for app-only
// calls (docs/methodology.md section 4).
func (r *Result) ProtectedBy(c model.Capability, o Origin) []string {
	return protectedBy(r.protection, r.excluded, c, o)
}

// Principal returns the result for id, or nil.
func (r *Result) Principal(id string) *Principal {
	i := sort.Search(len(r.Principals), func(i int) bool { return r.Principals[i].ID >= id })
	if i < len(r.Principals) && r.Principals[i].ID == id {
		return r.Principals[i]
	}
	return nil
}

// Analyze runs Reach over snap: device counting, grants, escalation paths
// and scores (docs/methodology.md sections 2 to 5).
func Analyze(snap *store.Snapshot, cat *catalog.Catalog, opts Options) *Result {
	a := newAnalyzer(snap, cat, opts.withDefaults())
	res := &Result{Fleet: a.fleet, Grants: a.grants, protection: a.protection, excluded: a.excluded}
	for _, u := range snap.Users {
		res.Principals = append(res.Principals, a.principal(u.ID, u.UserPrincipalName, model.KindUser, true))
	}
	for _, sp := range snap.ServicePrincipals {
		res.Principals = append(res.Principals, a.principal(sp.ID, sp.DisplayName, spKind(sp), false))
	}
	sort.Slice(res.Principals, func(i, j int) bool { return res.Principals[i].ID < res.Principals[j].ID })
	res.Warnings = a.grants.Warnings()
	return res
}

func spKind(sp store.ServicePrincipal) model.NodeKind {
	switch {
	case sp.ODataType == model.ODataAgentIdentity || sp.ServicePrincipalType == model.SPTypeServiceIdentity:
		return model.KindAgentIdentity
	case sp.ServicePrincipalType == model.SPTypeManagedIdentity:
		return model.KindManagedIdentity
	}
	return model.KindServicePrincipal
}

type analyzer struct {
	cat        *catalog.Catalog
	opts       Options
	fleet      *Fleet
	grants     *Grants
	protection map[model.Capability][]string // capability -> MAA policy IDs
	// excluded holds, per MAA policy, the service principals excluded from
	// it. Exclusions apply only to app-only calls (methodology section 4).
	excluded map[string]map[string]bool

	// at caches what each position holds; it does not depend on the
	// principal the search started from.
	at map[position]*held

	escalation
}

type held struct {
	grants []Grant
	byCap  map[model.Capability]*Reach
	powers map[catalog.Power]Origin
}

func newAnalyzer(snap *store.Snapshot, cat *catalog.Catalog, opts Options) *analyzer {
	fleet := NewFleet(snap)
	a := &analyzer{cat: cat, opts: opts, fleet: fleet, grants: BuildGrants(snap, fleet, cat),
		protection: map[model.Capability][]string{}, excluded: map[string]map[string]bool{}, at: map[position]*held{}}
	spByAppID := map[string]string{}
	for _, sp := range snap.ServicePrincipals {
		spByAppID[sp.AppID] = sp.ID
	}
	for _, x := range snap.MAAExclusions {
		if a.excluded[x.PolicyID] == nil {
			a.excluded[x.PolicyID] = map[string]bool{}
		}
		if sp, ok := spByAppID[x.AppID]; ok {
			a.excluded[x.PolicyID][sp] = true
		}
	}
	for _, c := range model.Capabilities {
		types := cat.Protection(c)
		for _, p := range snap.MAAPolicies {
			if slices.Contains(types, p.PolicyType) {
				a.protection[c] = append(a.protection[c], p.ID)
			}
		}
		sort.Strings(a.protection[c])
	}
	a.indexEscalation(snap)
	return a
}

// A position is where a path stands: acting as a principal, as a member of
// a group the actor joined, or holding a role the actor assigned itself.
type position struct {
	kind byte // 'p' principal, 'g' joined group, 'v' self-assigned grant
	id   string
	user bool // the actor signs in as a user (Intune roles apply)
}

type state struct {
	at         position
	actor      string // node acting at this position
	parent     *state
	hop        []Step // the steps from parent to here
	depth      int
	pim        bool // an earlier step needs PIM activation
	activated  bool // an earlier step relies on a PIM-activated assignment
	human      bool // a human signs in somewhere on the path
	escalation bool
}

// steps returns the path's steps from the start to s.
func (s *state) steps() []Step {
	n := 0
	for x := s; x != nil; x = x.parent {
		n += len(x.hop)
	}
	out := make([]Step, n)
	for x := s; x != nil; x = x.parent {
		n -= len(x.hop)
		copy(out[n:], x.hop)
	}
	return out
}

func (a *analyzer) holdings(at position) *held {
	if h, ok := a.at[at]; ok {
		return h
	}
	h := &held{}
	if at.kind == 'v' {
		h.grants = a.virtual[at.id]
	} else {
		h.grants = a.grants.Holdings(at.id, at.user)
	}
	h.byCap = ByCapability(h.grants)
	h.powers = powerOrigins(h.grants)
	a.at[at] = h
	return h
}

func (a *analyzer) principal(id, name string, kind model.NodeKind, user bool) *Principal {
	p := &Principal{ID: id, Name: name, Kind: kind, User: user,
		Any: map[model.Capability]Set{}, Paths: map[model.Capability][]Path{}}
	start := &state{at: position{'p', id, user}, actor: id, human: user}
	h := a.holdings(start.at)
	p.Holdings, p.Direct = h.grants, h.byCap

	seen := map[position]bool{start.at: true}
	queue := []*state{start}
	for len(queue) > 0 {
		s := queue[0]
		queue = queue[1:]
		hold := a.holdings(s.at)
		a.collect(p, s, hold)
		if s.depth < a.opts.MaxDepth {
			queue = append(queue, a.next(s, hold, seen)...)
		}
	}
	return p
}

// collect records the capabilities held at s.
func (a *analyzer) collect(p *Principal, s *state, hold *held) {
	for _, c := range model.Capabilities {
		r := hold.byCap[c]
		if r == nil {
			continue
		}
		if p.Any[c].Len() < a.fleet.Size() {
			p.Any[c] = p.Any[c].Union(r.Devices)
		}
		for _, t := range a.tiers(p, c, r) {
			if len(p.Paths[c]) > a.opts.Alternatives {
				break
			}
			o := t.origin
			steps := s.steps()
			if s.at.kind != 'v' {
				node := s.at.id
				if o.Holder != node {
					steps = append(steps, Step{Kind: model.EdgeMemberOf, From: node, To: o.Holder})
				}
				steps = append(steps, Step{Kind: holdKind(o), From: o.Holder, To: o.RoleID, Via: o.Name})
			}
			path := Path{Capability: c, Steps: steps, Devices: t.devices, Escalation: s.escalation, Hops: s.depth,
				RequiresPIMActivation: s.pim || t.rank == rankEligible, RequiresHumanSignIn: s.human,
				ProtectedBy: t.protectedBy}
			path.Standing = !path.RequiresPIMActivation && !s.activated && t.rank == rankStanding
			path.DeviceCount, path.Personal = a.fleet.Count(t.devices)
			path.Score = Score(a.cat.Weights, path, a.fleet.Size())
			p.Paths[c] = append(p.Paths[c], path)
		}
	}
}

// Origin ranks: what using an origin needs. Lower is easier.
const (
	rankStanding  = iota // no PIM activation, now or earlier
	rankActivated        // active through an earlier PIM activation
	rankEligible         // needs a PIM activation
)

func originRank(o Origin) int {
	switch {
	case o.Standing():
		return rankStanding
	case !o.Eligible:
		return rankActivated
	}
	return rankEligible
}

// tier is what a principal can do with capability c using every origin up
// to one rank: the devices and protection of those origins together.
type tier struct {
	rank        int
	origin      Origin // the origin the path's steps show
	devices     Set
	protectedBy []string
}

// tiers splits the origins of capability c by rank. Each tier holds the
// devices of its own and every easier rank, so a standing path reports only
// what standing access reaches. A tier is kept only if it reaches more
// devices than the tier before. Protection is the policies that cover every
// origin in the tier: the principal picks the origin with the least
// protection (an excluded app permission bypasses a policy that still
// covers its Entra role).
func (a *analyzer) tiers(p *Principal, c model.Capability, r *Reach) []tier {
	var out []tier
	var devices Set
	var prot []string
	first := true
	for rank := rankStanding; rank <= rankEligible; rank++ {
		var rep Origin
		repN, repProt := -1, 0
		for i, o := range r.Origins {
			if originRank(o) != rank {
				continue
			}
			ps := a.protectedBy(c, a.actingOrigin(p, o))
			if first {
				prot, first = ps, false
			} else {
				prot = intersect(prot, ps)
			}
			devices = devices.Union(r.OriginDevices[i])
			// The steps show the origin reaching the most devices; on a tie,
			// the less protected one, which is the one the principal uses.
			n := r.OriginDevices[i].Len()
			if n > repN || (n == repN && len(ps) < repProt) {
				rep, repN, repProt = o, n, len(ps)
			}
		}
		if repN < 0 {
			continue // no origin of this rank
		}
		if len(out) > 0 && devices.Len() == out[len(out)-1].devices.Len() {
			continue // reaches nothing more than the tier before
		}
		out = append(out, tier{rank: rank, origin: rep, devices: devices, protectedBy: slices.Clone(prot)})
	}
	return out
}

// actingOrigin is the origin as the principal uses it. A Graph app
// permission granted through escalation is granted to the principal itself
// (selfGrants), so an exclusion of that principal applies to it.
func (a *analyzer) actingOrigin(p *Principal, o Origin) Origin {
	if o.Kind == OriginAppPermission && o.Holder == GrantAppPermissionID {
		o.Holder = p.ID
	}
	return o
}

// intersect returns the IDs in both a and b, in a's order.
func intersect(a, b []string) []string {
	var out []string
	for _, x := range a {
		if slices.Contains(b, x) {
			out = append(out, x)
		}
	}
	return out
}

// protectedBy returns the MAA policies that protect capability c when used
// through origin o. A policy does not protect an app permission held by a
// service principal excluded from it: "Excluding an application bypasses
// MAA protection for the affected resource type", for app-only calls.
func (a *analyzer) protectedBy(c model.Capability, o Origin) []string {
	return protectedBy(a.protection, a.excluded, c, o)
}

func protectedBy(protection map[model.Capability][]string, excluded map[string]map[string]bool, c model.Capability, o Origin) []string {
	all := protection[c]
	if o.Kind != OriginAppPermission {
		return all
	}
	var out []string
	for _, id := range all {
		if !excluded[id][o.Holder] {
			out = append(out, id)
		}
	}
	return out
}

func holdKind(o Origin) model.EdgeKind {
	switch o.Kind {
	case OriginEntraRole:
		if o.Eligible {
			return model.EdgeEligibleForEntraRole
		}
		return model.EdgeHasEntraRole
	case OriginIntuneRole:
		return model.EdgeHasIntuneRole
	}
	return model.EdgeHasAppPermission
}

// best picks the origin a path relies on: standing first, then active
// through PIM, then eligible.
func best(origins []Origin) Origin {
	b := origins[0]
	for _, o := range origins[1:] {
		if originRank(o) < originRank(b) {
			b = o
		}
	}
	return b
}

// powerOrigins returns the best origin of every power in hold.
func powerOrigins(hold []Grant) map[catalog.Power]Origin {
	all := map[catalog.Power][]Origin{}
	for _, g := range hold {
		if g.Power != "" {
			all[g.Power] = append(all[g.Power], g.Origin)
		}
	}
	out := map[catalog.Power]Origin{}
	for p, os := range all {
		out[p] = best(os)
	}
	return out
}
