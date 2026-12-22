// Package findings turns analysis results into stable, documented findings
// (BUILD_PLAN.md §1.11). Each finding ID has a page in docs/findings/.
//
// Findings are derived only from a snapshot and the catalogs, so the same
// snapshot always gives the same findings.
package findings

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/danielguillaumont/ex-machina/internal/catalog"
	"github.com/danielguillaumont/ex-machina/internal/condaccess"
	"github.com/danielguillaumont/ex-machina/internal/model"
	"github.com/danielguillaumont/ex-machina/internal/reach"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

// Reach finding IDs (catalogs/findings.yaml).
const (
	ReachUnprotected   = "EXM-R-001"
	ReachAppOnly       = "EXM-R-002"
	ReachEscalation    = "EXM-R-003"
	ReachPersonal      = "EXM-R-004"
	ReachStandingAdmin = "EXM-R-005"
	ReachBroadScope    = "EXM-R-006"
	ReachAgent         = "EXM-R-007"
	ReachTokenWrite    = "EXM-R-008" //nolint:gosec // a finding ID, not a credential
	ReachAdminMFA      = "EXM-R-009"
	ReachTier0Device   = "EXM-R-010"
	ReachPipeline      = "EXM-R-011"
	ReachPIMNoApproval = "EXM-R-012"
	ReachDormant       = "EXM-R-013"
	ReachDeviceSecrets = "EXM-R-014" //nolint:gosec // a finding ID, not a credential
	ReachNoRebuild     = "EXM-R-015"
)

// Finding is one reported risk. Principal, Capability, Role and Target
// identify it; the other fields explain it. Tenant-wide findings (MAA
// coverage) have no principal.
type Finding struct {
	ID           string `json:"id"`
	Title        string `json:"title"`
	Severity     string `json:"severity"`
	Experimental bool   `json:"experimental,omitempty"`
	// Principal is a UPN or display name. For EXM-R-006 it is the Intune
	// role assignment; for EXM-R-008, the collecting identity.
	Principal     string `json:"principal"`
	PrincipalID   string `json:"principalId,omitempty"`
	PrincipalKind string `json:"principalKind,omitempty"`
	Capability    string `json:"capability,omitempty"`
	Role          string `json:"role,omitempty"`
	// Target is the group or MAA policy a Four Eyes finding is about, or
	// the other approver of a pair (EXM-F-020).
	Target   string  `json:"target,omitempty"`
	Devices  *int    `json:"devices,omitempty"`
	Personal *int    `json:"personal,omitempty"`
	Score    float64 `json:"score,omitempty"`
	Detail   string  `json:"detail"`
	Paths    []Path  `json:"paths,omitempty"`
}

// Path is a reach.Path with node names resolved, for reports.
type Path struct {
	Capability            string   `json:"capability"`
	Steps                 []Step   `json:"steps"`
	Devices               int      `json:"devices"`
	Personal              int      `json:"personal"`
	Hops                  int      `json:"hops"`
	RequiresPIMActivation bool     `json:"requiresPIMActivation"`
	RequiresHumanSignIn   bool     `json:"requiresHumanSignIn"`
	Standing              bool     `json:"standing"`
	ProtectedBy           []string `json:"protectedBy"`
	Score                 float64  `json:"score"`
}

// Step is one edge of a Path.
type Step struct {
	Kind     string `json:"kind"`
	From     string `json:"from"`
	FromName string `json:"fromName"`
	To       string `json:"to"`
	ToName   string `json:"toName"`
	Via      string `json:"via,omitempty"`
}

// Options tunes finding thresholds.
type Options struct {
	// Threshold is the EXM-R-001 fleet share in percent.
	Threshold float64
}

// Reach derives the EXM-R findings from a snapshot and its Reach result
// (docs/findings/EXM-R-*.md).
func Reach(snap *store.Snapshot, res *reach.Result, cat *catalog.Catalog, opts Options) []Finding {
	d := &deriver{snap: snap, res: res, cat: cat, opts: opts, names: names(snap), agents: model.AgentSources(snap)}
	for _, p := range res.Principals {
		d.unprotected(p)
		d.adminMFA(p)
		d.appOnly(p)
		d.escalation(p)
		d.personal(p)
		d.standingAdmin(p)
		d.agent(p)
		d.tier0Device(p)
		d.pipeline(p)
		d.pimApproval(p)
		d.dormant(p)
	}
	d.broadScope()
	d.tokenWrite()
	d.deviceSecrets()
	d.rebuild()
	sort.Slice(d.out, func(i, j int) bool { return less(d.out[i], d.out[j]) })
	return d.out
}

func less(a, b Finding) bool {
	if a.ID != b.ID {
		return a.ID < b.ID
	}
	if a.Principal != b.Principal {
		return a.Principal < b.Principal
	}
	if a.Capability != b.Capability {
		return a.Capability < b.Capability
	}
	if a.Role != b.Role {
		return a.Role < b.Role
	}
	return a.Target < b.Target
}

type deriver struct {
	snap  *store.Snapshot
	res   *reach.Result
	cat   *catalog.Catalog
	opts  Options
	names map[string]string
	// agents maps agent principals to model.AgentSourceDocumented or
	// model.AgentSourceDeclared.
	agents map[string]string
	// ca is built on first use, and only when Conditional Access was
	// collected.
	ca *condaccess.Index
	// tier0 maps Tier 0 admins to their roles (EXM-R-010), built on first
	// use.
	tier0 map[string][]string
	out   []Finding
}

func (d *deriver) add(id string, f Finding) {
	def := d.cat.Findings[id]
	f.ID, f.Title, f.Severity, f.Experimental = id, def.Title, def.Severity, def.Experimental
	d.out = append(d.out, f)
}

func (d *deriver) forPrincipal(p *reach.Principal) Finding {
	return Finding{Principal: p.Name, PrincipalID: p.ID, PrincipalKind: string(p.Kind)}
}

func intp(n int) *int { return &n }

// destructive lists the capabilities that destroy or remove devices.
func destructive() []model.Capability {
	var out []model.Capability
	for _, c := range model.Capabilities {
		if c.DeviceDestroying() {
			out = append(out, c)
		}
	}
	return out
}

// paths converts the kept paths of p for c that match keep.
func (d *deriver) paths(p *reach.Principal, c model.Capability, keep func(reach.Path) bool) ([]Path, float64) {
	var out []Path
	best := 0.0
	for _, rp := range p.Paths[c] {
		if !keep(rp) {
			continue
		}
		out = append(out, d.path(rp))
		best = max(best, rp.Score)
	}
	return out, best
}

// path converts a reach.Path, resolving node names.
func (d *deriver) path(rp reach.Path) Path {
	path := Path{Capability: string(rp.Capability), Devices: rp.DeviceCount, Personal: rp.Personal, Hops: rp.Hops,
		RequiresPIMActivation: rp.RequiresPIMActivation, RequiresHumanSignIn: rp.RequiresHumanSignIn,
		Standing: rp.Standing, ProtectedBy: append([]string{}, rp.ProtectedBy...), Score: rp.Score}
	for _, s := range rp.Steps {
		path.Steps = append(path.Steps, Step{Kind: string(s.Kind), From: s.From, FromName: d.name(s.From),
			To: s.To, ToName: d.name(s.To), Via: s.Via})
	}
	return path
}

func direct(rp reach.Path) bool    { return !rp.Escalation }
func escalated(rp reach.Path) bool { return rp.Escalation }

// protected reports whether every direct path to c is covered by an MAA
// policy. The principal uses whichever origin is least protected, so one
// uncovered direct path (an excluded app permission, say) is enough.
func (d *deriver) protected(p *reach.Principal, c model.Capability) bool {
	n := 0
	for _, rp := range p.Paths[c] {
		if !direct(rp) {
			continue
		}
		if len(rp.ProtectedBy) == 0 {
			return false
		}
		n++
	}
	return n > 0
}

// EXM-R-001: holds wipe, retire or delete directly over at least the
// threshold share of the fleet, and no MAA policy covers the action.
func (d *deriver) unprotected(p *reach.Principal) {
	fleet := d.res.Fleet.Size()
	if fleet == 0 {
		return
	}
	for _, c := range destructive() {
		r := p.Direct[c]
		if r == nil || d.protected(p, c) {
			continue
		}
		n, personal := d.res.Fleet.Count(r.Devices)
		if float64(n)*100 < d.opts.Threshold*float64(fleet) {
			continue
		}
		f := d.forPrincipal(p)
		f.Capability, f.Devices, f.Personal = string(c), intp(n), intp(personal)
		f.Paths, f.Score = d.paths(p, c, direct)
		if excluded := d.excludedFrom(p, c); len(excluded) > 0 {
			// Wording approved by the repo owner (2026-12-01).
			f.Detail = fmt.Sprintf("Excluded from approval: %s can %s %d devices (%d personal) with no second approver, because %s as an exclusion.",
				p.Name, verb(c), n, personal, policyList(excluded))
		} else {
			f.Detail = fmt.Sprintf("%s can %s %d of %d devices (%s), %d of them personal, and no Multi Admin Approval policy covers %s.",
				p.Name, c, n, fleet, Percent(n, fleet), personal, c)
		}
		d.add(ReachUnprotected, f)
	}
}

// verb is what a principal does to devices with capability c, for details:
// "wipe", "run Remediations on", "deploy apps to".
func verb(c model.Capability) string {
	switch {
	case c.IsScript():
		return "run " + c.Label() + " on"
	case c == model.CapDeployApp:
		return "deploy apps to"
	case c == model.CapChangeRBAC:
		return "change Intune RBAC for"
	}
	return string(c)
}

// excludedFrom returns the names of the MAA policies that cover c but list
// app-only principal p as an exclusion. Exclusions apply only to app-only
// calls (docs/methodology.md section 4), so it is empty for users.
func (d *deriver) excludedFrom(p *reach.Principal, c model.Capability) []string {
	if p.User {
		return nil
	}
	appID := ""
	for _, sp := range d.snap.ServicePrincipals {
		if sp.ID == p.ID {
			appID = sp.AppID
		}
	}
	types := d.cat.Protection(c)
	var out []string
	for _, pol := range d.snap.MAAPolicies {
		if !slices.Contains(types, pol.PolicyType) {
			continue
		}
		for _, x := range d.snap.MAAExclusions {
			if x.PolicyID == pol.ID && x.AppID == appID && appID != "" {
				out = append(out, pol.DisplayName)
			}
		}
	}
	return out
}

// policyList names MAA policies with the verb, for details: MAA policy
// "A" lists it, or MAA policies "A" and "B" list it.
func policyList(names []string) string {
	if len(names) == 1 {
		return maaPolicies(names) + " lists it"
	}
	return maaPolicies(names) + " list it"
}

// maaPolicies names MAA policies for details: MAA policy "A", or MAA
// policies "A", "B" and "C".
func maaPolicies(names []string) string {
	q := make([]string, len(names))
	for i, n := range names {
		q[i] = fmt.Sprintf("%q", n)
	}
	if len(q) == 1 {
		return "MAA policy " + q[0]
	}
	return "MAA policies " + strings.Join(q[:len(q)-1], ", ") + " and " + q[len(q)-1]
}

// EXM-R-002: an app-only identity holds a destructive capability directly.
func (d *deriver) appOnly(p *reach.Principal) {
	if p.User {
		return
	}
	for _, c := range destructive() {
		r := p.Direct[c]
		if r == nil {
			continue
		}
		n, personal := d.res.Fleet.Count(r.Devices)
		empty := d.res.Fleet.Size() == 0
		if n == 0 && !empty {
			continue
		}
		f := d.forPrincipal(p)
		f.Capability, f.Devices, f.Personal = string(c), intp(n), intp(personal)
		f.Paths, f.Score = d.paths(p, c, direct)
		f.Detail = fmt.Sprintf("%s is an app-only identity. Anyone holding its credentials can %s %d devices (%d personal) without signing in.",
			p.Name, c, n, personal)
		if empty {
			// A tenant with no managed devices yet: the grant still stands
			// and reaches every device enrolled later in its scope (ADR-038).
			f.Detail = fmt.Sprintf("%s is an app-only identity that holds %s. The tenant has no managed devices yet, so it reaches none today, but anyone holding its credentials will be able to %s the devices enrolled later in its scope without signing in.",
				p.Name, c, c)
		}
		d.add(ReachAppOnly, f)
	}
}

// EXM-R-003: escalation reaches devices that direct holdings do not.
func (d *deriver) escalation(p *reach.Principal) {
	for _, c := range destructive() {
		var held reach.Set
		if r := p.Direct[c]; r != nil {
			held = r.Devices
		}
		all := p.Any[c]
		if all.Union(held).Equal(held) {
			continue
		}
		n, personal := d.res.Fleet.Count(all)
		heldN, _ := d.res.Fleet.Count(held)
		f := d.forPrincipal(p)
		f.Capability, f.Devices, f.Personal = string(c), intp(n), intp(personal)
		f.Paths, f.Score = d.paths(p, c, escalated)
		f.Detail = fmt.Sprintf("%s can give itself the power to %s %d devices (%d personal), in %s at the shortest. It can %s %d devices today.",
			p.Name, c, n, personal, hops(minHops(p.Paths[c])), c, heldN)
		d.add(ReachEscalation, f)
	}
}

// EXM-R-004: personal devices inside any destructive reach, direct or not.
func (d *deriver) personal(p *reach.Principal) {
	var all reach.Set
	var paths []Path
	score := 0.0
	for _, c := range destructive() {
		all = all.Union(p.Any[c])
		ps, s := d.paths(p, c, func(rp reach.Path) bool { return rp.Personal > 0 })
		paths = append(paths, ps...)
		score = max(score, s)
	}
	n, personal := d.res.Fleet.Count(all)
	if personal == 0 {
		return
	}
	f := d.forPrincipal(p)
	f.Devices, f.Personal, f.Paths, f.Score = intp(n), intp(personal), paths, score
	f.Detail = fmt.Sprintf("%s can wipe, retire or delete %d personal devices (of %d devices in reach). Personal devices hold employees' own data.",
		p.Name, personal, n)
	d.add(ReachPersonal, f)
}

// EXM-R-005: a standing (non-PIM) assignment of a role listed in the
// finding's catalog entry, held directly or through a group.
func (d *deriver) standingAdmin(p *reach.Principal) {
	roles := d.cat.Findings[ReachStandingAdmin].Roles
	template := map[string]string{}
	for _, def := range d.snap.EntraRoleDefinitions {
		template[model.EntraRoleID(def.ID)] = def.TemplateID
	}
	seen := map[string]bool{}
	for _, g := range p.Holdings {
		o := g.Origin
		if o.Kind != reach.OriginEntraRole || !o.Standing() || !slices.Contains(roles, template[o.RoleID]) || seen[o.Name] {
			continue
		}
		seen[o.Name] = true
		f := d.forPrincipal(p)
		f.Role = o.Name
		via := ""
		if o.Holder != p.ID {
			via = " through the group " + d.name(o.Holder)
		}
		f.Detail = fmt.Sprintf("%s holds %s permanently%s. It needs no PIM activation, approval or time limit.", p.Name, o.Name, via)
		d.add(ReachStandingAdmin, f)
	}
}

// EXM-R-006: an Intune role assignment scoped to all devices or all users
// whose role grants a capability.
func (d *deriver) broadScope() {
	defs := map[string]store.IntuneRoleDefinition{}
	for _, def := range d.snap.IntuneRoleDefinitions {
		defs[def.ID] = def
	}
	for _, a := range d.snap.IntuneRoleAssignments {
		switch a.ScopeType {
		case reach.ScopeAllDevices, reach.ScopeAllLicensedUsers, reach.ScopeAllDevicesAndLicensedUser:
		default:
			continue
		}
		def := defs[a.RoleDefinitionID]
		caps, _ := d.cat.IntuneGrants(def.AllowedActions)
		if len(caps) == 0 {
			continue
		}
		n, personal := d.res.Fleet.Count(d.res.Fleet.ForAssignment(a))
		name := a.DisplayName
		if name == "" {
			name = a.ID
		}
		var cs []string
		for _, c := range caps {
			cs = append(cs, string(c))
		}
		f := Finding{Principal: name, PrincipalID: a.ID, PrincipalKind: "IntuneRoleAssignment", Devices: intp(n), Personal: intp(personal)}
		f.Detail = fmt.Sprintf("The Intune role assignment %s gives %s (%s) with scope %s, which reaches %d devices (%d personal). Scope it to device groups instead.",
			name, def.DisplayName, strings.Join(cs, ", "), a.ScopeType, n, personal)
		if d.res.Fleet.Size() == 0 {
			f.Detail = fmt.Sprintf("The Intune role assignment %s gives %s (%s) with scope %s, which will reach every device enrolled later (the tenant has none today). Scope it to device groups instead.",
				name, def.DisplayName, strings.Join(cs, ", "), a.ScopeType)
		}
		d.add(ReachBroadScope, f)
	}
}

// EXM-R-008: the identity that collected the snapshot can write.
func (d *deriver) tokenWrite() {
	for _, t := range d.snap.TokenAudits {
		if len(t.WritePermissions) == 0 {
			continue
		}
		f := Finding{Principal: t.Principal, PrincipalKind: "CollectingIdentity"}
		f.Detail = fmt.Sprintf("The identity that collected this snapshot holds write permissions: %s. Ex Machina only reads; use an identity with the read permissions in docs/permissions.md.",
			strings.Join(t.WritePermissions, ", "))
		d.add(ReachTokenWrite, f)
	}
}

// minHops is the fewest escalation hops on any kept escalation path.
func minHops(ps []reach.Path) int {
	best := 0
	for _, p := range ps {
		if p.Escalation && (best == 0 || p.Hops < best) {
			best = p.Hops
		}
	}
	return best
}

func hops(n int) string {
	if n == 1 {
		return "1 step"
	}
	return fmt.Sprintf("%d steps", n)
}

// Percent formats n of the total as a share for people to read: whole
// numbers have no decimals ("100%"), others one decimal ("37.5%"). 0 of 0
// is "0%". Format approved by the repo owner (2026-12-01); the reports use
// it too, so a share reads the same everywhere.
func Percent(n, of int) string {
	if of == 0 {
		return "0%"
	}
	return strings.TrimSuffix(fmt.Sprintf("%.1f", float64(n)*100/float64(of)), ".0") + "%"
}

// names maps node IDs in paths to readable names.
func names(snap *store.Snapshot) map[string]string {
	out := map[string]string{
		reach.NewUserID:            "a new user",
		reach.GrantEntraRoleID:     "any Entra role",
		reach.GrantAppPermissionID: "any Graph app permission",
		reach.GrantIntuneRoleID:    "any Intune role",
	}
	for _, u := range snap.Users {
		out[u.ID] = u.UserPrincipalName
	}
	for _, g := range snap.Groups {
		out[g.ID] = g.DisplayName
	}
	for _, sp := range snap.ServicePrincipals {
		out[sp.ID] = sp.DisplayName
	}
	for _, a := range snap.Applications {
		out[a.ID] = a.DisplayName
	}
	for _, r := range snap.EntraRoleDefinitions {
		out[model.EntraRoleID(r.ID)] = r.DisplayName
	}
	for _, r := range snap.IntuneRoleDefinitions {
		out[model.IntuneRoleID(r.ID)] = r.DisplayName
	}
	return out
}

func (d *deriver) name(id string) string {
	if n, ok := d.names[id]; ok && n != "" {
		return n
	}
	return id
}
