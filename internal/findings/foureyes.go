package findings

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/danielguillaumont/ex-machina/internal/catalog"
	"github.com/danielguillaumont/ex-machina/internal/foureyes"
	"github.com/danielguillaumont/ex-machina/internal/model"
	"github.com/danielguillaumont/ex-machina/internal/reach"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

// Four Eyes finding IDs (catalogs/findings.yaml). Every one is modelled in
// Session 1 (ADR-008).
const (
	FourEyesNoDeviceActions = "EXM-F-001"
	FourEyesNoScripts       = "EXM-F-002"
	FourEyesNoApps          = "EXM-F-003"
	FourEyesNoRBAC          = "EXM-F-004"
	FourEyesNoPolicyChanges = "EXM-F-005"
	FourEyesExclusion       = "EXM-F-006"
	FourEyesScriptGap       = "EXM-F-007"
	FourEyesOutsideAdder    = "EXM-F-010"
	FourEyesNotRoleAssign   = "EXM-F-011"
	FourEyesOwnSecondKey    = "EXM-F-012"
	FourEyesEligible        = "EXM-F-013"
	FourEyesWeakMFA         = "EXM-F-014"
	FourEyesFewApprovers    = "EXM-F-015"
	FourEyesForgedKey       = "EXM-F-016"
	FourEyesTakeover        = "EXM-F-017"
)

// minApprovers is the EXM-F-015 minimum: an approver cannot approve their
// own request, so one approver cannot cover for themselves.
const minApprovers = 2

// coverageChecks maps each coverage finding to the capabilities it checks.
// EXM-F-001 is raised once per uncovered capability (ADR-008 decision 1).
// Scripts are checked by channel in scripts (ADR-009).
var coverageChecks = []struct {
	id   string
	caps []model.Capability
}{
	{FourEyesNoDeviceActions, []model.Capability{model.CapWipe, model.CapRetire, model.CapDelete}},
	{FourEyesNoApps, []model.Capability{model.CapDeployApp}},
	{FourEyesNoRBAC, []model.Capability{model.CapChangeRBAC}},
}

// FourEyes derives the EXM-F findings from the Reach result and the Four
// Eyes model.
func FourEyes(snap *store.Snapshot, res *reach.Result, fe *foureyes.Result, cat *catalog.Catalog, opts Options) []Finding {
	d := &deriver{snap: snap, res: res, cat: cat, opts: opts, names: names(snap)}
	d.coverage(fe)
	d.scripts(fe)
	d.exclusions(fe)
	for _, g := range fe.Groups {
		d.outsideAdders(g)
		d.notRoleAssignable(g)
		d.weakMFA(g, fe)
		d.fewApprovers(g)
	}
	d.ownSecondKey(fe)
	d.eligible(fe)
	d.forgedKey(fe)
	d.takeover(fe)
	d.approvals(approvalHistory(snap, d.name))
	d.approvalPairs(snap)
	sort.Slice(d.out, func(i, j int) bool { return less(d.out[i], d.out[j]) })
	return d.out
}

// EXM-F-001..005: actions no access policy covers.
func (d *deriver) coverage(fe *foureyes.Result) {
	for _, check := range coverageChecks {
		for _, c := range check.caps {
			if len(fe.CoveredBy(c)) > 0 {
				continue
			}
			holders := d.holders(c)
			f := Finding{Capability: string(c), PrincipalKind: "Tenant"}
			f.Detail = fmt.Sprintf("No Multi Admin Approval access policy covers %s. %d %s can %s without a second administrator's approval.%s",
				c, holders, plural(holders, "principal", "principals"), action(c), d.emptyFleetNote())
			d.add(check.id, f)
		}
	}
	if !fe.HasPolicies() {
		f := Finding{PrincipalKind: "Tenant"}
		f.Detail = "The tenant has no Multi Admin Approval access policy, so nothing protects the creation or change of access policies. Intune protects access policy changes automatically once a policy exists."
		d.add(FourEyesNoPolicyChanges, f)
	}
}

// holders counts the principals that directly hold any of caps over at
// least one device. In a tenant with no managed devices yet it counts the
// principals that hold any of caps at all, since each of them reaches every
// device enrolled later that falls in its scope (ADR-038).
func (d *deriver) holders(caps ...model.Capability) int {
	empty := d.res.Fleet.Size() == 0
	n := 0
	for _, p := range d.res.Principals {
		for _, c := range caps {
			if r := p.Direct[c]; r != nil && (empty || r.Devices.Len() > 0) {
				n++
				break
			}
		}
	}
	return n
}

// EXM-F-002 and EXM-F-007: script channels (ADR-009). With no script
// access policy at all, EXM-F-002. Otherwise EXM-F-007 names every channel
// no policy is proven to cover. Those channels get no protection credit.
func (d *deriver) scripts(fe *foureyes.Result) {
	var scriptPolicies []string
	reasons := map[model.Capability]string{}
	for _, p := range fe.Policies {
		isScript := slices.ContainsFunc(p.Protects, model.Capability.IsScript)
		for _, u := range p.Unproven {
			if u.Capability.IsScript() {
				isScript = true
				if reasons[u.Capability] == "" {
					reasons[u.Capability] = u.Reason
				}
			}
		}
		if isScript {
			scriptPolicies = append(scriptPolicies, p.Name)
		}
	}
	if len(scriptPolicies) == 0 {
		n := d.holders(model.ScriptChannels...)
		f := Finding{PrincipalKind: "Tenant"}
		f.Detail = fmt.Sprintf("No Multi Admin Approval access policy covers scripts. %d %s can deploy Windows platform scripts, Remediations or macOS shell scripts without a second administrator's approval.%s",
			n, plural(n, "principal", "principals"), d.emptyFleetNote())
		d.add(FourEyesNoScripts, f)
		return
	}
	var covered, gaps []string
	var open []model.Capability
	for _, c := range model.ScriptChannels {
		if len(fe.CoveredBy(c)) > 0 {
			covered = append(covered, c.Label())
			continue
		}
		reason := reasons[c]
		if reason == "" {
			reason = "no access policy covers it"
		}
		gaps = append(gaps, c.Label()+" ("+reason+")")
		open = append(open, c)
	}
	if len(gaps) == 0 {
		return
	}
	coveredText := "no script channel"
	if len(covered) > 0 {
		coveredText = strings.Join(covered, " and ")
	}
	n := d.holders(open...)
	f := Finding{PrincipalKind: "Tenant"}
	f.Detail = fmt.Sprintf("Script access policies (%s) cover %s, as Microsoft documents. Not proven covered: %s. %d %s can use these channels without a documented approval step.",
		strings.Join(scriptPolicies, ", "), coveredText, strings.Join(gaps, "; "), n, plural(n, "principal", "principals"))
	d.add(FourEyesScriptGap, f)
}

// EXM-F-006: an app excluded from a policy, once per capability the policy
// covers.
func (d *deriver) exclusions(fe *foureyes.Result) {
	for _, x := range fe.Exclusions {
		caps := x.Policy.Protects
		if len(caps) == 0 {
			caps = []model.Capability{""}
		}
		for _, c := range caps {
			f := Finding{Principal: x.AppID, PrincipalKind: string(model.KindServicePrincipal), Capability: string(c), Target: x.Policy.Name}
			holds := "It holds no app permission for this action today, but any permission granted later bypasses the policy."
			if x.SPID != "" {
				f.Principal, f.PrincipalID = d.name(x.SPID), x.SPID
				if p := d.res.Principal(x.SPID); p != nil && c != "" {
					if r := p.Direct[c]; r != nil && r.Devices.Len() > 0 {
						n, personal := d.res.Fleet.Count(r.Devices)
						f.Devices, f.Personal = intp(n), intp(personal)
						holds = fmt.Sprintf("It can %s %d devices (%d personal) app-only with no approval.", c, n, personal)
					}
				}
			} else {
				holds = "No service principal with this app ID was collected."
			}
			what := "the actions it covers"
			if c != "" {
				what = string(c)
			}
			f.Detail = fmt.Sprintf("%s is excluded from the access policy %s, so its app-only calls bypass approval for %s. %s",
				f.Principal, x.Policy.Name, what, holds)
			d.add(FourEyesExclusion, f)
		}
	}
}

// action phrases a capability for finding details.
func action(c model.Capability) string {
	switch c {
	case model.CapRunPlatformScript, model.CapRunShellScript:
		return "deploy " + c.Label()
	case model.CapRunRemediation:
		return "deploy or run Remediations"
	case model.CapDeployApp:
		return "deploy apps"
	case model.CapChangeRBAC:
		return "change Intune roles and role assignments"
	default:
		return string(c) + " devices"
	}
}

// emptyFleetNote explains holder counts in a tenant with no managed devices.
func (d *deriver) emptyFleetNote() string {
	if d.res.Fleet.Size() > 0 {
		return ""
	}
	return " The tenant has no managed devices yet, so this counts every principal that holds the capability: each one reaches the devices enrolled later in its scope."
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// principalFinding starts a finding about the principal with the given ID.
func (d *deriver) principalFinding(id string) Finding {
	if p := d.res.Principal(id); p != nil {
		return d.forPrincipal(p)
	}
	return Finding{Principal: d.name(id), PrincipalID: id}
}

// policyNames lists the policies an approver group approves, for details.
func policyNames(ps []*foureyes.Policy) string {
	var out []string
	for _, p := range ps {
		out = append(out, p.Name)
	}
	return strings.Join(out, ", ")
}

// EXM-F-010: a principal that is not an approver can add members to an
// approver group.
func (d *deriver) outsideAdders(g *foureyes.ApproverGroup) {
	for _, a := range g.Adders {
		if a.Member {
			continue
		}
		f := d.principalFinding(a.PrincipalID)
		f.Target = g.Name
		f.Detail = fmt.Sprintf("%s is not an approver but can add members to the approver group %s (%s). The group approves: %s.",
			f.Principal, g.Name, a.Via(), policyNames(g.Policies))
		d.add(FourEyesOutsideAdder, f)
	}
}

// EXM-F-011: an approver group that is not role-assignable.
func (d *deriver) notRoleAssignable(g *foureyes.ApproverGroup) {
	if !g.Found || g.RoleAssignable {
		return
	}
	f := Finding{PrincipalKind: "Group", Target: g.Name}
	f.Detail = fmt.Sprintf("The approver group %s is not role-assignable, so Groups Administrators, User Administrators, Intune Administrators and apps with group write permissions can change its members. %d %s can add members today.",
		g.Name, len(g.Adders), plural(len(g.Adders), "principal", "principals"))
	d.add(FourEyesNotRoleAssign, f)
}

// EXM-F-014: an enabled approver with registration details and no
// phishing-resistant method.
func (d *deriver) weakMFA(g *foureyes.ApproverGroup, fe *foureyes.Result) {
	if !fe.AuthMethodsCollected {
		return
	}
	for _, a := range g.Approvers {
		if !a.Enabled || !a.Known || d.cat.IsPhishingResistant(a.Methods) {
			continue
		}
		f := d.principalFinding(a.ID)
		f.Target = g.Name
		methods := "none"
		if len(a.Methods) > 0 {
			methods = strings.Join(a.Methods, ", ")
		}
		f.Detail = fmt.Sprintf("%s approves for %s but has no phishing-resistant method registered (registered: %s). A phished approver is a forged second key.",
			f.Principal, g.Name, methods)
		d.add(FourEyesWeakMFA, f)
	}
}

// EXM-F-015: fewer than two enabled human approvers.
func (d *deriver) fewApprovers(g *foureyes.ApproverGroup) {
	n := 0
	for _, a := range g.Approvers {
		if a.Enabled && a.Human {
			n++
		}
	}
	if n >= minApprovers {
		return
	}
	f := Finding{PrincipalKind: "Group", Target: g.Name}
	f.Detail = fmt.Sprintf("The approver group %s has %d enabled human %s among its direct members. An approver can't approve their own request, so requests for %s can stall, and whoever adds the next member decides who approves.",
		g.Name, n, plural(n, "approver", "approvers"), policyNames(g.Policies))
	d.add(FourEyesFewApprovers, f)
}

// EXM-F-012: can create a user and add it to an approver group.
func (d *deriver) ownSecondKey(fe *foureyes.Result) {
	for _, x := range fe.Forgers {
		f := d.principalFinding(x.PrincipalID)
		f.Target = x.Group.Name
		f.Detail = fmt.Sprintf("%s can create a user (create_user through %s) and add it to the approver group %s (%s). That account can approve %s's own requests for: %s.",
			f.Principal, x.Create.Name, x.Group.Name, x.Add.Via(), f.Principal, policyNames(x.Group.Policies))
		d.add(FourEyesOwnSecondKey, f)
	}
}

// EXM-F-013: PIM-eligible for a role that adds approvers or manages MAA.
func (d *deriver) eligible(fe *foureyes.Result) {
	for _, e := range fe.EligibleRoles {
		f := d.principalFinding(e.PrincipalID)
		f.Role = e.Role
		var what []string
		if len(e.Groups) > 0 {
			var names []string
			for _, g := range e.Groups {
				names = append(names, g.Name)
			}
			what = append(what, "add members to the approver "+plural(len(names), "group ", "groups ")+strings.Join(names, ", "))
		}
		if e.ManageMAA {
			what = append(what, "change MAA access policies")
		}
		f.Detail = fmt.Sprintf("%s is PIM-eligible for %s. After activation it can %s.", f.Principal, e.Role, strings.Join(what, " and "))
		d.add(FourEyesEligible, f)
	}
}

// EXM-F-016: the EXM-R-001 that MAA silenced, when the principal can
// supply its own approval through any policy that covers the action
// (ADR-008 decision 9).
func (d *deriver) forgedKey(fe *foureyes.Result) {
	fleet := d.res.Fleet.Size()
	if fleet == 0 || len(fe.Forgers) == 0 {
		return
	}
	for _, p := range d.res.Principals {
		var all reach.Set
		var paths []Path
		var how, verbs []string
		score := 0.0
		for _, c := range destructive() {
			r := p.Direct[c]
			if r == nil || !d.protected(p, c) {
				continue
			}
			ids := map[string]bool{}
			for _, rp := range p.Paths[c] {
				if direct(rp) {
					for _, id := range rp.ProtectedBy {
						ids[id] = true
					}
				}
			}
			// One approval from any covering policy's approver group is
			// assumed to be enough (ADR-008 decision 9, V-021): the weakest
			// reading, because more protection is not documented.
			var via []string
			for id := range ids {
				pol := fe.Policy(id)
				if pol == nil {
					continue
				}
				if x, ok := fe.CanForge(p.ID, pol); ok {
					via = append(via, fmt.Sprintf("%s (approvers %s)", pol.Name, x.Group.Name))
				}
			}
			if len(via) == 0 {
				continue
			}
			sort.Strings(via)
			all = all.Union(r.Devices)
			ps, s := d.paths(p, c, direct)
			paths, score = append(paths, ps...), max(score, s)
			how = append(how, fmt.Sprintf("%s under %s", c, strings.Join(via, ", ")))
			verbs = append(verbs, string(c))
		}
		n, personal := d.res.Fleet.Count(all)
		if n == 0 || float64(n)*100 < d.opts.Threshold*float64(fleet) {
			continue
		}
		f := d.forPrincipal(p)
		f.Devices, f.Personal, f.Paths, f.Score = intp(n), intp(personal), paths, score
		f.Detail = fmt.Sprintf("%s can %s %d of %d devices (%d personal) and can also supply its own approval: it can create an account and add it to the approver group. Covered actions: %s. This assumes one approval from any covering policy's approver group is enough, which Microsoft does not document (V-021).",
			p.Name, strings.Join(verbs, " or "), n, fleet, personal, strings.Join(how, "; "))
		d.add(FourEyesForgedKey, f)
	}
}

// EXM-F-017: a principal can reset an approver's credentials, sign in as
// that approver and approve requests (catalogs/credential_reset.yaml).
func (d *deriver) takeover(fe *foureyes.Result) {
	for _, x := range fe.Takeovers {
		f := d.principalFinding(x.PrincipalID)
		f.Target = x.Group.Name
		var names []string
		for _, id := range x.Approvers {
			names = append(names, d.name(id))
		}
		sort.Strings(names)
		enabled := 0
		for _, a := range x.Group.Approvers {
			if a.Enabled {
				enabled++
			}
		}
		what := "the password"
		if x.Methods {
			what = "the password or authentication methods"
		}
		how := "as " + strings.Join(x.Vias, " and ")
		if x.Eligible {
			how += ", after activating the role in PIM"
		}
		f.Detail = fmt.Sprintf("%s can reset %s of %d of %d enabled approvers in %s (%s), %s. Signed in as one of them, it can approve requests for: %s.",
			f.Principal, what, len(x.Approvers), enabled, x.Group.Name, strings.Join(names, ", "), how, policyNames(x.Group.Policies))
		if !x.Methods {
			f.Detail += takeoverMFA(fe, x)
		}
		if x.Scoped {
			f.Detail += " The role is scoped to an administrative unit, whose members are not collected, so the approvers are assumed to be in it (V-026)."
		}
		d.add(FourEyesTakeover, f)
	}
}

// takeoverMFA says what the collected Conditional Access policies do to a
// password-only takeover. It never changes severity: whether MFA stops the
// takeover is modelled, not tested (ADR-024, V-025).
func takeoverMFA(fe *foureyes.Result, x foureyes.Takeover) string {
	switch {
	case !fe.ConditionalAccessCollected:
		return " A password reset is counted as a takeover because Conditional Access and MFA enforcement are not collected (V-025)."
	case len(x.MFACovered) == 0:
		return " No enabled Conditional Access policy that was read requires MFA on every sign-in for these approvers, so a password reset is counted as a takeover (V-025)."
	}
	covered, total := len(x.MFACovered), len(x.Approvers)
	var s string
	switch {
	case total == 1:
		s = " Conditional Access requires MFA at every sign-in for this approver"
	case covered == total:
		s = fmt.Sprintf(" Conditional Access requires MFA at every sign-in for all %d of these approvers", total)
	default:
		s = fmt.Sprintf(" Conditional Access requires MFA at every sign-in for %d of these %d approvers", covered, total)
	}
	s += " (" + strings.Join(x.MFAPolicies, ", ") + ")"
	if fe.AuthMethodsCollected {
		switch reg := len(x.MFARegistered); {
		case covered == 1 && reg == 1:
			s += ", who has an MFA method registered"
		case covered == 1:
			s += ", who has no MFA method registered"
		default:
			s += fmt.Sprintf(", %d of whom have an MFA method registered", reg)
		}
	}
	s += ". A new password alone may then not be enough"
	if fe.AuthMethodsCollected && len(x.MFARegistered) < covered {
		s += ", but an approver with no method registered may be asked to register one at sign-in (V-030)"
	}
	return s + ". The severity is unchanged because this is modelled, not tested (V-025)."
}
