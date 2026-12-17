package findings

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/danielguillaumont/ex-machina/internal/model"
	"github.com/danielguillaumont/ex-machina/internal/reach"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

// EXM-R-012: a principal is eligible for an Entra role that can wipe,
// retire, delete or run scripts on devices, and PIM lets it activate the
// role with no approval (ADR-029). Eligibility is then a standing admin
// with an extra click. A capability the principal can already use without
// activation is left out: approval would not stop it. Needs collected PIM
// policies. Severity follows reach: critical when the same principal has
// EXM-R-001.
func (d *deriver) pimApproval(p *reach.Principal) {
	if len(d.snap.PIMRolePolicies) == 0 {
		return
	}
	type role struct {
		name    string
		caps    []model.Capability
		devices reach.Set
	}
	roles := map[string]*role{}
	var order []string
	for _, c := range model.Capabilities {
		if !c.DeviceDestroying() && !c.IsScript() {
			continue
		}
		if slices.ContainsFunc(p.Holdings, func(g reach.Grant) bool { return g.Capability == c && !g.Origin.Eligible }) {
			continue
		}
		for _, g := range p.Holdings {
			o := g.Origin
			if g.Capability != c || o.Kind != reach.OriginEntraRole || !o.Eligible {
				continue
			}
			if n, _ := d.res.Fleet.Count(g.Devices); n == 0 {
				continue
			}
			r := roles[o.RoleID]
			if r == nil {
				r = &role{name: o.Name}
				roles[o.RoleID] = r
				order = append(order, o.RoleID)
			}
			if !slices.Contains(r.caps, c) {
				r.caps = append(r.caps, c)
			}
			r.devices = r.devices.Union(g.Devices)
		}
	}
	slices.Sort(order)
	for _, id := range order {
		r := roles[id]
		pol := d.pimPolicy(strings.TrimPrefix(id, model.EntraRoleID("")))
		if pol == nil || pol.ApprovalRequired {
			continue
		}
		n, personal := d.res.Fleet.Count(r.devices)
		f := d.forPrincipal(p)
		f.Role, f.Devices, f.Personal = r.name, intp(n), intp(personal)
		for _, c := range r.caps {
			ps, s := d.paths(p, c, func(rp reach.Path) bool { return !rp.Escalation && rp.RequiresPIMActivation })
			f.Paths = append(f.Paths, ps...)
			f.Score = max(f.Score, s)
		}
		f.Detail = fmt.Sprintf("%s is eligible for %s and can activate it with no approval, then %s %d devices (%d personal). Activation requires %s.",
			p.Name, r.name, actions(r.caps), n, personal, activation(pol))
		d.add(ReachPIMNoApproval, f)
		if d.hasUnprotected(p.ID) {
			d.out[len(d.out)-1].Severity = "critical"
		}
	}
}

// pimPolicy returns the PIM policy for an Entra role definition ID, or nil.
func (d *deriver) pimPolicy(roleDefID string) *store.PIMRolePolicy {
	for i := range d.snap.PIMRolePolicies {
		if d.snap.PIMRolePolicies[i].RoleDefinitionID == roleDefID {
			return &d.snap.PIMRolePolicies[i]
		}
	}
	return nil
}

// activation says what an activation needs, for details: "MFA and a
// justification, for up to PT8H", or "nothing but the request".
func activation(p *store.PIMRolePolicy) string {
	var needs []string
	for _, r := range p.ActivationRules {
		switch r {
		case "MultiFactorAuthentication":
			needs = append(needs, "MFA")
		case "Justification":
			needs = append(needs, "a justification")
		case "Ticketing":
			needs = append(needs, "a ticket number")
		default:
			needs = append(needs, r)
		}
	}
	if p.AuthContext != "" {
		needs = append(needs, fmt.Sprintf("authentication context %q", p.AuthContext))
	}
	s := "nothing but the request"
	if len(needs) > 0 {
		s = list(needs)
	}
	if p.MaxDuration != "" {
		s += ", for up to " + duration(p.MaxDuration)
	}
	if !slices.Contains(p.ActivationRules, "MultiFactorAuthentication") && p.AuthContext == "" {
		s += ". PIM itself asks for no MFA, so only Conditional Access stands between a stolen password and the role"
	}
	return s
}

// duration reads the ISO 8601 durations PIM uses ("PT8H", "PT30M",
// "P1D") as words, and returns anything else as written.
func duration(iso string) string {
	units := []struct{ prefix, suffix, one, many string }{
		{"PT", "H", "hour", "hours"}, {"PT", "M", "minute", "minutes"}, {"P", "D", "day", "days"},
	}
	for _, u := range units {
		v, ok := strings.CutPrefix(iso, u.prefix)
		if !ok {
			continue
		}
		v, ok = strings.CutSuffix(v, u.suffix)
		n, err := strconv.Atoi(v)
		if !ok || err != nil || n <= 0 {
			continue
		}
		if n == 1 {
			return "1 " + u.one
		}
		return strconv.Itoa(n) + " " + u.many
	}
	return iso
}
