package findings

import (
	"fmt"
	"strings"

	"github.com/danielguillaumont/ex-machina/internal/model"
	"github.com/danielguillaumont/ex-machina/internal/reach"
)

// EXM-R-007 (experimental): an agent identity holds wipe, retire or delete
// directly. Agents are recognized only from Entra Agent ID markers
// (documented) or the user's agents.yaml (declared); see
// model.AgentSources. One finding per principal and capability.
func (d *deriver) agent(p *reach.Principal) {
	source := d.agents[p.ID]
	if source == "" {
		return
	}
	for _, c := range destructive() {
		r := p.Direct[c]
		if r == nil {
			continue
		}
		n, personal := d.res.Fleet.Count(r.Devices)
		if n == 0 {
			continue
		}
		f := d.forPrincipal(p)
		f.Capability, f.Devices, f.Personal = string(c), intp(n), intp(personal)
		f.Paths, f.Score = d.paths(p, c, direct)
		fleet := d.res.Fleet.Size()
		// Wording approved by the repo owner (2026-12-01).
		f.Detail = fmt.Sprintf("(Experimental) %s %s and can %s %d of %d devices (%s), %d of them personal. %s",
			p.Name, agentWhat(source, p.User), verb(c), n, fleet, Percent(n, fleet), personal, d.brake(p, c, f.Paths))
		d.add(ReachAgent, f)
	}
}

// agentWhat says why a principal counts as an agent.
func agentWhat(source string, user bool) string {
	switch {
	case source == model.AgentSourceDeclared:
		return "is declared as an agent in agents.yaml"
	case user:
		return "is a Microsoft Entra agent user"
	}
	return "is a Microsoft Entra agent identity"
}

// brake says whether Multi Admin Approval stands between the principal and
// capability c, from its direct paths. It uses the capability's verb, never
// a fixed one (wording approved by the repo owner, 2026-12-01).
func (d *deriver) brake(p *reach.Principal, c model.Capability, paths []Path) string {
	if excluded := d.excludedFrom(p, c); len(excluded) > 0 {
		return fmt.Sprintf("No second approver is needed, because %s as an exclusion.", policyList(excluded))
	}
	v := brakeVerb(c)
	if len(paths) > 0 && len(paths[0].ProtectedBy) > 0 {
		var names []string
		for _, id := range paths[0].ProtectedBy {
			names = append(names, d.policyName(id))
		}
		return fmt.Sprintf("This is covered by %s: a second admin must approve each %s.", maaPolicies(names), v)
	}
	return fmt.Sprintf("No Multi Admin Approval policy covers %s.", v)
}

// brakeVerb is verb(c) without its trailing preposition, for the MAA
// sentence: "wipe", "run Remediations", "deploy apps".
func brakeVerb(c model.Capability) string {
	return strings.TrimSuffix(strings.TrimSuffix(verb(c), " on"), " to")
}

// policyName returns an MAA policy's display name, or its ID if unknown.
func (d *deriver) policyName(id string) string {
	for _, pol := range d.snap.MAAPolicies {
		if pol.ID == id {
			return pol.DisplayName
		}
	}
	return id
}
