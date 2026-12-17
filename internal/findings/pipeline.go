package findings

import (
	"fmt"
	"strings"

	"github.com/danielguillaumont/ex-machina/internal/fedcred"
	"github.com/danielguillaumont/ex-machina/internal/model"
	"github.com/danielguillaumont/ex-machina/internal/reach"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

// EXM-R-011: an app that can wipe, retire, delete or run scripts on devices
// trusts tokens from an outside workload, such as a GitHub Actions workflow
// (ADR-028). Whoever can run that workload holds the app's reach without any
// secret. Severity: high when any trust has a weak gate, and critical when
// the app also has EXM-R-001; medium when every gate is as narrow as its
// subject format allows.
func (d *deriver) pipeline(p *reach.Principal) {
	if p.User {
		return
	}
	creds := d.federated(p.ID)
	if len(creds) == 0 {
		return
	}
	var caps []model.Capability
	var devices reach.Set
	for _, c := range model.Capabilities {
		r := p.Direct[c]
		if (!c.DeviceDestroying() && !c.IsScript()) || r == nil {
			continue
		}
		if n, _ := d.res.Fleet.Count(r.Devices); n == 0 {
			continue
		}
		caps = append(caps, c)
		devices = devices.Union(r.Devices)
	}
	if len(caps) == 0 {
		return
	}
	n, personal := d.res.Fleet.Count(devices)
	f := d.forPrincipal(p)
	f.Devices, f.Personal = intp(n), intp(personal)
	for _, c := range caps {
		ps, s := d.paths(p, c, direct)
		f.Paths = append(f.Paths, ps...)
		f.Score = max(f.Score, s)
	}
	var trusts []string
	weak := false
	for _, c := range creds {
		t := fedcred.Read(c)
		s := fmt.Sprintf("Credential %q admits %s (%s)", t.Credential, t.Who, t.System)
		if len(t.Weak) > 0 {
			weak = true
			s += ". Weak because " + strings.Join(t.Weak, "; ")
		}
		trusts = append(trusts, s)
	}
	f.Detail = fmt.Sprintf("%s can %s %d devices (%d personal), and it trusts tokens from outside Entra. Whoever can run these workloads gets that reach with no secret to steal. %s.",
		p.Name, actions(caps), n, personal, strings.Join(trusts, ". "))
	d.add(ReachPipeline, f)
	switch {
	case !weak:
		d.out[len(d.out)-1].Severity = "medium"
	case d.hasUnprotected(p.ID):
		d.out[len(d.out)-1].Severity = "critical"
	}
}

// federated returns the federated credentials of the app registration
// behind service principal id, in snapshot order. An app registered in
// another tenant has none here.
func (d *deriver) federated(spID string) []store.FederatedCredential {
	if len(d.snap.FederatedCredentials) == 0 {
		return nil
	}
	var appID string
	for _, sp := range d.snap.ServicePrincipals {
		if sp.ID == spID {
			appID = sp.AppID
			break
		}
	}
	var objectID string
	for _, a := range d.snap.Applications {
		if appID != "" && a.AppID == appID {
			objectID = a.ID
			break
		}
	}
	var out []store.FederatedCredential
	for _, c := range d.snap.FederatedCredentials {
		if objectID != "" && c.ApplicationID == objectID {
			out = append(out, c)
		}
	}
	return out
}
