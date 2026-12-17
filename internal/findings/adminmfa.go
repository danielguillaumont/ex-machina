package findings

import (
	"fmt"
	"strings"

	"github.com/danielguillaumont/ex-machina/internal/condaccess"
	"github.com/danielguillaumont/ex-machina/internal/model"
	"github.com/danielguillaumont/ex-machina/internal/reach"
)

// EXM-R-009: a user who can wipe, retire, delete or run scripts on devices,
// when no enabled Conditional Access policy requires MFA for them on every
// sign-in to every app (ADR-026). It needs collected Conditional Access, so
// a snapshot without it has none. Severity follows the user's reach: it is
// critical when the same user also has an EXM-R-001 finding.
func (d *deriver) adminMFA(p *reach.Principal) {
	if !p.User || len(d.snap.ConditionalAccess) == 0 {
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
	if d.ca == nil {
		d.ca = condaccess.New(d.snap)
	}
	if len(d.ca.Covering(p.ID)) > 0 {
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
	f.Detail = fmt.Sprintf("%s can %s %d devices (%d personal), and no enabled Conditional Access policy requires MFA for them on every app. A stolen password is enough to sign in to any app that no policy covers.",
		p.Name, actions(caps), n, personal)
	if gaps := d.ca.Gaps(p.ID); len(gaps) > 0 {
		var g []string
		for _, x := range gaps {
			g = append(g, fmt.Sprintf("%q %s", x.Policy, x.Gap))
		}
		f.Detail += " Policies that apply but leave a gap: " + strings.Join(g, "; ") + "."
	}
	d.add(ReachAdminMFA, f)
	if d.hasUnprotected(p.ID) {
		d.out[len(d.out)-1].Severity = "critical"
	}
}

// hasUnprotected reports whether principal id already has an EXM-R-001
// finding. Reach derives EXM-R-001 for a principal before EXM-R-009.
func (d *deriver) hasUnprotected(id string) bool {
	for _, f := range d.out {
		if f.ID == ReachUnprotected && f.PrincipalID == id {
			return true
		}
	}
	return false
}

// actions names what a user can do to devices, for details: "wipe",
// "wipe or retire", "wipe, delete or run scripts on".
func actions(caps []model.Capability) string {
	var vs []string
	scripts := false
	for _, c := range caps {
		switch {
		case c.IsScript():
			scripts = true
		case c.DeviceDestroying():
			vs = append(vs, string(c))
		}
	}
	if scripts {
		vs = append(vs, "run scripts on")
	}
	if len(vs) == 1 {
		return vs[0]
	}
	return strings.Join(vs[:len(vs)-1], ", ") + " or " + vs[len(vs)-1]
}
