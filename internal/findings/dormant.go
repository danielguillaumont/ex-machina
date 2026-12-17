package findings

import (
	"fmt"
	"slices"

	"github.com/danielguillaumont/ex-machina/internal/model"
	"github.com/danielguillaumont/ex-machina/internal/reach"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

// DormantDays is how long without a sign-in makes standing reach dormant
// (EXM-R-013, ADR-030). It is Ex Machina's default, chosen to sit well
// past monthly and quarterly admin tasks.
const DormantDays = 90

// EXM-R-013: an enabled user holds wipe, retire, delete or a script
// capability without PIM, and has not signed in for DormantDays or more.
// Nobody uses that reach, so removing it costs nothing, while the account
// stays a target. Needs collected sign-in activity.
func (d *deriver) dormant(p *reach.Principal) {
	if !p.User || len(d.snap.SignIns) == 0 {
		return
	}
	act := d.signIn(p.ID)
	if act == nil || act.DaysIdle < DormantDays || !d.enabled(p.ID) {
		return
	}
	var caps []model.Capability
	var devices reach.Set
	for _, c := range model.Capabilities {
		if !c.DeviceDestroying() && !c.IsScript() {
			continue
		}
		for _, g := range p.Holdings {
			if g.Capability != c || !g.Origin.Standing() {
				continue
			}
			if n, _ := d.res.Fleet.Count(g.Devices); n == 0 {
				continue
			}
			if !slices.Contains(caps, c) {
				caps = append(caps, c)
			}
			devices = devices.Union(g.Devices)
		}
	}
	if len(caps) == 0 {
		return
	}
	n, personal := d.res.Fleet.Count(devices)
	f := d.forPrincipal(p)
	f.Devices, f.Personal = intp(n), intp(personal)
	for _, c := range caps {
		ps, s := d.paths(p, c, func(rp reach.Path) bool { return !rp.Escalation && rp.Standing })
		f.Paths = append(f.Paths, ps...)
		f.Score = max(f.Score, s)
	}
	last := "has never signed in (created " + day(act.Created) + ")"
	if act.LastSignIn != "" {
		last = "last signed in on " + day(act.LastSignIn)
	}
	f.Detail = fmt.Sprintf("%s can %s %d devices (%d personal) without PIM, and %s: %d days before collection. Nobody has used the account recently, so removing the reach is unlikely to disrupt work, while the account can still be phished or password-sprayed.",
		p.Name, actions(caps), n, personal, last, act.DaysIdle)
	d.add(ReachDormant, f)
}

func (d *deriver) signIn(id string) *store.SignInActivity {
	for i := range d.snap.SignIns {
		if d.snap.SignIns[i].PrincipalID == id {
			return &d.snap.SignIns[i]
		}
	}
	return nil
}

func (d *deriver) enabled(userID string) bool {
	for _, u := range d.snap.Users {
		if u.ID == userID {
			return u.AccountEnabled
		}
	}
	return false
}

// day keeps the date of an RFC 3339 time.
func day(ts string) string {
	if len(ts) >= 10 {
		return ts[:10]
	}
	return ts
}
