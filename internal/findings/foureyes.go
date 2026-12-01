package findings

import (
	"fmt"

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
)

// coverageChecks maps each coverage finding to the capabilities it checks.
// EXM-F-001 is raised once per uncovered capability (ADR-008 decision 1).
var coverageChecks = []struct {
	id   string
	caps []model.Capability
}{
	{FourEyesNoDeviceActions, []model.Capability{model.CapWipe, model.CapRetire, model.CapDelete}},
	{FourEyesNoScripts, []model.Capability{model.CapRunScript}},
	{FourEyesNoApps, []model.Capability{model.CapDeployApp}},
	{FourEyesNoRBAC, []model.Capability{model.CapChangeRBAC}},
}

// FourEyes derives the EXM-F findings from the Reach result and the Four
// Eyes model.
func FourEyes(snap *store.Snapshot, res *reach.Result, fe *foureyes.Result, cat *catalog.Catalog, opts Options) []Finding {
	d := &deriver{snap: snap, res: res, cat: cat, opts: opts, names: names(snap)}
	d.coverage(fe)
	d.exclusions(fe)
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
			f.Detail = fmt.Sprintf("No Multi Admin Approval access policy covers %s. %d %s can %s without a second administrator's approval.",
				c, holders, plural(holders, "principal", "principals"), c)
			d.add(check.id, f)
		}
	}
	if !fe.HasPolicies() {
		f := Finding{PrincipalKind: "Tenant"}
		f.Detail = "The tenant has no Multi Admin Approval access policy, so nothing protects the creation or change of access policies. Intune protects access policy changes automatically once a policy exists."
		d.add(FourEyesNoPolicyChanges, f)
	}
}

// holders counts the principals that directly hold c over at least one
// device.
func (d *deriver) holders(c model.Capability) int {
	n := 0
	for _, p := range d.res.Principals {
		if r := p.Direct[c]; r != nil && r.Devices.Len() > 0 {
			n++
		}
	}
	return n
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

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
