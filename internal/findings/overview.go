package findings

import (
	"slices"
	"sort"

	"github.com/danielguillaumont/ex-machina/internal/foureyes"
	"github.com/danielguillaumont/ex-machina/internal/model"
	"github.com/danielguillaumont/ex-machina/internal/reach"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

// Rank is one row of the doomsday list: a principal that can reach at least
// one device with any capability, directly or through escalation.
type Rank struct {
	Principal     string `json:"principal"`
	PrincipalID   string `json:"principalId"`
	PrincipalKind string `json:"principalKind"`
	// Score is the best path score over every capability (0 to 100).
	Score float64 `json:"score"`
	// Devices and Personal count the union of devices the principal can
	// reach with any capability, by any path.
	Devices  int `json:"devices"`
	Personal int `json:"personal"`
	// Capabilities lists every capability the principal can reach at least
	// one device with, in report order.
	Capabilities []string `json:"capabilities"`
	// Brake is "none" when the best path has no MAA policy, "maa" when it
	// has one, and "forgeable" when the principal can also supply its own
	// approval for one of those policies (EXM-F-016).
	Brake string `json:"brake"`
	// SecondKey is "forge" when the principal can create an account and
	// make it an approver (EXM-F-012), "add" when it can add members to an
	// approver group it is not in (EXM-F-010), and "" otherwise.
	SecondKey string `json:"secondKey,omitempty"`
	// Best is the highest-scoring path.
	Best Path `json:"best"`
}

// Brake values.
const (
	BrakeNone      = "none"
	BrakeMAA       = "maa"
	BrakeForgeable = "forgeable"
)

// SecondKey values.
const (
	SecondKeyForge = "forge"
	SecondKeyAdd   = "add"
)

// CoverageRow is one row of the Four Eyes coverage matrix.
type CoverageRow struct {
	Capability string `json:"capability"`
	Label      string `json:"label"`
	// Status is "covered" when an access policy covers the capability as
	// Microsoft documents, "unproven" when a policy might cover it but that
	// is not documented (EXM-F-007), and "none" otherwise.
	Status string `json:"status"`
	// Policies cover the capability; UnprovenBy might.
	Policies   []string `json:"policies"`
	UnprovenBy []string `json:"unprovenBy,omitempty"`
	// Excluded lists apps excluded from a covering policy (EXM-F-006).
	Excluded []string `json:"excluded,omitempty"`
	// Holders counts principals that hold the capability directly over at
	// least one device.
	Holders int `json:"holders"`
}

// Coverage statuses.
const (
	CoverageCovered  = "covered"
	CoverageUnproven = "unproven"
	CoverageNone     = "none"
)

// CollectorStatus is a collector that did not finish with status ok, so
// the report can say which data is missing.
type CollectorStatus struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Error  string `json:"error,omitempty"`
}

// overview builds the doomsday list, the coverage matrix and the collector
// status for a report.
func overview(snap *store.Snapshot, res *reach.Result, fe *foureyes.Result, a *Analysis) {
	d := &deriver{snap: snap, res: res, names: names(snap)}
	a.Doomsday = d.doomsday(fe)
	a.Coverage = d.coverageMatrix(fe)
	for _, r := range snap.CollectorRuns {
		if r.Status != store.CollectorOK {
			a.Collection = append(a.Collection, CollectorStatus{Name: r.Name, Status: r.Status, Error: r.Error})
		}
	}
	sort.Slice(a.Collection, func(i, j int) bool { return a.Collection[i].Name < a.Collection[j].Name })
}

func (d *deriver) doomsday(fe *foureyes.Result) []Rank {
	secondKey := map[string]string{}
	for _, g := range fe.Groups {
		for _, x := range g.Adders {
			if !x.Member && secondKey[x.PrincipalID] == "" {
				secondKey[x.PrincipalID] = SecondKeyAdd
			}
		}
	}
	for _, f := range fe.Forgers {
		secondKey[f.PrincipalID] = SecondKeyForge
	}
	out := []Rank{}
	for _, p := range d.res.Principals {
		var all reach.Set
		var caps []string
		var best *reach.Path
		for _, c := range model.Capabilities {
			if p.Any[c].Len() == 0 {
				continue
			}
			all = all.Union(p.Any[c])
			caps = append(caps, string(c))
			for i := range p.Paths[c] {
				rp := &p.Paths[c][i]
				if rp.DeviceCount > 0 && (best == nil || rp.Score > best.Score) {
					best = rp
				}
			}
		}
		if best == nil {
			continue
		}
		n, personal := d.res.Fleet.Count(all)
		r := Rank{Principal: p.Name, PrincipalID: p.ID, PrincipalKind: string(p.Kind), Score: best.Score,
			Devices: n, Personal: personal, Capabilities: caps, Brake: BrakeNone, SecondKey: secondKey[p.ID],
			Best: d.path(*best)}
		if len(best.ProtectedBy) > 0 {
			r.Brake = BrakeMAA
			for _, id := range best.ProtectedBy {
				if pol := fe.Policy(id); pol != nil {
					if _, ok := fe.CanForge(p.ID, pol); ok {
						r.Brake = BrakeForgeable
					}
				}
			}
		}
		out = append(out, r)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		if a.Devices != b.Devices {
			return a.Devices > b.Devices
		}
		if a.Principal != b.Principal {
			return a.Principal < b.Principal
		}
		return a.PrincipalID < b.PrincipalID
	})
	return out
}

func (d *deriver) coverageMatrix(fe *foureyes.Result) []CoverageRow {
	var out []CoverageRow
	for _, c := range model.Capabilities {
		row := CoverageRow{Capability: string(c), Label: c.Label(), Status: CoverageNone, Policies: []string{}, Holders: d.holders(c)}
		for _, p := range fe.CoveredBy(c) {
			row.Policies = append(row.Policies, p.Name)
			for _, x := range fe.Exclusions {
				if x.Policy == p {
					name := x.AppID
					if x.SPID != "" {
						name = d.name(x.SPID)
					}
					if !slices.Contains(row.Excluded, name) {
						row.Excluded = append(row.Excluded, name)
					}
				}
			}
		}
		for _, p := range fe.Policies {
			for _, u := range p.Unproven {
				if u.Capability == c {
					row.UnprovenBy = append(row.UnprovenBy, p.Name)
				}
			}
		}
		switch {
		case len(row.Policies) > 0:
			row.Status = CoverageCovered
		case len(row.UnprovenBy) > 0:
			row.Status = CoverageUnproven
		}
		sort.Strings(row.Policies)
		sort.Strings(row.UnprovenBy)
		sort.Strings(row.Excluded)
		out = append(out, row)
	}
	return out
}
