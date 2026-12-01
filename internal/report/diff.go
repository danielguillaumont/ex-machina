package report

import (
	"encoding/json"
	"io"
	"sort"

	"github.com/danielguillaumont/ex-machina/internal/catalog"
	"github.com/danielguillaumont/ex-machina/internal/findings"
)

// DiffVersion is the version of the JSON diff. It matches
// schemas/diff.v<N>.json.
const DiffVersion = 1

// DiffSchemaID is the $id of schemas/diff.v1.json.
const DiffSchemaID = "https://github.com/danielguillaumont/ex-machina/schemas/diff.v1.json"

// Change kinds for principals.
const (
	ChangeAdded   = "added"
	ChangeRemoved = "removed"
	ChangeChanged = "changed"
)

// Diff is what changed between two analyzed snapshots of one tenant
// (ADR-014). Findings are matched by Fingerprint, principals by ID.
type Diff struct {
	Old, New *Report
	// Totals pairs the old and new blast radius figures.
	Totals Totals
	// Principals whose reach, brake or second key changed, largest device
	// change first.
	Principals []PrincipalChange
	// NewFindings are in the new report only, ResolvedFindings in the old
	// only; both in report order.
	NewFindings      []findings.Finding
	ResolvedFindings []findings.Finding
	// ChangedFindings kept their fingerprint but changed severity or
	// device counts.
	ChangedFindings []FindingChange
	// Coverage lists capabilities whose Four Eyes status changed.
	Coverage []CoverageChange
}

// Pair is an old and a new value.
type Pair struct {
	Old int `json:"old"`
	New int `json:"new"`
}

// Delta is New minus Old.
func (p Pair) Delta() int { return p.New - p.Old }

// Totals are the headline figures of both snapshots.
type Totals struct {
	Devices  Pair `json:"devices"`
	Personal Pair `json:"personal"`
	// PrincipalsWithReach counts principals that reach at least one device.
	PrincipalsWithReach Pair `json:"principalsWithReach"`
	// WidestReach is the most devices one principal reaches.
	WidestReach Pair            `json:"widestReach"`
	Findings    Pair            `json:"findings"`
	BySeverity  map[string]Pair `json:"bySeverity"`
}

// Reach is one principal's doomsday figures in one snapshot.
type Reach struct {
	Devices   int     `json:"devices"`
	Personal  int     `json:"personal"`
	Score     float64 `json:"score"`
	Brake     string  `json:"brake"`
	SecondKey string  `json:"secondKey,omitempty"`
}

// PrincipalChange is a principal that was added to or removed from the
// doomsday list, or whose devices, brake or second key changed.
type PrincipalChange struct {
	Principal     string `json:"principal"`
	PrincipalID   string `json:"principalId"`
	PrincipalKind string `json:"principalKind"`
	Change        string `json:"change"`
	Old           *Reach `json:"old,omitempty"`
	New           *Reach `json:"new,omitempty"`
}

// FindingChange is a finding present in both snapshots whose severity or
// device counts changed. Finding is the new version.
type FindingChange struct {
	Finding findings.Finding `json:"finding"`
	Old     FindingWas       `json:"old"`
}

// FindingWas is what a changed finding was in the old snapshot.
type FindingWas struct {
	Severity string `json:"severity"`
	Devices  *int   `json:"devices,omitempty"`
	Personal *int   `json:"personal,omitempty"`
}

// CoverageChange is a capability whose Four Eyes status changed.
type CoverageChange struct {
	Capability string `json:"capability"`
	Label      string `json:"label"`
	Old        string `json:"old"`
	New        string `json:"new"`
}

// Empty reports whether nothing changed.
func (d *Diff) Empty() bool {
	return len(d.Principals) == 0 && len(d.NewFindings) == 0 && len(d.ResolvedFindings) == 0 &&
		len(d.ChangedFindings) == 0 && len(d.Coverage) == 0 && d.Totals.Devices.Delta() == 0 && d.Totals.Personal.Delta() == 0
}

// Partial reports whether either snapshot is from a partial collection.
func (d *Diff) Partial() bool { return d.Old.Partial() || d.New.Partial() }

// NewAtOrAbove counts new findings at or above severity. It is 0 for
// "none".
func (d *Diff) NewAtOrAbove(severity string) int {
	if severity == FailOnNone {
		return 0
	}
	n := 0
	for _, f := range d.NewFindings {
		if SeverityRank(f.Severity) <= SeverityRank(severity) {
			n++
		}
	}
	return n
}

// Compare diffs two reports of the same tenant. The caller makes sure both
// analyses used the same threshold.
func Compare(before, after *Report) *Diff {
	d := &Diff{Old: before, New: after}
	d.totals()
	d.principals()
	d.findings()
	d.coverage()
	return d
}

func (d *Diff) totals() {
	o, n := d.Old.Analysis, d.New.Analysis
	t := &d.Totals
	t.Devices = Pair{o.Fleet.Devices, n.Fleet.Devices}
	t.Personal = Pair{o.Fleet.Personal, n.Fleet.Personal}
	t.PrincipalsWithReach = Pair{len(o.Doomsday), len(n.Doomsday)}
	t.WidestReach = Pair{widest(o.Doomsday), widest(n.Doomsday)}
	t.Findings = Pair{len(o.Findings), len(n.Findings)}
	t.BySeverity = map[string]Pair{}
	oc, nc := o.BySeverity(), n.BySeverity()
	for i, s := range catalog.Severities {
		t.BySeverity[s] = Pair{oc[i].Count, nc[i].Count}
	}
}

func widest(ranks []findings.Rank) int {
	w := 0
	for _, r := range ranks {
		w = max(w, r.Devices)
	}
	return w
}

func reachOf(r findings.Rank) *Reach {
	return &Reach{Devices: r.Devices, Personal: r.Personal, Score: r.Score, Brake: r.Brake, SecondKey: r.SecondKey}
}

func (d *Diff) principals() {
	old := map[string]findings.Rank{}
	for _, r := range d.Old.Analysis.Doomsday {
		old[r.PrincipalID] = r
	}
	seen := map[string]bool{}
	for _, r := range d.New.Analysis.Doomsday {
		seen[r.PrincipalID] = true
		pc := PrincipalChange{Principal: r.Principal, PrincipalID: r.PrincipalID, PrincipalKind: r.PrincipalKind, New: reachOf(r)}
		o, ok := old[r.PrincipalID]
		switch {
		case !ok:
			pc.Change = ChangeAdded
		case o.Devices != r.Devices || o.Personal != r.Personal || o.Brake != r.Brake || o.SecondKey != r.SecondKey:
			pc.Change, pc.Old = ChangeChanged, reachOf(o)
		default:
			continue
		}
		d.Principals = append(d.Principals, pc)
	}
	for _, r := range d.Old.Analysis.Doomsday {
		if !seen[r.PrincipalID] {
			d.Principals = append(d.Principals, PrincipalChange{Principal: r.Principal, PrincipalID: r.PrincipalID,
				PrincipalKind: r.PrincipalKind, Change: ChangeRemoved, Old: reachOf(r)})
		}
	}
	devices := func(r *Reach) int {
		if r == nil {
			return 0
		}
		return r.Devices
	}
	abs := func(x int) int { return max(x, -x) }
	sort.SliceStable(d.Principals, func(i, j int) bool {
		a, b := d.Principals[i], d.Principals[j]
		da, db := abs(devices(a.New)-devices(a.Old)), abs(devices(b.New)-devices(b.Old))
		if da != db {
			return da > db
		}
		return a.Principal < b.Principal
	})
}

func (d *Diff) findings() {
	old := map[string]findings.Finding{}
	for _, f := range d.Old.Findings() {
		old[Fingerprint(f)] = f
	}
	seen := map[string]bool{}
	for _, f := range d.New.Findings() {
		fp := Fingerprint(f)
		seen[fp] = true
		o, ok := old[fp]
		switch {
		case !ok:
			d.NewFindings = append(d.NewFindings, f)
		case o.Severity != f.Severity || !sameCount(o.Devices, f.Devices) || !sameCount(o.Personal, f.Personal):
			d.ChangedFindings = append(d.ChangedFindings, FindingChange{Finding: f, Old: FindingWas{Severity: o.Severity, Devices: o.Devices, Personal: o.Personal}})
		}
	}
	for _, f := range d.Old.Findings() {
		if !seen[Fingerprint(f)] {
			d.ResolvedFindings = append(d.ResolvedFindings, f)
		}
	}
}

func sameCount(a, b *int) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func (d *Diff) coverage() {
	old := map[string]string{}
	for _, c := range d.Old.Analysis.Coverage {
		old[c.Capability] = c.Status
	}
	for _, c := range d.New.Analysis.Coverage {
		if o, ok := old[c.Capability]; ok && o != c.Status {
			d.Coverage = append(d.Coverage, CoverageChange{Capability: c.Capability, Label: c.Label, Old: o, New: c.Status})
		}
	}
}

type jsonDiffSnapshot struct {
	Snapshot
	AnalyzedAt string `json:"analyzedAt"`
	Partial    bool   `json:"partial"`
}

type jsonDiff struct {
	Schema    string           `json:"$schema"`
	Version   int              `json:"version"`
	Tool      jsonTool         `json:"tool"`
	Old       jsonDiffSnapshot `json:"old"`
	New       jsonDiffSnapshot `json:"new"`
	Threshold float64          `json:"threshold"`
	Totals    Totals           `json:"totals"`
	Summary   struct {
		NewFindings       int  `json:"newFindings"`
		ResolvedFindings  int  `json:"resolvedFindings"`
		ChangedFindings   int  `json:"changedFindings"`
		ChangedPrincipals int  `json:"changedPrincipals"`
		ChangedCoverage   int  `json:"changedCoverage"`
		NoChange          bool `json:"noChange"`
	} `json:"summary"`
	Principals []PrincipalChange `json:"principals"`
	Findings   struct {
		New      []findings.Finding `json:"new"`
		Resolved []findings.Finding `json:"resolved"`
		Changed  []FindingChange    `json:"changed"`
	} `json:"findings"`
	Coverage []CoverageChange `json:"coverage"`
	Notice   string           `json:"notice"`
}

// DiffJSON writes d as JSON that validates against schemas/diff.v1.json.
func DiffJSON(w io.Writer, d *Diff) error {
	out := jsonDiff{
		Schema:  DiffSchemaID,
		Version: DiffVersion,
		Tool: jsonTool{Name: "exmachina", Version: d.New.Analysis.ToolVersion, InformationURI: ToolURL,
			Methodology: MethodologyURL},
		Old:       jsonDiffSnapshot{d.Old.Snapshot, d.Old.Analysis.AnalyzedAt, d.Old.Partial()},
		New:       jsonDiffSnapshot{d.New.Snapshot, d.New.Analysis.AnalyzedAt, d.New.Partial()},
		Threshold: d.New.Analysis.Threshold,
		Totals:    d.Totals,
		// The arrays are never null, so readers can iterate them.
		Principals: nonNil(d.Principals),
		Coverage:   nonNil(d.Coverage),
		Notice:     ReadOnlyFooter,
	}
	out.Summary.NewFindings = len(d.NewFindings)
	out.Summary.ResolvedFindings = len(d.ResolvedFindings)
	out.Summary.ChangedFindings = len(d.ChangedFindings)
	out.Summary.ChangedPrincipals = len(d.Principals)
	out.Summary.ChangedCoverage = len(d.Coverage)
	out.Summary.NoChange = d.Empty()
	out.Findings.New = nonNil(d.NewFindings)
	out.Findings.Resolved = nonNil(d.ResolvedFindings)
	out.Findings.Changed = nonNil(d.ChangedFindings)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(out)
}
