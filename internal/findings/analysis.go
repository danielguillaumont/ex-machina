package findings

import (
	"slices"
	"sort"

	"github.com/danielguillaumont/ex-machina/internal/catalog"
	"github.com/danielguillaumont/ex-machina/internal/foureyes"
	"github.com/danielguillaumont/ex-machina/internal/reach"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

// AnalysisVersion is the version of the Analysis JSON stored in a snapshot.
// It changes when a field changes meaning or is removed.
const AnalysisVersion = 1

// Analysis is what `exmachina analyze` stores in a snapshot and reports
// read back.
type Analysis struct {
	Version      int       `json:"version"`
	SnapshotHash string    `json:"snapshotHash"`
	ToolVersion  string    `json:"toolVersion"`
	AnalyzedAt   string    `json:"analyzedAt,omitempty"`
	Threshold    float64   `json:"threshold"`
	Fleet        Fleet     `json:"fleet"`
	Findings     []Finding `json:"findings"`
	// Doomsday ranks every principal that can reach a device, best score
	// first.
	Doomsday []Rank `json:"doomsday"`
	// Coverage is the Four Eyes coverage matrix, one row per capability.
	Coverage []CoverageRow `json:"coverage"`
	// Collection lists collectors that failed or were skipped.
	Collection []CollectorStatus `json:"collection,omitempty"`
	Warnings   []string          `json:"warnings,omitempty"`
	// CatalogCheck compares the catalog's Intune action strings with the
	// tenant's role definitions (V-008). Nil in analyses stored by older
	// builds.
	CatalogCheck *CatalogCheck `json:"catalogCheck,omitempty"`
	// Approvals summarizes the MAA request history: who approves, how
	// fast and with what justification. Nil when it was not collected.
	Approvals *ApprovalHistory `json:"approvals,omitempty"`
}

// Fleet sizes the managed device fleet.
type Fleet struct {
	Devices  int `json:"devices"`
	Personal int `json:"personal"`
}

// Analyze runs Reach over snap and derives its findings. The caller fills
// in SnapshotHash, ToolVersion and AnalyzedAt.
func Analyze(snap *store.Snapshot, cat *catalog.Catalog, opts Options) *Analysis {
	res := reach.Analyze(snap, cat, reach.Options{})
	fe := foureyes.Analyze(snap, res, cat)
	fs := append(Reach(snap, res, cat, opts), FourEyes(snap, res, fe, cat, opts)...)
	sort.Slice(fs, func(i, j int) bool { return less(fs[i], fs[j]) })
	if fs == nil {
		fs = []Finding{}
	}
	a := &Analysis{
		Version:   AnalysisVersion,
		Threshold: opts.Threshold,
		Fleet:     Fleet{Devices: res.Fleet.Size(), Personal: res.Fleet.PersonalSize()},
		Findings:  fs,
		Warnings:  append(slices.Clone(res.Warnings), fe.Warnings...),
	}
	var warn string
	a.CatalogCheck, warn = checkCatalog(snap.IntuneRoleDefinitions, cat.IntuneRules)
	if warn != "" {
		a.Warnings = append(a.Warnings, warn)
	}
	overview(snap, res, fe, a)
	nm := &deriver{names: names(snap)}
	a.Approvals = approvalHistory(snap, nm.name)
	return a
}

// BySeverity counts findings per severity, in catalog.Severities order.
func (a *Analysis) BySeverity() []SeverityCount {
	var out []SeverityCount
	for _, s := range catalog.Severities {
		n := 0
		for _, f := range a.Findings {
			if f.Severity == s {
				n++
			}
		}
		out = append(out, SeverityCount{Severity: s, Count: n})
	}
	return out
}

// SeverityCount is one row of BySeverity.
type SeverityCount struct {
	Severity string
	Count    int
}

// IDs returns the distinct finding IDs, sorted.
func (a *Analysis) IDs() []string {
	var out []string
	for _, f := range a.Findings {
		if !slices.Contains(out, f.ID) {
			out = append(out, f.ID)
		}
	}
	slices.Sort(out)
	return out
}
