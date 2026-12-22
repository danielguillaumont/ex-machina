package report

import (
	"encoding/json"
	"io"

	"github.com/danielguillaumont/ex-machina/internal/findings"
)

// JSONVersion is the version of the JSON report. It matches
// schemas/report.v<N>.json; a breaking change means a new version and a new
// schema file (CLAUDE.md).
const JSONVersion = 1

// SchemaID is the $id of schemas/report.v1.json.
const SchemaID = "https://github.com/danielguillaumont/ex-machina/schemas/report.v1.json"

// ToolURL is the project's home page.
const ToolURL = "https://github.com/danielguillaumont/ex-machina"

type jsonReport struct {
	Schema     string                     `json:"$schema"`
	Version    int                        `json:"version"`
	Tool       jsonTool                   `json:"tool"`
	Snapshot   Snapshot                   `json:"snapshot"`
	AnalyzedAt string                     `json:"analyzedAt"`
	Threshold  float64                    `json:"threshold"`
	Fleet      findings.Fleet             `json:"fleet"`
	Summary    jsonSummary                `json:"summary"`
	Findings   []findings.Finding         `json:"findings"`
	Doomsday   []findings.Rank            `json:"doomsday"`
	Coverage   []findings.CoverageRow     `json:"coverage"`
	Collection []findings.CollectorStatus `json:"collection"`
	Warnings   []string                   `json:"warnings"`
	// CatalogCheck is absent when the analysis was stored by an older build.
	CatalogCheck *findings.CatalogCheck `json:"catalogCheck,omitempty"`
	// Accepted is absent when no accepted-risks file was given.
	Accepted []AcceptedFinding `json:"accepted,omitempty"`
	// Attack maps the findings to MITRE ATT&CK (catalogs/attack.yaml).
	Attack *AttackSummary `json:"attack,omitempty"`
	// Approvals is absent when the MAA request history was not collected.
	Approvals *findings.ApprovalHistory `json:"approvals,omitempty"`
	Notice    string                    `json:"notice"`
}

type jsonTool struct {
	Name           string `json:"name"`
	Version        string `json:"version"`
	InformationURI string `json:"informationUri"`
	Methodology    string `json:"methodology"`
}

type jsonSummary struct {
	Findings   int            `json:"findings"`
	BySeverity map[string]int `json:"bySeverity"`
	Partial    bool           `json:"partial"`
}

// JSON writes the report as JSON that validates against
// schemas/report.v1.json. Findings are in report order (see
// Report.Findings).
func JSON(w io.Writer, r *Report) error {
	a := r.Analysis
	out := jsonReport{
		Schema:       SchemaID,
		Version:      JSONVersion,
		Tool:         jsonTool{Name: "exmachina", Version: a.ToolVersion, InformationURI: ToolURL, Methodology: MethodologyURL},
		Snapshot:     r.Snapshot,
		AnalyzedAt:   a.AnalyzedAt,
		Threshold:    a.Threshold,
		Fleet:        a.Fleet,
		Summary:      jsonSummary{Findings: len(a.Findings), BySeverity: map[string]int{}, Partial: r.Partial()},
		Findings:     nonNil(r.Findings()),
		Doomsday:     nonNil(a.Doomsday),
		Coverage:     nonNil(a.Coverage),
		Collection:   nonNil(a.Collection),
		Warnings:     nonNil(a.Warnings),
		CatalogCheck: a.CatalogCheck,
		Accepted:     r.Accepted,
		Attack:       Attack(r),
		Approvals:    a.Approvals,
		Notice:       ReadOnlyFooter,
	}
	for _, s := range a.BySeverity() {
		out.Summary.BySeverity[s.Severity] = s.Count
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

// nonNil returns s, or an empty slice for nil, so JSON lists are never
// null.
func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}
