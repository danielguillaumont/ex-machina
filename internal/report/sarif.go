package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/danielguillaumont/ex-machina/internal/findings"
)

// SARIF 2.1.0 output for GitHub code scanning. GitHub's requirements are in
// "SARIF support for code scanning" (docs.github.com, read 2026-12-01):
// $schema, version 2.1.0, one physicalLocation per result,
// partialFingerprints.primaryLocationLineHash for de-duplication, and
// properties.security-severity as a string from 0.1 to 10.0.

// SARIFSchema is the $schema GitHub's documentation gives as its example.
const SARIFSchema = "https://json.schemastore.org/sarif-2.1.0.json"

// SARIFLocation is the artifact URI every result points to. Findings are
// about a tenant, not a file, but GitHub only displays results with a
// physical location, and the path must be relative and the same in every
// run.
// TODO(verify): how GitHub code scanning shows a result whose file is not
// in the repository (V-023); check with the Action in M9.
const SARIFLocation = "exmachina/tenant"

// securitySeverity maps a severity to GitHub's security-severity bands:
// over 9.0 critical, 7.0 to 8.9 high, 4.0 to 6.9 medium, 0.1 to 3.9 low.
// Each value sits inside its band, so GitHub shows the same severity as
// Ex Machina.
var securitySeverity = map[string]string{"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "2.0"}

// sarifLevel maps a severity to a SARIF level.
var sarifLevel = map[string]string{"critical": "error", "high": "error", "medium": "warning", "low": "note"}

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool        sarifTool         `json:"tool"`
	Invocations []sarifInvocation `json:"invocations"`
	Results     []sarifResult     `json:"results"`
	Properties  map[string]any    `json:"properties"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version,omitempty"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifHelp struct {
	Text     string `json:"text"`
	Markdown string `json:"markdown"`
}

type sarifRule struct {
	ID                   string         `json:"id"`
	ShortDescription     sarifText      `json:"shortDescription"`
	FullDescription      sarifText      `json:"fullDescription"`
	HelpURI              string         `json:"helpUri"`
	Help                 sarifHelp      `json:"help"`
	DefaultConfiguration sarifLevelConf `json:"defaultConfiguration"`
	Properties           map[string]any `json:"properties"`
}

type sarifLevelConf struct {
	Level string `json:"level"`
}

type sarifInvocation struct {
	ExecutionSuccessful        bool                `json:"executionSuccessful"`
	ToolExecutionNotifications []sarifNotification `json:"toolExecutionNotifications,omitempty"`
}

type sarifNotification struct {
	Level   string    `json:"level"`
	Message sarifText `json:"message"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             sarifText         `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	Properties          map[string]any    `json:"properties"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical  `json:"physicalLocation"`
	LogicalLocations []sarifLogical `json:"logicalLocations,omitempty"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           sarifRegion   `json:"region"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn"`
	EndLine     int `json:"endLine"`
	EndColumn   int `json:"endColumn"`
}

type sarifLogical struct {
	Name               string `json:"name"`
	FullyQualifiedName string `json:"fullyQualifiedName,omitempty"`
	Kind               string `json:"kind"`
}

// SARIF writes the report as SARIF 2.1.0, one run, one rule per finding ID
// that occurs and one result per finding, in report order.
func SARIF(w io.Writer, r *Report) error {
	a := r.Analysis
	run := sarifRun{
		Tool:        sarifTool{Driver: sarifDriver{Name: "exmachina", Version: a.ToolVersion, InformationURI: ToolURL, Rules: []sarifRule{}}},
		Invocations: []sarifInvocation{{ExecutionSuccessful: !r.Partial()}},
		Results:     []sarifResult{},
		Properties: map[string]any{
			"snapshot":     r.Snapshot.Name,
			"snapshotHash": r.Snapshot.Hash,
			"fleet":        a.Fleet,
			"threshold":    a.Threshold,
			"notice":       ReadOnlyFooter,
		},
	}
	for _, c := range a.Collection {
		level := "warning"
		if c.Status == "failed" {
			level = "error"
		}
		msg := fmt.Sprintf("Collector %s %s", c.Name, c.Status)
		if c.Error != "" {
			msg += ": " + c.Error
		}
		run.Invocations[0].ToolExecutionNotifications = append(run.Invocations[0].ToolExecutionNotifications,
			sarifNotification{Level: level, Message: sarifText{Text: msg}})
	}

	ids := r.ByID()
	sort.Slice(ids, func(i, j int) bool { return ids[i].ID < ids[j].ID })
	experimental := map[string]bool{}
	for _, f := range a.Findings {
		experimental[f.ID] = experimental[f.ID] || f.Experimental
	}
	for _, s := range ids {
		url := FindingDocURL(s.ID)
		run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, sarifRule{
			ID:                   s.ID,
			ShortDescription:     sarifText{Text: s.Title},
			FullDescription:      sarifText{Text: s.Title},
			HelpURI:              url,
			Help:                 sarifHelp{Text: fmt.Sprintf("%s: %s. What it is and how to fix it: %s", s.ID, s.Title, url), Markdown: fmt.Sprintf("**%s**: %s\n\n[What it is and how to fix it](%s)", s.ID, s.Title, url)},
			DefaultConfiguration: sarifLevelConf{Level: sarifLevel[s.Severity]},
			Properties: map[string]any{
				"tags":              ruleTags(s.ID, experimental[s.ID]),
				"security-severity": securitySeverity[s.Severity],
			},
		})
	}

	for _, f := range r.Findings() {
		loc := sarifLocation{PhysicalLocation: sarifPhysical{
			ArtifactLocation: sarifArtifact{URI: SARIFLocation},
			Region:           sarifRegion{StartLine: 1, StartColumn: 1, EndLine: 1, EndColumn: 1},
		}}
		if f.Principal != "" {
			loc.LogicalLocations = []sarifLogical{{Name: f.Principal, FullyQualifiedName: f.PrincipalID, Kind: "resource"}}
		}
		props := map[string]any{"severity": f.Severity}
		for k, v := range map[string]string{"principal": f.Principal, "principalKind": f.PrincipalKind,
			"capability": f.Capability, "role": f.Role, "target": f.Target} {
			if v != "" {
				props[k] = v
			}
		}
		if f.Devices != nil {
			props["devices"] = *f.Devices
		}
		if f.Personal != nil {
			props["personal"] = *f.Personal
		}
		if f.Score > 0 {
			props["score"] = f.Score
		}
		if len(f.Paths) > 0 {
			props["path"] = PathText(f.Paths[0], ASCIIArrow)
		}
		run.Results = append(run.Results, sarifResult{
			RuleID:              f.ID,
			Level:               sarifLevel[f.Severity],
			Message:             sarifText{Text: f.Detail},
			Locations:           []sarifLocation{loc},
			PartialFingerprints: map[string]string{"primaryLocationLineHash": Fingerprint(f)},
			Properties:          props,
		})
	}

	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(sarifLog{Schema: SARIFSchema, Version: "2.1.0", Runs: []sarifRun{run}})
}

// Fingerprint identifies a finding across runs: the answer-key identity
// (ID, principal, capability, role, target), with the principal's object
// ID when known so a rename does not make a new alert.
func Fingerprint(f findings.Finding) string {
	who := f.PrincipalID
	if who == "" {
		who = f.Principal
	}
	sum := sha256.Sum256([]byte(strings.Join([]string{f.ID, who, f.Capability, f.Role, f.Target}, "|")))
	return hex.EncodeToString(sum[:16])
}

func ruleTags(id string, experimental bool) []string {
	tags := []string{"security", "intune"}
	if strings.HasPrefix(id, "EXM-F-") {
		tags = append(tags, "four-eyes", "modelled")
	} else {
		tags = append(tags, "reach")
	}
	if experimental {
		tags = append(tags, "experimental")
	}
	return tags
}
