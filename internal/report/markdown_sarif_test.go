package report

import (
	"bytes"
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/danielguillaumont/ex-machina/internal/findings"
)

func TestMarkdownGolden(t *testing.T) {
	for _, name := range fixtureNames(t) {
		t.Run(name, func(t *testing.T) {
			r := fixtureReport(t, name)
			var b bytes.Buffer
			if err := Render(&b, r, "md", false); err != nil {
				t.Fatal(err)
			}
			out := b.String()
			if !strings.HasSuffix(out, ReadOnlyFooter+"\n") {
				t.Error("no read-only footer at the end")
			}
			for _, s := range r.ByID() {
				if !strings.Contains(out, "### "+s.ID+": ") {
					t.Errorf("no section for %s", s.ID)
				}
			}
			if strings.Contains(out, "<") && !strings.Contains(out, `\<`) {
				t.Error("unescaped HTML in Markdown")
			}
			golden(t, name+".md", b.Bytes())
		})
	}
}

func TestMarkdownForgedKeyFirst(t *testing.T) {
	var b bytes.Buffer
	if err := Markdown(&b, fixtureReport(t, "bluebook-forged-key")); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	forged, doomsday := strings.Index(out, "## The second key can be forged"), strings.Index(out, "## Doomsday list")
	f016, first := strings.Index(out, "### EXM-F-016"), strings.Index(out, "### EXM-")
	if forged < 0 || forged > doomsday || f016 != first {
		t.Errorf("EXM-F-016 is not first (forged %d, doomsday %d, F-016 %d, first ID %d)", forged, doomsday, f016, first)
	}
}

func TestMarkdownEscaping(t *testing.T) {
	if got := mdCell("a|b <script> [x](y)\nz"); got != `a\|b \<script\> \[x\](y) z` {
		t.Errorf("mdCell = %q", got)
	}
	if got := mdText("run_platform_script `Group.ReadWrite.All`"); got != "run_platform_script `Group.ReadWrite.All`" {
		t.Errorf("mdText changed safe text: %q", got)
	}
}

// sarifSchema compiles the official SARIF 2.1.0 schema, saved from
// https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json
// (see testdata/README.md).
func sarifSchema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	const id = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
	f, err := os.Open("testdata/sarif-schema-2.1.0.json")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	doc, err := jsonschema.UnmarshalJSON(f)
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource(id, doc); err != nil {
		t.Fatal(err)
	}
	s, err := c.Compile(id)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

type sarifCheck struct {
	Runs []struct {
		Tool struct {
			Driver struct {
				Rules []struct {
					ID               string `json:"id"`
					ShortDescription struct {
						Text string `json:"text"`
					} `json:"shortDescription"`
					Properties struct {
						Tags             []string `json:"tags"`
						SecuritySeverity string   `json:"security-severity"`
					} `json:"properties"`
				} `json:"rules"`
			} `json:"driver"`
		} `json:"tool"`
		Invocations []struct {
			ExecutionSuccessful bool `json:"executionSuccessful"`
		} `json:"invocations"`
		Results []struct {
			RuleID  string `json:"ruleId"`
			Level   string `json:"level"`
			Message struct {
				Text string `json:"text"`
			} `json:"message"`
			Locations []struct {
				PhysicalLocation struct {
					ArtifactLocation struct {
						URI string `json:"uri"`
					} `json:"artifactLocation"`
				} `json:"physicalLocation"`
			} `json:"locations"`
			PartialFingerprints map[string]string `json:"partialFingerprints"`
		} `json:"results"`
	} `json:"runs"`
}

// band is GitHub's security-severity band for a score.
func band(score float64) string {
	switch {
	case score > 9.0:
		return "critical"
	case score >= 7.0:
		return "high"
	case score >= 4.0:
		return "medium"
	case score > 0:
		return "low"
	}
	return ""
}

func TestSARIFGoldenSchemaAndGitHubRules(t *testing.T) {
	schema := sarifSchema(t)
	for _, name := range fixtureNames(t) {
		t.Run(name, func(t *testing.T) {
			r := fixtureReport(t, name)
			var b bytes.Buffer
			if err := Render(&b, r, "sarif", false); err != nil {
				t.Fatal(err)
			}
			if err := validate(t, schema, b.Bytes()); err != nil {
				t.Fatalf("SARIF does not validate against the 2.1.0 schema: %v", err)
			}
			golden(t, name+".sarif", b.Bytes())

			var s sarifCheck
			if err := json.Unmarshal(b.Bytes(), &s); err != nil {
				t.Fatal(err)
			}
			if len(s.Runs) != 1 {
				t.Fatalf("%d runs", len(s.Runs))
			}
			run := s.Runs[0]
			// A rule carries the highest severity among its findings: some
			// IDs vary by case (ADR-026, ADR-028).
			rank := map[string]int{"low": 1, "medium": 2, "high": 3, "critical": 4}
			severity := map[string]string{}
			for _, f := range r.Analysis.Findings {
				if rank[f.Severity] > rank[severity[f.ID]] {
					severity[f.ID] = f.Severity
				}
			}
			rules := map[string]bool{}
			for _, rule := range run.Tool.Driver.Rules {
				if rules[rule.ID] {
					t.Errorf("%s: more than one rule", rule.ID)
				}
				rules[rule.ID] = true
				score, err := strconv.ParseFloat(rule.Properties.SecuritySeverity, 64)
				if err != nil || band(score) != severity[rule.ID] {
					t.Errorf("%s: security-severity %q is not in the %s band", rule.ID, rule.Properties.SecuritySeverity, severity[rule.ID])
				}
				if n := len(rule.ShortDescription.Text); n == 0 || n > 1024 {
					t.Errorf("%s: shortDescription of %d characters (GitHub: 1 to 1024)", rule.ID, n)
				}
				if len(rule.Properties.Tags) > 10 || rule.Properties.Tags[0] != "security" {
					t.Errorf("%s: tags %v", rule.ID, rule.Properties.Tags)
				}
			}
			if len(run.Results) != len(r.Analysis.Findings) {
				t.Errorf("%d results for %d findings", len(run.Results), len(r.Analysis.Findings))
			}
			seen := map[string]bool{}
			for i, res := range run.Results {
				if !rules[res.RuleID] || res.Message.Text == "" || res.Level == "" {
					t.Errorf("result %d: rule %q, message %q, level %q", i, res.RuleID, res.Message.Text, res.Level)
				}
				if len(res.Locations) != 1 || res.Locations[0].PhysicalLocation.ArtifactLocation.URI != SARIFLocation {
					t.Errorf("result %d: locations %+v", i, res.Locations)
				}
				fp := res.PartialFingerprints["primaryLocationLineHash"]
				if fp == "" || seen[fp] {
					t.Errorf("result %d: fingerprint %q missing or repeated", i, fp)
				}
				seen[fp] = true
			}
			if r.Analysis.Findings[0].ID != "" && run.Results[0].RuleID != r.Findings()[0].ID {
				t.Error("results are not in report order")
			}
			if !run.Invocations[0].ExecutionSuccessful {
				t.Error("a complete collection reported as unsuccessful")
			}
		})
	}
}

func TestSARIFPartialCollection(t *testing.T) {
	r := fixtureReport(t, "bluebook-scoped")
	r.Analysis.Collection = []findings.CollectorStatus{{Name: "groups", Status: "failed", Error: "403"}}
	var b bytes.Buffer
	if err := SARIF(&b, r); err != nil {
		t.Fatal(err)
	}
	if err := validate(t, sarifSchema(t), b.Bytes()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), `"executionSuccessful": false`) || !strings.Contains(b.String(), "Collector groups failed: 403") {
		t.Errorf("partial collection not reported:\n%s", b.String())
	}
}

func TestFingerprint(t *testing.T) {
	f := findings.Finding{ID: "EXM-R-001", Principal: "hal@x", PrincipalID: "u1", Capability: "wipe", Detail: "one"}
	g := f
	g.Detail, g.Principal, g.Score = "two", "renamed@x", 50
	if Fingerprint(f) != Fingerprint(g) {
		t.Error("fingerprint changed with detail, name or score")
	}
	for _, h := range []findings.Finding{
		{ID: "EXM-R-002", PrincipalID: "u1", Capability: "wipe"},
		{ID: "EXM-R-001", PrincipalID: "u2", Capability: "wipe"},
		{ID: "EXM-R-001", PrincipalID: "u1", Capability: "retire"},
		{ID: "EXM-R-001", PrincipalID: "u1", Capability: "wipe", Target: "t"},
	} {
		if Fingerprint(h) == Fingerprint(f) {
			t.Errorf("same fingerprint for %+v", h)
		}
	}
}
