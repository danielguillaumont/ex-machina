package watch

import (
	"regexp"
	"strings"
	"testing"
	"time"
)

// TestExportSigmaGolden is the CI check for the Sigma export.
func TestExportSigmaGolden(t *testing.T) {
	c, logs, params := exportInputs(t)
	sigma, err := Sigma(c, logs, params)
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "rules.sigma.yml", sigma)
	// Intune has no Sigma service: its rules are listed, not exported.
	if !strings.Contains(sigma, "EXM-W-005 (intune_audit)") || strings.Contains(sigma, "title: Burst of destructive") {
		t.Error("Intune rules must be listed as not exported to Sigma")
	}
}

func TestSigmaThresholdOnEntraLog(t *testing.T) {
	c, logs, params := exportInputs(t)
	burst := Rule{
		ID: "EXM-W-901", Title: "Many approver adds", Stage: StagePrecursor, Severity: "high", Log: LogEntraAudit,
		Description: "d",
		Where:       []Cond{{Field: "action", Op: OpEquals, Value: "group.member.add"}, {Field: "target", Op: OpNotInList, List: "approver_groups"}},
		Threshold:   &Threshold{Count: 3, Window: Duration(90 * time.Minute), By: "actor"},
		References:  []Reference{{Title: "r", URL: "https://example.test", Date: "2026-12-02"}},
	}
	c.Rules = []Rule{burst}
	// The real field names for actor and target are not verified, so the
	// rule would be skipped. Map them here to test the structure.
	lm, err := logs.get(LogEntraAudit)
	if err != nil {
		t.Fatal(err)
	}
	// A Sigma name is used only when it matches a verified column.
	verified := "2026-12-02"
	for f, n := range map[string]string{"actor": "Actor", "target": "Target"} {
		lm.Sigma.Fields[f] = n
		lm.KQL.Columns[f] = Column{Expr: n, Source: "https://example.test", Verified: &verified}
	}
	params.Lists["approver_groups"] = []string{`MAA-*`, `a?b\c`}
	sigma, err := Sigma(c, logs, params)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"type: event_count", "- exm_w_901_event", "timespan: 90m", "gte: 3", "name: exm_w_901_event",
		"condition: selection and not filter_2", "- Actor", `MAA-\*`, `a\?b\\c`} {
		if !strings.Contains(sigma, want) {
			t.Errorf("Sigma lacks %q:\n%s", want, sigma)
		}
	}
	// Only the correlation (the first document) carries a level.
	if strings.Count(sigma, "level: ") != 1 || strings.Index(sigma, "level: ") > strings.Index(sigma, "\n---\n") {
		t.Errorf("only the correlation may carry a level:\n%s", sigma)
	}
}

// Review finding: a TODO_VERIFY_ field is valid Sigma and would silently
// match nothing, or everything under "not". Such rules are not exported.
func TestSigmaSkipsRulesWithUnverifiedNames(t *testing.T) {
	c, logs, params := exportInputs(t)
	sigma, err := Sigma(c, logs, params)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(sigma, "\n") {
		if strings.Contains(line, "TODO_VERIFY_") && !strings.HasPrefix(line, "#") {
			t.Errorf("a TODO token reached a rule: %q", line)
		}
	}
	for _, want := range []string{"EXM-W-001 (target field)", "EXM-W-003 (props.role field)"} {
		if !strings.Contains(sigma, want) {
			t.Errorf("header does not list %q:\n%s", want, sigma)
		}
	}
	burst := Rule{
		ID: "EXM-W-902", Title: "t", Stage: StagePrecursor, Severity: "high", Log: LogEntraAudit, Description: "d",
		Where:      []Cond{{Field: "action", Op: OpEquals, Value: "group.member.add"}, {Field: "actor", Op: OpNotInList, List: "approver_groups"}},
		References: []Reference{{Title: "r", URL: "https://example.test", Date: "2026-12-02"}},
	}
	c.Rules = []Rule{burst}
	sigma, err = Sigma(c, logs, params)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(sigma, "\ntitle:") || !strings.Contains(sigma, "EXM-W-902 (actor field)") {
		t.Errorf("a rule whose negative filter uses an unmapped field must not be exported:\n%s", sigma)
	}
}

func TestCheckSigmaCatchesBrokenRules(t *testing.T) {
	good := "title: t\nid: " + sigmaID("x") + "\nlogsource: {product: azure}\ndetection: {selection: {a: b}, condition: selection}\nlevel: high\n"
	if err := CheckSigma(good); err != nil {
		t.Fatalf("good: %v", err)
	}
	corr := "title: c\nid: " + sigmaID("c") + "\ncorrelation: {type: event_count, rules: [base], group-by: [a], timespan: 1m, condition: {gte: 2}}\n---\n" +
		"title: b\nid: " + sigmaID("b") + "\nname: base\nlogsource: {product: azure}\ndetection: {selection: {a: b}, condition: selection}\n"
	if err := CheckSigma(corr); err != nil {
		t.Fatalf("correlation: %v", err)
	}
	for name, bad := range map[string]string{
		"empty":            "",
		"no title":         strings.Replace(good, "title: t", "titel: t", 1),
		"bad id":           strings.Replace(good, sigmaID("x"), "1234", 1),
		"duplicate id":     good + "---\n" + good,
		"bad level":        strings.Replace(good, "level: high", "level: severe", 1),
		"undefined term":   strings.Replace(good, "condition: selection", "condition: selection and not filter_1", 1),
		"no logsource":     strings.Replace(good, "logsource: {product: azure}\n", "", 1),
		"dangling rule":    strings.Replace(corr, "name: base", "name: other", 1),
		"correlation keys": strings.Replace(corr, "timespan: 1m, ", "", 1),
		"not yaml":         "title: [",
	} {
		if err := CheckSigma(bad); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestSigmaIDIsStableUUIDv5(t *testing.T) {
	a, b := sigmaID("EXM-W-001"), sigmaID("EXM-W-001")
	if a != b || !regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(a) || a == sigmaID("EXM-W-002") {
		t.Fatalf("sigmaID: %s %s", a, sigmaID("EXM-W-002"))
	}
}

// Review finding: the Sigma export checked only that a field had a Sigma
// name, not that the name was verified. A field is now used only when its
// Sigma name equals its verified Log Analytics column.
func TestSigmaNeedsVerifiedFieldNames(t *testing.T) {
	c, logs, params := exportInputs(t)
	var entra *LogMap
	for i := range logs.Logs {
		if logs.Logs[i].Log == LogEntraAudit {
			entra = &logs.Logs[i]
		}
	}
	if entra == nil || entra.Sigma == nil {
		t.Fatal("no Sigma mapping for the Entra audit log")
	}
	for _, f := range []string{"action", "result"} {
		col := entra.KQL.Columns[f]
		if col.Verified == nil || col.Expr != entra.Sigma.Fields[f] {
			t.Fatalf("%s: the catalog's Sigma name %q is not its verified column %+v", f, entra.Sigma.Fields[f], col)
		}
	}
	r := Rule{
		ID: "EXM-W-903", Title: "t", Stage: StagePrecursor, Severity: "high", Log: LogEntraAudit, Description: "d",
		Where:      []Cond{{Field: "result", Op: OpEquals, Value: "failure"}},
		References: []Reference{{Title: "r", URL: "https://example.test", Date: "2026-12-02"}},
	}
	c.Rules = []Rule{r}
	sigma, err := Sigma(c, logs, params)
	if err != nil || !strings.Contains(sigma, "\ntitle:") {
		t.Fatalf("a rule on a verified field must be exported: %v\n%s", err, sigma)
	}

	col := entra.KQL.Columns["result"]
	col.Verified = nil
	entra.KQL.Columns["result"] = col
	sigma, err = Sigma(c, logs, params)
	if err != nil || strings.Contains(sigma, "\ntitle:") || !strings.Contains(sigma, "EXM-W-903 (result field)") {
		t.Errorf("a rule on an unverified field must be withheld: %v\n%s", err, sigma)
	}

	col.Verified = entra.KQL.Columns["action"].Verified
	entra.KQL.Columns["result"] = col
	entra.Sigma.Fields["result"] = "ResultType"
	sigma, err = Sigma(c, logs, params)
	if err != nil || strings.Contains(sigma, "\ntitle:") {
		t.Errorf("a Sigma name other than the verified column must be withheld: %v\n%s", err, sigma)
	}
}
