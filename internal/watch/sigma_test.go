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
	sigma, err := Sigma(c, logs, params)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"type: event_count", "- exm_w_901_event", "timespan: 90m", "gte: 3", "name: exm_w_901_event", "condition: selection and not filter_2", "TODO_VERIFY_actor_field"} {
		if !strings.Contains(sigma, want) {
			t.Errorf("Sigma lacks %q:\n%s", want, sigma)
		}
	}
	// Only the correlation (the first document) carries a level.
	if strings.Count(sigma, "level: ") != 1 || strings.Index(sigma, "level: ") > strings.Index(sigma, "\n---\n") {
		t.Errorf("only the correlation may carry a level:\n%s", sigma)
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
