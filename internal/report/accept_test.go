package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

var acceptToday = time.Date(2026, 12, 17, 15, 0, 0, 0, time.UTC)

func TestParseAcceptancesRefusesBadEntries(t *testing.T) {
	cases := map[string]string{
		"unknown field":     "version: 1\naccepted:\n  - {finding: EXM-R-001, principal: x, reason: r, owner: o, expires: 2027-01-01, scope: all}\n",
		"bad finding ID":    "version: 1\naccepted:\n  - {finding: R-001, principal: x, reason: r, owner: o, expires: 2027-01-01}\n",
		"no principal":      "version: 1\naccepted:\n  - {finding: EXM-R-001, reason: r, owner: o, expires: 2027-01-01}\n",
		"no reason":         "version: 1\naccepted:\n  - {finding: EXM-R-001, principal: x, owner: o, expires: 2027-01-01}\n",
		"no owner":          "version: 1\naccepted:\n  - {finding: EXM-R-001, principal: x, reason: r, expires: 2027-01-01}\n",
		"bad date":          "version: 1\naccepted:\n  - {finding: EXM-R-001, principal: x, reason: r, owner: o, expires: next year}\n",
		"wrong version":     "version: 2\naccepted: []\n",
		"version missing":   "accepted: []\n",
		"not a list":        "version: 1\naccepted: {finding: EXM-R-001}\n",
		"whitespace reason": "version: 1\naccepted:\n  - {finding: EXM-R-001, principal: x, reason: '  ', owner: o, expires: 2027-01-01}\n",
	}
	for name, raw := range cases {
		if _, err := ParseAcceptances([]byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestAccept(t *testing.T) {
	r := fixtureReport(t, "bluebook-small")
	all, critical := len(r.Analysis.Findings), failCount(r)
	list, err := ParseAcceptances([]byte(`version: 1
accepted:
  - finding: EXM-R-001
    principal: nathan@bluebook.test
    reason: Break-glass account; sign-ins alert the SOC.
    owner: secops@bluebook.test
    expires: 2027-03-31
  - finding: EXM-R-001
    principal: 4983b2c7-1e0d-5151-91b3-9bcc4d4d2afc # jay, by object ID
    capability: wipe
    reason: Wipe is the job.
    owner: secops@bluebook.test
    expires: 2027-03-31
  - finding: EXM-R-005
    principal: "*"
    reason: Expired.
    owner: secops@bluebook.test
    expires: 2026-12-17
  - finding: EXM-F-012
    principal: "*"
    reason: Not in this tenant.
    owner: secops@bluebook.test
    expires: 2027-03-31
`))
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Accept(list, acceptToday); err != nil {
		t.Fatal(err)
	}
	// nathan has 3 EXM-R-001 findings; jay's wipe is 1 of his 2.
	if len(r.Accepted) != 4 {
		t.Fatalf("accepted %d findings, want 4: %+v", len(r.Accepted), r.Accepted)
	}
	if got := len(r.Analysis.Findings); got != all-4 {
		t.Errorf("%d findings left, want %d", got, all-4)
	}
	if got := failCount(r); got != critical-4 {
		t.Errorf("--fail-on critical counts %d, want %d", got, critical-4)
	}
	for _, f := range r.Findings() {
		if f.ID == "EXM-R-001" && f.Principal == "nathan@bluebook.test" {
			t.Errorf("accepted finding still reported: %+v", f)
		}
	}
	w := strings.Join(r.Analysis.Warnings, "\n")
	for _, want := range []string{"EXM-R-005 for * expired on 2026-12-17", "EXM-F-012 for * matches no finding"} {
		if !strings.Contains(w, want) {
			t.Errorf("warnings have no %q:\n%s", want, w)
		}
	}
}

func TestAcceptRefusesMoreThanAYear(t *testing.T) {
	r := fixtureReport(t, "bluebook-small")
	list := []Acceptance{{Finding: "EXM-R-001", Principal: "*", Reason: "r", Owner: "o", Expires: "2028-01-01"}}
	if err := r.Accept(list, acceptToday); err == nil || !strings.Contains(err.Error(), "more than a year") {
		t.Fatalf("got %v", err)
	}
	if len(r.Accepted) != 0 {
		t.Error("a refused file still accepted findings")
	}
}

// Every format shows accepted findings apart; JSON still validates and
// SARIF marks them suppressed.
func TestAcceptedInEveryFormat(t *testing.T) {
	r := fixtureReport(t, "bluebook-small")
	list := []Acceptance{{Finding: "EXM-R-005", Principal: "*", Reason: "Reviewed <quarterly>", Owner: "secops", Expires: "2027-03-31"}}
	if err := r.Accept(list, acceptToday); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := JSON(&b, r); err != nil {
		t.Fatal(err)
	}
	if err := validate(t, reportSchema(t), b.Bytes()); err != nil {
		t.Fatalf("JSON does not validate: %v", err)
	}
	var j struct {
		Accepted []AcceptedFinding `json:"accepted"`
	}
	if err := json.Unmarshal(b.Bytes(), &j); err != nil || len(j.Accepted) != 2 {
		t.Fatalf("JSON accepted: %v, %d entries", err, len(j.Accepted))
	}

	b.Reset()
	if err := SARIF(&b, r); err != nil {
		t.Fatal(err)
	}
	var s struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Rules []struct{ ID string } `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID       string `json:"ruleId"`
				Suppressions []struct {
					Kind, Status, Justification string
				} `json:"suppressions"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(b.Bytes(), &s); err != nil {
		t.Fatal(err)
	}
	suppressed, rule := 0, false
	for _, res := range s.Runs[0].Results {
		if res.RuleID == "EXM-R-005" {
			if len(res.Suppressions) != 1 || res.Suppressions[0].Status != "accepted" || res.Suppressions[0].Kind != "external" {
				t.Errorf("EXM-R-005 result not suppressed: %+v", res)
			}
			suppressed++
		}
	}
	for _, x := range s.Runs[0].Tool.Driver.Rules {
		rule = rule || x.ID == "EXM-R-005"
	}
	if suppressed != 2 || !rule {
		t.Errorf("SARIF: %d suppressed EXM-R-005 results, rule present %v; want 2, true", suppressed, rule)
	}

	b.Reset()
	if err := Markdown(&b, r); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "## Accepted risks") {
		t.Error("Markdown has no accepted risks section")
	}
	b.Reset()
	if err := HTML(&b, r); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), `id="accepted-h"`) || strings.Contains(b.String(), "<quarterly>") {
		t.Error("HTML has no accepted risks section, or the reason is not escaped")
	}
	b.Reset()
	if err := Terminal(&b, r, TerminalOptions{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "ACCEPTED RISKS  2") {
		t.Errorf("terminal has no accepted risks section:\n%s", b.String())
	}
}

func failCount(r *Report) int {
	n, _ := r.AtOrAbove(FailPolicy{Severity: "critical"})
	return n
}
