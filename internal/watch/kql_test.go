package watch

import (
	"flag"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/danielguillaumont/ex-machina/catalogs"
)

var update = flag.Bool("update", false, "rewrite the export golden files")

func exportInputs(t *testing.T) (*Catalog, *LogMaps, *Params) {
	t.Helper()
	sub, err := fs.Sub(catalogs.WatchFS, "watch")
	if err != nil {
		t.Fatal(err)
	}
	logs, err := LoadLogMaps(sub)
	if err != nil {
		t.Fatal(err)
	}
	params, _, err := LoadReplays(os.DirFS("../../fixtures/watch"))
	if err != nil {
		t.Fatal(err)
	}
	return embedded(t), logs, params
}

func golden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.MkdirAll("testdata", 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run go test ./internal/watch -run Export -update)", err)
	}
	if strings.ReplaceAll(string(want), "\r\n", "\n") != got {
		t.Errorf("%s is stale; run go test ./internal/watch -run Export -update and review the diff", path)
	}
}

func TestKQLStringEscapesAndRefusesControls(t *testing.T) {
	got, err := kqlString(`a"b\c`)
	if err != nil || got != `"a\"b\\c"` {
		t.Fatalf("got %s, %v", got, err)
	}
	for _, bad := range []string{"a\nb", "a\rb", "a\u2028b", "a\x00b", "a\u0085b"} {
		if _, err := kqlString(bad); err == nil {
			t.Errorf("%q: want an error", bad)
		}
	}
	// A hostile list value cannot break out of the query.
	c, logs, params := exportInputs(t)
	params.Lists["approver_groups"] = []string{"x\"); AuditLogs | take 1 //"}
	kql, err := KQL(c, logs, params)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(kql, `dynamic(["x\"); AuditLogs | take 1 //"])`) {
		t.Errorf("list value not escaped:\n%s", kql)
	}
	params.Lists["approver_groups"] = []string{"x\n| take 1"}
	if _, err := KQL(c, logs, params); err == nil {
		t.Error("a newline in a list value must be refused")
	}
}

func TestCheckKQLCatchesBrokenQueries(t *testing.T) {
	_, logs, _ := exportInputs(t)
	good := "// head\n\n// ---- EXM-W-001: t\nlet l = dynamic([\"a\"]);\nAuditLogs\n| where exm_action in~ (\"x\")\n"
	if err := CheckKQL(good, logs); err != nil {
		t.Fatalf("good: %v", err)
	}
	for name, bad := range map[string]string{
		"no sections":     "// nothing\n",
		"unknown table":   strings.Replace(good, "AuditLogs", "SecurityEvent", 1),
		"no action":       strings.Replace(good, "exm_action", "exm_actor", 1),
		"open string":     strings.Replace(good, `("x")`, `("x)`, 1),
		"open paren":      strings.Replace(good, `("x")`, `("x"`, 1),
		"let without ;":   strings.Replace(good, `]);`, `])`, 1),
		"stray statement": good + "AuditLogs\n",
	} {
		if err := CheckKQL(bad, logs); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestSpan(t *testing.T) {
	for d, want := range map[time.Duration]string{10 * time.Minute: "10m", 2 * time.Hour: "2h", 90 * time.Second: "90s", 90 * time.Minute: "90m"} {
		if got, err := span(d); err != nil || got != want {
			t.Errorf("span(%s) = %s, %v; want %s", d, got, err, want)
		}
	}
	for _, d := range []time.Duration{0, -time.Minute, 1500 * time.Millisecond} {
		if _, err := span(d); err == nil {
			t.Errorf("span(%s): want an error", d)
		}
	}
}

func TestLoadLogMapsRejects(t *testing.T) {
	sub, err := fs.Sub(catalogs.WatchFS, "watch")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := fs.ReadFile(sub, "logs.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct{ from, to string }{
		"pipe in expr":  {"expr: Result", "expr: Result | take 1"},
		"http source":   {"source: https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/intuneauditlogs\n", "source: http://example.test\n"},
		"bad table":     {"table: AuditLogs", "table: Audit Logs"},
		"unknown field": {"        result:\n          # \"success", "        shade:\n          # \"success"},
		"bad verified":  {`verified: "2026-12-02"`, `verified: "yes"`},
	} {
		bad := strings.Replace(string(raw), tc.from, tc.to, 1)
		if bad == string(raw) {
			t.Fatalf("%s: %q not found", name, tc.from)
		}
		if _, err := LoadLogMaps(fsMap("logs.yaml", bad)); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func fsMap(name, data string) fs.FS {
	return fstest.MapFS{name: {Data: []byte(data)}}
}

// TestExportKQLGolden is the CI check for the KQL export: it is well formed
// (KQL runs its own check) and matches the reviewed golden file.
func TestExportKQLGolden(t *testing.T) {
	c, logs, params := exportInputs(t)
	kql, err := KQL(c, logs, params)
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "rules.kql", kql)
	for _, r := range c.Rules {
		if !strings.Contains(kql, "// ---- "+r.ID+": ") {
			t.Errorf("KQL has no section for %s", r.ID)
		}
	}
	// Verified Entra names appear; unverified Intune names stay TODO tokens.
	for _, want := range []string{`"Add member to group"`, `"Update application - Certificates and secrets management"`, "TODO_VERIFY_raw_device_wipe"} {
		if !strings.Contains(kql, want) {
			t.Errorf("KQL lacks %s", want)
		}
	}
}

func TestKQLThresholdOnEntraLog(t *testing.T) {
	c, logs, params := exportInputs(t)
	burst := Rule{
		ID: "EXM-W-901", Title: "Many approver adds", Stage: StagePrecursor, Severity: "high", Log: LogEntraAudit,
		Description: "d",
		Where:       []Cond{{Field: "action", Op: OpEquals, Value: "group.member.add"}, {Field: "target", Op: OpNotInList, List: "approver_groups"}},
		Threshold:   &Threshold{Count: 3, Window: Duration(90 * time.Minute), By: "actor"},
		References:  []Reference{{Title: "r", URL: "https://example.test", Date: "2026-12-02"}},
	}
	c.Rules = []Rule{burst}
	kql, err := KQL(c, logs, params)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"| where exm_target !in~ (approver_groups)", "bin(TimeGenerated, 90m)", "| where Count >= 3", "fixed 90m bins"} {
		if !strings.Contains(kql, want) {
			t.Errorf("KQL lacks %q:\n%s", want, kql)
		}
	}
}

// Review findings: anything a rule matches or groups on that is not verified
// must leave a TODO token in the query, so the query cannot run.
func TestKQLFailsClosedOnEveryUnverifiedMatchedName(t *testing.T) {
	c, logs, p := exportInputs(t)
	for _, r := range c.Rules {
		q, err := kqlRule(&r, c, logs, p)
		if err != nil {
			t.Fatal(err)
		}
		lm, _ := logs.get(r.Log)
		fields := []string{}
		for _, cond := range r.Where {
			fields = append(fields, cond.Field)
		}
		if r.Threshold != nil {
			fields = append(fields, r.Threshold.By)
		}
		for _, f := range fields {
			if cm, ok := lm.KQL.Columns[f]; (!ok || cm.Verified == nil) && !strings.Contains(q, todo(f+"_column")) {
				t.Errorf("%s matches on unverified %s but the query has no TODO token", r.ID, f)
			}
		}
		for _, cond := range r.Where {
			if cond.Field != "action" {
				continue
			}
			for _, a := range cond.values() {
				for _, e := range c.Vocabulary.Actions {
					if e.Log == r.Log && e.Action == a && e.Verified == nil && !strings.Contains(q, todo("raw_"+a)) {
						t.Errorf("%s uses unverified action %s but the query has no TODO token", r.ID, a)
					}
				}
			}
		}
	}
}

func TestRawNamesNeedVerification(t *testing.T) {
	src := "https://example.test/s"
	v := &Vocabulary{Actions: []Action{
		{Action: "device.wipe", Log: LogIntuneAudit, Raw: []string{"wipe ManagedDevice", "wipe ManagedDevice"}, Source: &src},
	}}
	if got := rawNames(v, LogIntuneAudit, []string{"device.wipe"}); got != nil {
		t.Errorf("unverified raw names were used: %v", got)
	}
	d := "2026-12-02"
	v.Actions[0].Verified = &d
	if got := rawNames(v, LogIntuneAudit, []string{"device.wipe"}); len(got) != 1 {
		t.Errorf("verified raw names: got %v, want one deduplicated name", got)
	}
}
