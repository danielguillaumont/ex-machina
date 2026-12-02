package report

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/auth"
	"github.com/danielguillaumont/ex-machina/internal/bluebook"
	"github.com/danielguillaumont/ex-machina/internal/catalog"
	"github.com/danielguillaumont/ex-machina/internal/collect"
	"github.com/danielguillaumont/ex-machina/internal/findings"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

var update = flag.Bool("update", false, "rewrite the golden files in testdata")

const fixturesRoot = "../../fixtures"

// fixtureReport analyzes a BlueBook fixture's oracle snapshot, with the
// token audit collect would record, and fixed metadata so reports are
// byte-stable.
func fixtureReport(t *testing.T, name string) *Report {
	t.Helper()
	dir := filepath.Join(fixturesRoot, name)
	tn, err := bluebook.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	snap := tn.Snapshot()
	raw, err := os.ReadFile(filepath.Join(dir, bluebook.TokenAuditFile))
	if err != nil {
		t.Fatal(err)
	}
	var a auth.Audit
	if err := json.Unmarshal(raw, &a); err != nil {
		t.Fatal(err)
	}
	snap.TokenAudits = []store.TokenAudit{{Principal: a.Principal, AppOnly: a.AppOnly, Permissions: a.Permissions,
		WritePermissions: auth.WritePermissionsOf(a.Permissions)}}
	key, err := bluebook.LoadAnswerKey(filepath.Join(dir, bluebook.AnswerKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	cat, err := catalog.Default()
	if err != nil {
		t.Fatal(err)
	}
	an := findings.Analyze(snap, cat, findings.Options{Threshold: key.Threshold})
	an.SnapshotHash, an.ToolVersion, an.AnalyzedAt = snap.Hash(), "v0.0.0-test", "2026-12-01T00:00:00Z"
	return &Report{Analysis: an, Snapshot: Snapshot{Name: name + store.Extension, Hash: an.SnapshotHash,
		CollectedAt: "2026-12-01T00:00:00Z", Source: "replay:fixtures/" + name, TenantID: tn.TenantID,
		APIVersions: APIVersionsOf(collect.APIVersions())}}
}

func fixtureNames(t *testing.T) []string {
	t.Helper()
	dirs, err := bluebook.Dirs(fixturesRoot)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, d := range dirs {
		out = append(out, filepath.Base(d))
	}
	return out
}

// golden compares got with testdata/name, or rewrites it with -update.
func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.MkdirAll("testdata", 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run: go test ./internal/report -update)", err)
	}
	if !bytes.Equal(bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n")), got) {
		t.Errorf("%s differs from the golden file; if the change is intended, run: go test ./internal/report -update\n--- got ---\n%s", path, got)
	}
}

func TestTerminalGolden(t *testing.T) {
	for _, name := range fixtureNames(t) {
		t.Run(name, func(t *testing.T) {
			var b bytes.Buffer
			if err := Terminal(&b, fixtureReport(t, name), TerminalOptions{Hint: "hint line"}); err != nil {
				t.Fatal(err)
			}
			out := b.String()
			if strings.Contains(out, "\x1b[") {
				t.Error("color codes without Color")
			}
			if !strings.HasSuffix(out, "hint line\n"+ReadOnlyFooter+"\n") {
				t.Error("report does not end with the hint and the read-only footer")
			}
			golden(t, name+".terminal.txt", b.Bytes())
		})
	}
}

func TestTerminalColorAndTop(t *testing.T) {
	r := fixtureReport(t, "bluebook-small")
	var b bytes.Buffer
	if err := Terminal(&b, r, TerminalOptions{Color: true, Top: 2}); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	if !strings.Contains(out, ansiBold+ansiRed+"CRITICAL") {
		t.Error("critical severity is not bold red")
	}
	if !strings.Contains(out, "top 2 of ") || strings.Contains(out, "\n    3 ") {
		t.Errorf("Top 2 not applied:\n%s", out)
	}
}

func TestFindingsOrder(t *testing.T) {
	r := fixtureReport(t, "bluebook-forged-key")
	fs := r.Findings()
	if fs[0].ID != findings.FourEyesForgedKey {
		t.Fatalf("first finding %s, want EXM-F-016", fs[0].ID)
	}
	seenOther := false
	for i, f := range fs {
		if f.ID != findings.FourEyesForgedKey {
			seenOther = true
		} else if seenOther {
			t.Errorf("EXM-F-016 at %d after other findings", i)
		}
		if i > 0 && f.ID != findings.FourEyesForgedKey && fs[i-1].ID != findings.FourEyesForgedKey &&
			SeverityRank(fs[i-1].Severity) > SeverityRank(f.Severity) {
			t.Errorf("%s (%s) after %s (%s)", f.ID, f.Severity, fs[i-1].ID, fs[i-1].Severity)
		}
	}
	if len(fs) != len(r.Analysis.Findings) {
		t.Errorf("%d ordered findings, want %d", len(fs), len(r.Analysis.Findings))
	}
	// The analysis itself keeps its canonical order.
	if r.Analysis.Findings[0].ID == findings.FourEyesForgedKey {
		t.Error("Findings() reordered the analysis in place")
	}
}

func TestFailOn(t *testing.T) {
	r := &Report{Analysis: &findings.Analysis{Findings: []findings.Finding{
		{ID: "EXM-R-001", Severity: "critical"}, {ID: "EXM-F-011", Severity: "medium"}, {ID: "EXM-F-002", Severity: "high"},
	}}}
	for sev, want := range map[string]int{"none": 0, "critical": 1, "high": 2, "medium": 3, "low": 3} {
		if err := CheckFailOn(sev); err != nil {
			t.Errorf("CheckFailOn(%s): %v", sev, err)
		}
		if got, _ := r.AtOrAbove(FailPolicy{Severity: sev}); got != want {
			t.Errorf("AtOrAbove(%s) = %d, want %d", sev, got, want)
		}
	}
	for _, bad := range []string{"", "info", "CRITICAL"} {
		if CheckFailOn(bad) == nil {
			t.Errorf("CheckFailOn(%q) accepted", bad)
		}
	}
}

func TestPartial(t *testing.T) {
	r := &Report{Analysis: &findings.Analysis{Collection: []findings.CollectorStatus{{Name: "authMethods", Status: "skipped"}}}}
	if r.Partial() {
		t.Error("a skipped optional collector made the report partial")
	}
	r.Analysis.Collection = append(r.Analysis.Collection, findings.CollectorStatus{Name: "groups", Status: "failed", Error: "403"})
	if !r.Partial() {
		t.Error("a failed collector did not make the report partial")
	}
	var b bytes.Buffer
	if err := Terminal(&b, r, TerminalOptions{}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Partial collection", "groups             failed   403", "No principal can reach"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("no %q in:\n%s", want, b.String())
		}
	}
}

func TestPathText(t *testing.T) {
	p := findings.Path{Steps: []findings.Step{
		{Kind: "MemberOf", FromName: "hal", ToName: "Ops-Wipe"},
		{Kind: "HasIntuneRole", FromName: "Ops-Wipe", ToName: "Remote Wipe", Via: "Remote Wipe"},
		{Kind: "HasAppPermission", FromName: "x", ToName: "Microsoft Graph", Via: "PrivilegedOperations.All"},
	}}
	want := "hal -MemberOf-> Ops-Wipe -HasIntuneRole-> Remote Wipe -HasAppPermission (PrivilegedOperations.All)-> Microsoft Graph"
	if got := PathText(p, ASCIIArrow); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	add := findings.Path{Steps: []findings.Step{
		{Kind: "CanAddMember", From: "sam", FromName: "sam", To: "g", ToName: "Helpdesk"},
		{Kind: "MemberOf", From: "sam", FromName: "sam", To: "g", ToName: "Helpdesk"},
		{Kind: "HasIntuneRole", From: "g", FromName: "Helpdesk", To: "r", ToName: "L2"},
	}}
	want = "sam -CanAddMember-> Helpdesk, then sam -MemberOf-> Helpdesk -HasIntuneRole-> L2"
	if got := PathText(add, ASCIIArrow); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	if PathText(findings.Path{}, ASCIIArrow) != "" {
		t.Error("empty path")
	}
}

func TestWrapAndClip(t *testing.T) {
	long := strings.Repeat("word ", 50)
	for _, line := range strings.Split(strings.TrimSuffix(wrap(long, "> ", "  "), "\n"), "\n") {
		if n := len([]rune(line)); n > width {
			t.Errorf("line of %d runes: %q", n, line)
		}
	}
	if got := clip("abcdefgh", 6); got != "abc..." {
		t.Errorf("clip = %q", got)
	}
	if got := clip("abc", 6); got != "abc" {
		t.Errorf("clip short = %q", got)
	}
	if got := capList([]string{"a", "b", "c", "d"}, 2); got != "a, b +2" {
		t.Errorf("capList = %q", got)
	}
}

// TestFailOnSkipsExperimental: experimental findings (EXM-R-007) do not
// count towards --fail-on unless --fail-on-experimental is set.
func TestFailOnSkipsExperimental(t *testing.T) {
	r := &Report{Analysis: &findings.Analysis{Findings: []findings.Finding{
		{ID: "EXM-R-001", Severity: "critical"},
		{ID: "EXM-R-007", Severity: "medium", Experimental: true},
		{ID: "EXM-R-007", Severity: "medium", Experimental: true},
		{ID: "EXM-F-011", Severity: "medium"},
	}}}
	for _, tt := range []struct {
		p             FailPolicy
		want, skipped int
	}{
		{FailPolicy{Severity: "critical"}, 1, 0},
		{FailPolicy{Severity: "medium"}, 2, 2},
		{FailPolicy{Severity: "medium", Experimental: true}, 4, 0},
		{FailPolicy{Severity: "low", Experimental: true}, 4, 0},
		{FailPolicy{Severity: FailOnNone, Experimental: true}, 0, 0},
	} {
		if n, skipped := r.AtOrAbove(tt.p); n != tt.want || skipped != tt.skipped {
			t.Errorf("%+v: %d counted, %d skipped; want %d, %d", tt.p, n, skipped, tt.want, tt.skipped)
		}
	}
}

func TestAPIVersionSummary(t *testing.T) {
	s := Snapshot{APIVersions: APIVersionsOf([]store.CollectorRun{
		{Name: "users", APIVersion: "v1.0"}, {Name: "maa", APIVersion: "beta"},
		{Name: "apps", APIVersion: "v1.0"}, {Name: "devices", APIVersion: "beta"},
	})}
	if got, want := s.APIVersionSummary(), "beta: devices, maa; v1.0: apps, users"; got != want {
		t.Errorf("summary %q, want %q", got, want)
	}
	if (Snapshot{}).APIVersionSummary() != "" {
		t.Error("no runs should give an empty summary")
	}
}
