package report

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/danielguillaumont/ex-machina/internal/bluebook"
	"github.com/danielguillaumont/ex-machina/internal/catalog"
	"github.com/danielguillaumont/ex-machina/internal/collect"
	"github.com/danielguillaumont/ex-machina/internal/findings"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

const diffSchemaFile = "../../schemas/diff.v1.json"

// nextWeek is bluebook-forged-key a week later, with four planted changes
// (worked out by hand):
//
//  1. Four company devices enrolled: the fleet grows from 100 to 104, so
//     everyone with all devices (nathan, Autopatch) reaches 104.
//  2. New hire zed joined Ops-Wipe: a new principal reaching hal's 40
//     devices.
//  3. pia's Helpdesk Administrator role moved to zed: pia's EXM-F-017 is
//     resolved and zed gets a new one (he can reset ana's password). The
//     role's BitLocker key access (EXM-R-014) moves the same way.
//  4. A "Retire needs approval" policy (approvers MAA-Approvers): retire
//     moves from none to covered, so EXM-F-001 retire and the retire
//     EXM-R-001 findings are resolved. hal's devices stay at 40, but his
//     best path now has a brake he can forge (none to forgeable).
func nextWeek(t *testing.T) *Report {
	t.Helper()
	dir := filepath.Join(fixturesRoot, "bluebook-forged-key")
	tn, err := bluebook.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	snap := tn.Snapshot()
	userID := func(prefix string) string {
		for _, u := range snap.Users {
			if strings.HasPrefix(u.UserPrincipalName, prefix+"@") {
				return u.ID
			}
		}
		t.Fatalf("no user %s", prefix)
		return ""
	}
	groupID := func(name string) string {
		for _, g := range snap.Groups {
			if g.DisplayName == name {
				return g.ID
			}
		}
		t.Fatalf("no group %s", name)
		return ""
	}
	for i := range 4 {
		snap.ManagedDevices = append(snap.ManagedDevices, store.ManagedDevice{ID: "next-" + string(rune('a'+i)),
			DeviceName: "FK-NEXT", OperatingSystem: "Windows", OwnerType: "company"})
	}
	pia, zed := userID("pia"), "4c1d9c0e-0000-4000-8000-00000000a2ed"
	for i, a := range snap.EntraRoleAssignments {
		if a.PrincipalID == pia {
			snap.EntraRoleAssignments[i].PrincipalID = zed
		}
	}
	snap.Users = append(snap.Users, store.User{ID: "4c1d9c0e-0000-4000-8000-00000000a2ed", UserPrincipalName: "zed@forged.bluebook.test",
		DisplayName: "Zed Newhire", AccountEnabled: true, UserType: "Member"})
	ops := groupID("Ops-Wipe")
	snap.GroupMembers = append(snap.GroupMembers,
		store.GroupMember{GroupID: ops, MemberID: "4c1d9c0e-0000-4000-8000-00000000a2ed", MemberType: "user"},
		store.GroupMember{GroupID: ops, MemberID: "4c1d9c0e-0000-4000-8000-00000000a2ed", MemberType: "user", Transitive: true})
	snap.MAAPolicies = append(snap.MAAPolicies, store.MAAPolicy{ID: "retire-next", DisplayName: "Retire needs approval",
		PolicyType: "deviceRetire", ApproverGroupIDs: []string{groupID("MAA-Approvers")}})

	key, err := bluebook.LoadAnswerKey(filepath.Join(dir, bluebook.AnswerKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	cat, err := catalog.Default()
	if err != nil {
		t.Fatal(err)
	}
	an := findings.Analyze(snap, cat, findings.Options{Threshold: key.Threshold})
	an.SnapshotHash, an.ToolVersion, an.AnalyzedAt = snap.Hash(), "v0.0.0-test", "2026-12-08T00:00:00Z"
	return &Report{Analysis: an, Snapshot: Snapshot{Name: "bluebook-forged-key-next" + store.Extension, Hash: an.SnapshotHash,
		CollectedAt: "2026-12-08T00:00:00Z", Source: "replay:fixtures/bluebook-forged-key", TenantID: tn.TenantID,
		APIVersions: APIVersionsOf(collect.APIVersions())}}
}

func forgedDiff(t *testing.T) *Diff {
	t.Helper()
	return Compare(fixtureReport(t, "bluebook-forged-key"), nextWeek(t))
}

func TestDiffForgedKeyNextWeek(t *testing.T) {
	d := forgedDiff(t)
	if d.Totals.Devices != (Pair{100, 104}) || d.Totals.Personal != (Pair{10, 10}) || d.Totals.WidestReach != (Pair{100, 104}) {
		t.Errorf("totals: %+v", d.Totals)
	}
	change := map[string]PrincipalChange{}
	for _, p := range d.Principals {
		change[p.Principal] = p
	}
	if z := change["zed@forged.bluebook.test"]; z.Change != ChangeAdded || z.New == nil || z.New.Devices != 40 || z.Old != nil {
		t.Errorf("zed: %+v", z)
	}
	if n := change["nathan@forged.bluebook.test"]; n.Change != ChangeChanged || n.Old.Devices != 100 || n.New.Devices != 104 {
		t.Errorf("nathan: %+v", n)
	}
	if h := change["hal@forged.bluebook.test"]; h.Change != ChangeChanged || h.Old.Devices != 40 || h.New.Devices != 40 ||
		h.Old.Brake != "none" || h.New.Brake != "forgeable" {
		t.Errorf("hal: brake should go from none to forgeable at 40 devices: %+v %+v", h.Old, h.New)
	}
	if len(d.Principals) == 0 || d.Principals[0].Principal != "zed@forged.bluebook.test" {
		t.Errorf("largest device change first: %+v", d.Principals)
	}
	has := func(fs []findings.Finding, id, principal, capability string) bool {
		for _, f := range fs {
			if f.ID == id && (principal == "" || f.Principal == principal) && (capability == "" || f.Capability == capability) {
				return true
			}
		}
		return false
	}
	for _, want := range []struct{ id, principal, capability string }{
		{"EXM-F-017", "pia@forged.bluebook.test", ""},
		{"EXM-R-014", "pia@forged.bluebook.test", ""},
		{"EXM-F-001", "", "retire"},
		{"EXM-R-001", "nathan@forged.bluebook.test", "retire"},
		{"EXM-R-001", "hal@forged.bluebook.test", "retire"},
	} {
		if !has(d.ResolvedFindings, want.id, want.principal, want.capability) {
			t.Errorf("%v not resolved", want)
		}
	}
	if has(d.ResolvedFindings, "EXM-F-017", "nathan@forged.bluebook.test", "") {
		t.Error("nathan's takeover is still there and must not be resolved")
	}
	// zed joins Ops-Wipe, and no policy requires MFA for zed on every app.
	// zed's Helpdesk Administrator role also reads BitLocker keys.
	if len(d.NewFindings) != 3 || !has(d.NewFindings, "EXM-F-017", "zed@forged.bluebook.test", "") ||
		!has(d.NewFindings, "EXM-R-009", "zed@forged.bluebook.test", "") || !has(d.NewFindings, "EXM-R-014", "zed@forged.bluebook.test", "") {
		t.Errorf("new findings: want zed's EXM-F-017, EXM-R-009 and EXM-R-014, got %+v", d.NewFindings)
	}
	changed := false
	for _, c := range d.ChangedFindings {
		if c.Finding.ID == "EXM-R-001" && c.Finding.Principal == "nathan@forged.bluebook.test" && c.Finding.Capability == "delete" {
			changed = *c.Old.Devices == 100 && *c.Finding.Devices == 104
		}
	}
	if !changed {
		t.Error("nathan's delete reach should change from 100 to 104 devices")
	}
	if len(d.Coverage) != 1 || d.Coverage[0] != (CoverageChange{Capability: "retire", Label: d.Coverage[0].Label, Old: "none", New: "covered"}) {
		t.Errorf("coverage: %+v", d.Coverage)
	}
	if d.Empty() || d.Partial() {
		t.Error("the diff is neither empty nor partial")
	}
}

func TestDiffIdenticalIsEmpty(t *testing.T) {
	r := fixtureReport(t, "bluebook-forged-key")
	d := Compare(r, r)
	if n, _ := d.NewAtOrAbove(FailPolicy{Severity: "low"}); !d.Empty() || n != 0 {
		t.Errorf("same report: %+v", d)
	}
}

func TestDiffNewAtOrAbove(t *testing.T) {
	d := forgedDiff(t)
	all, _ := d.NewAtOrAbove(FailPolicy{Severity: "low"})
	none, _ := d.NewAtOrAbove(FailPolicy{Severity: FailOnNone})
	crit, _ := d.NewAtOrAbove(FailPolicy{Severity: "critical"})
	if all != len(d.NewFindings) || none != 0 || crit > all {
		t.Errorf("low %d, none %d, critical %d of %d", all, none, crit, len(d.NewFindings))
	}
}

// diffSchema compiles schemas/diff.v1.json, which refers to report.v1.json.
func diffSchema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	for id, file := range map[string]string{SchemaID: schemaFile, DiffSchemaID: diffSchemaFile} {
		f, err := os.Open(file)
		if err != nil {
			t.Fatal(err)
		}
		doc, err := jsonschema.UnmarshalJSON(f)
		_ = f.Close()
		if err != nil {
			t.Fatal(err)
		}
		if err := c.AddResource(id, doc); err != nil {
			t.Fatal(err)
		}
	}
	s, err := c.Compile(DiffSchemaID)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestDiffJSONGoldenAndSchema(t *testing.T) {
	schema := diffSchema(t)
	var b bytes.Buffer
	if err := DiffJSON(&b, forgedDiff(t)); err != nil {
		t.Fatal(err)
	}
	if err := validate(t, schema, b.Bytes()); err != nil {
		t.Fatalf("diff does not validate against %s: %v", diffSchemaFile, err)
	}
	golden(t, "bluebook-forged-key.diff.json", b.Bytes())

	r := fixtureReport(t, "bluebook-forged-key")
	b.Reset()
	if err := DiffJSON(&b, Compare(r, r)); err != nil {
		t.Fatal(err)
	}
	if err := validate(t, schema, b.Bytes()); err != nil {
		t.Fatalf("empty diff does not validate: %v", err)
	}
	if !strings.Contains(b.String(), `"noChange": true`) || !strings.Contains(b.String(), `"principals": []`) {
		t.Errorf("empty diff:\n%s", b.String())
	}
}

// TestDiffSchemaIsStrict: the schema rejects what it should, so a drift
// between the Go types and the schema shows up.
func TestDiffSchemaIsStrict(t *testing.T) {
	schema := diffSchema(t)
	var b bytes.Buffer
	if err := DiffJSON(&b, forgedDiff(t)); err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string][2]string{
		"unknown key":          {`"notice":`, `"extra": 1, "notice":`},
		"bad change kind":      {`"change": "added"`, `"change": "appeared"`},
		"bad coverage status":  {`"new": "covered"`, `"new": "maybe"`},
		"added with old reach": {`"change": "added",`, `"change": "added", "old": {"devices": 1, "personal": 0, "score": 1, "brake": "none"},`},
	} {
		raw := strings.Replace(b.String(), edit[0], edit[1], 1)
		if raw == b.String() {
			t.Fatalf("%s: edit did not apply", name)
		}
		if validate(t, schema, []byte(raw)) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestDiffTerminalAndMarkdownGolden(t *testing.T) {
	d := forgedDiff(t)
	for _, format := range []string{"terminal", "md"} {
		var b bytes.Buffer
		if err := RenderDiff(&b, d, format, false); err != nil {
			t.Fatal(err)
		}
		out := b.String()
		coverage := map[string]string{"terminal": "none -> covered", "md": "| none | covered |"}[format]
		for _, want := range []string{"zed@forged.bluebook.test", "EXM-F-017", coverage, ReadOnlyFooter} {
			if !strings.Contains(out, want) {
				t.Errorf("%s has no %q", format, want)
			}
		}
		golden(t, "bluebook-forged-key.diff."+map[string]string{"terminal": "terminal.txt", "md": "md"}[format], b.Bytes())
	}
	var b bytes.Buffer
	if err := RenderDiff(&b, d, "terminal", true); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "\x1b[") {
		t.Error("no color codes with color on")
	}
	if RenderDiff(&b, d, "sarif", false) == nil {
		t.Error("unknown format accepted")
	}
}

func TestDiffRenderNoChange(t *testing.T) {
	r := fixtureReport(t, "bluebook-forged-key")
	for _, format := range []string{"terminal", "md"} {
		var b bytes.Buffer
		if err := RenderDiff(&b, Compare(r, r), format, false); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(b.String(), noChange) || strings.Contains(b.String(), "PRINCIPALS") || strings.Contains(b.String(), "## Findings") {
			t.Errorf("%s:\n%s", format, b.String())
		}
	}
}
