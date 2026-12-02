package opengraph

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/bluebook"
	"github.com/danielguillaumont/ex-machina/internal/catalog"
	"github.com/danielguillaumont/ex-machina/internal/findings"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

var update = flag.Bool("update", false, "rewrite the golden files in testdata")

const fixturesRoot = "../../fixtures"

func mustCatalog(t *testing.T) *catalog.Catalog {
	t.Helper()
	c, err := catalog.Default()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func exportFixture(t *testing.T, dir string) *Result {
	t.Helper()
	tn, err := bluebook.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	key, err := bluebook.LoadAnswerKey(filepath.Join(dir, bluebook.AnswerKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	snap, cat := tn.Snapshot(), mustCatalog(t)
	a := findings.Analyze(snap, cat, findings.Options{Threshold: key.Threshold})
	res, err := Export(Input{Snapshot: snap, TenantID: tn.TenantID, Catalog: cat, Analysis: a})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// TestFixturesValidate exports every BlueBook fixture and validates both
// payloads against BloodHound's schemas and ingest rules (the M7 gate).
func TestFixturesValidate(t *testing.T) {
	schemas := bloodhoundSchemas(t)
	dirs, err := bluebook.Dirs(fixturesRoot)
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range dirs {
		t.Run(filepath.Base(dir), func(t *testing.T) {
			res := exportFixture(t, dir)
			if len(res.Warnings) > 0 {
				t.Errorf("warnings: %v", res.Warnings)
			}
			if err := Check(res.Graph, true); err != nil {
				t.Errorf("graph: %v", err)
			}
			if err := Check(res.Links, false); err != nil {
				t.Errorf("links: %v", err)
			}
			for _, p := range []*Payload{res.Graph, res.Links} {
				raw := encode(t, p)
				if bytes.Contains(raw, []byte("null")) {
					t.Error("payload contains null")
				}
				validate(t, schemas, raw)
			}
			// Every node has an edge in the isolated payload (OpenGraph FAQ).
			linked := map[string]bool{}
			for _, e := range res.Graph.Graph.Edges {
				linked[e.Start.Value], linked[e.End.Value] = true, true
			}
			for _, n := range res.Graph.Graph.Nodes {
				if !linked[n.ID] {
					t.Errorf("node %s has no edge", n.ID)
				}
			}
			// Links point at EXM nodes of the graph payload.
			ids := map[string]bool{}
			for _, n := range res.Graph.Graph.Nodes {
				ids[n.ID] = true
			}
			for _, e := range res.Links.Graph.Edges {
				if !ids[e.End.Value] || strings.HasPrefix(e.Start.Value, IDPrefix) {
					t.Errorf("link %s -> %s", e.Start.Value, e.End.Value)
				}
			}
		})
	}
}

func TestGolden(t *testing.T) {
	res := exportFixture(t, filepath.Join(fixturesRoot, "bluebook-forged-key"))
	golden(t, "bluebook-forged-key.opengraph.json", encode(t, res.Graph))
	golden(t, "bluebook-forged-key.az-links.json", encode(t, res.Links))
}

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(path, got, 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run go test ./internal/opengraph -update)", err)
	}
	if !bytes.Equal(bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n")), got) {
		t.Errorf("%s differs; run go test ./internal/opengraph -update and review the diff", name)
	}
}

// TestForgedKeyContent pins the edges docs/bloodhound.md's queries rely on.
func TestForgedKeyContent(t *testing.T) {
	res := exportFixture(t, filepath.Join(fixturesRoot, "bluebook-forged-key"))
	name := map[string]string{}
	for _, n := range res.Graph.Graph.Nodes {
		name[n.ID] = n.Properties["displayname"].(string)
	}
	find := func(kind, from, to string) map[string]any {
		for _, e := range res.Graph.Graph.Edges {
			if e.Kind == kind && name[e.Start.Value] == from && name[e.End.Value] == to {
				return e.Properties
			}
		}
		t.Errorf("no %s edge %s -> %s", kind, from, to)
		return nil
	}
	if p := find("EXM_CanWipe", "Ops-Wipe", "40 devices"); p != nil && (p["devices"] != 40 || p["maaprotected"] != true) {
		t.Errorf("Ops-Wipe wipe: %v", p)
	}
	// The excluded app's wipe is not protected (EXM-F-006).
	if p := find("EXM_CanWipe", "BlueBook Autopatch", "All 100 devices"); p != nil && p["maaprotected"] != false {
		t.Errorf("Autopatch wipe: %v", p)
	}
	// Remediations are not proven covered, so the script edge is not protected.
	if p := find("EXM_CanRunScript", "nathan@forged.bluebook.test", "All 100 devices"); p != nil &&
		(p["maaprotected"] != false || !reflect.DeepEqual(p["maapolicies"], []string{"Scripts need approval"})) {
		t.Errorf("nathan scripts: %v", p)
	}
	find("EXM_MemberOf", "hal@forged.bluebook.test", "Ops-Wipe")
	find("EXM_CanAddMember", "oscar@forged.bluebook.test", "MAA-Approvers")
	find("EXM_CanApprove", "ana@forged.bluebook.test", "Wipe needs approval")
	if p := find("EXM_CanResetCredentials", "pia@forged.bluebook.test", "ana@forged.bluebook.test"); p != nil && p["methods"] != false {
		t.Errorf("pia reset: %v", p)
	}
	find("EXM_CanGrant", "nathan@forged.bluebook.test", "Entra role assigned to itself by nathan@forged.bluebook.test")
	for _, n := range res.Graph.Graph.Nodes {
		if n.Properties["displayname"] == "nathan@forged.bluebook.test" {
			if !reflect.DeepEqual(n.Kinds, []string{"EXM_User"}) || n.Properties["exmdevices"] != 100 {
				t.Errorf("nathan node: %+v", n)
			}
			if fs, _ := n.Properties["exmfindings"].([]string); len(fs) == 0 || fs[0] != "EXM-F-010" {
				t.Errorf("nathan findings: %v", n.Properties["exmfindings"])
			}
		}
	}
}

// TestNewUserPlaceholder: a service principal that can create users and add
// members joins a wipe group through a new user. The placeholder belongs
// to that principal.
func TestNewUserPlaceholder(t *testing.T) {
	snap := &store.Snapshot{
		ServicePrincipals: []store.ServicePrincipal{
			{ID: "graph", AppID: "00000003-0000-0000-c000-000000000000", DisplayName: "Microsoft Graph", ServicePrincipalType: "Application", AccountEnabled: true},
			{ID: "maker", AppID: "app-maker", DisplayName: "Maker", ServicePrincipalType: "Application", AccountEnabled: true},
		},
		AppRoleAssignments: []store.AppRoleAssignment{
			{ID: "a1", PrincipalID: "maker", ResourceID: "graph", PermissionName: "User.ReadWrite.All"},
			{ID: "a2", PrincipalID: "maker", ResourceID: "graph", PermissionName: "GroupMember.ReadWrite.All"},
		},
		Groups:                []store.Group{{ID: "wipers", DisplayName: "Wipers", SecurityEnabled: true}},
		IntuneRoleDefinitions: []store.IntuneRoleDefinition{{ID: "wipe", DisplayName: "Wipe", AllowedActions: []string{"Microsoft.Intune_RemoteTasks_Wipe"}}},
		IntuneRoleAssignments: []store.IntuneRoleAssignment{{ID: "ia", RoleDefinitionID: "wipe", Members: []string{"wipers"}, ScopeType: "allDevices"}},
		ManagedDevices:        []store.ManagedDevice{{ID: "d1", OwnerType: "company"}, {ID: "d2", OwnerType: "personal"}},
	}
	res, err := Export(Input{Snapshot: snap, TenantID: "t1", Catalog: mustCatalog(t)})
	if err != nil {
		t.Fatal(err)
	}
	if err := Check(res.Graph, true); err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{
		"EXM_CanBecome EXM.MAKER EXM.T1.NEWUSER.MAKER":    false,
		"EXM_MemberOf EXM.T1.NEWUSER.MAKER EXM.WIPERS":    false,
		"EXM_CanAddMember EXM.MAKER EXM.WIPERS":           false,
		"EXM_Contains EXM.TENANT.T1 EXM.T1.NEWUSER.MAKER": false,
	}
	wipe := false
	for _, e := range res.Graph.Graph.Edges {
		k := e.Kind + " " + e.Start.Value + " " + e.End.Value
		if _, ok := want[k]; ok {
			want[k] = true
		}
		if e.Kind == "EXM_CanWipe" && e.Start.Value == "EXM.WIPERS" {
			wipe = e.Properties["devices"] == 2 && e.Properties["personal"] == 1 && e.Properties["maaprotected"] == false
		}
	}
	for k, seen := range want {
		if !seen {
			t.Errorf("missing edge %s", k)
		}
	}
	if !wipe {
		t.Error("no EXM_CanWipe from Wipers to 2 devices (1 personal), unprotected")
	}
}

func TestMergeProps(t *testing.T) {
	p := map[string]any{}
	mergeProps(p, map[string]any{"via": []string{"b"}, "maaprotected": true, "standing": false, "devices": 3, "maapolicies": []string{}})
	mergeProps(p, map[string]any{"via": []string{"a", "b"}, "maaprotected": false, "standing": true, "devices": 5})
	want := map[string]any{"via": []string{"a", "b"}, "maaprotected": false, "standing": true, "devices": 5}
	if !reflect.DeepEqual(p, want) {
		t.Errorf("got %v, want %v", p, want)
	}
}

// TestNoIDsSharedAcrossTenants: several tenants can live in one
// BloodHound, so no node ID may repeat across the BlueBook tenants. Role
// definition IDs and scope tag "0" are the same in every tenant, so they
// are scoped by tenant (found in the V-027 lab).
func TestNoIDsSharedAcrossTenants(t *testing.T) {
	dirs, err := bluebook.Dirs(fixturesRoot)
	if err != nil {
		t.Fatal(err)
	}
	owner := map[string]string{}
	for _, dir := range dirs {
		for _, n := range exportFixture(t, dir).Graph.Graph.Nodes {
			if prev, ok := owner[n.ID]; ok {
				t.Errorf("%s is in both %s and %s", n.ID, prev, filepath.Base(dir))
			}
			owner[n.ID] = filepath.Base(dir)
		}
	}
}

func TestID(t *testing.T) {
	for _, tt := range []struct{ tenant, model, want string }{
		{"t1", "4c1d9c0e-0000-4000-8000-00000000a2ed", "EXM.4C1D9C0E-0000-4000-8000-00000000A2ED"},
		{"t1", "tenant.t1", "EXM.TENANT.T1"},
		{"t1", "entrarole.62e90394-69f5-4237-9190-012177145e10", "EXM.T1.ENTRAROLE.62E90394-69F5-4237-9190-012177145E10"},
		{"t1", "scopetag.0", "EXM.T1.SCOPETAG.0"},
		{"", "scopetag.0", "EXM.NOTENANT.SCOPETAG.0"},
	} {
		if got := ID(tt.tenant, tt.model); got != tt.want {
			t.Errorf("ID(%q, %q) = %s, want %s", tt.tenant, tt.model, got, tt.want)
		}
	}
}
