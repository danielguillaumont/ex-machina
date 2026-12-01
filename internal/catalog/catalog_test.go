package catalog

import (
	"io/fs"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/danielguillaumont/ex-machina/catalogs"
	"github.com/danielguillaumont/ex-machina/internal/auth"
	"github.com/danielguillaumont/ex-machina/internal/bluebook"
	"github.com/danielguillaumont/ex-machina/internal/model"
)

func mustDefault(t *testing.T) *Catalog {
	t.Helper()
	c, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestDefaultLoads(t *testing.T) {
	c := mustDefault(t)
	if len(c.AppPermissions) == 0 || len(c.IntuneRules) == 0 || len(c.EntraRoles) < 8 || len(c.MAAPolicyTypes) == 0 {
		t.Fatalf("catalog looks empty: %d app, %d intune, %d entra, %d maa",
			len(c.AppPermissions), len(c.IntuneRules), len(c.EntraRoles), len(c.MAAPolicyTypes))
	}
	if c.AppPermissions["DeviceManagementManagedDevices.PrivilegedOperations.All"].Verified != "2026-12-01" {
		t.Error("verified date not read")
	}
}

// TestKeyFacts pins the facts the BlueBook answer keys depend on, so a
// catalog edit that changes them is a deliberate, visible change.
func TestKeyFacts(t *testing.T) {
	c := mustDefault(t)
	priv := c.AppPermissions["DeviceManagementManagedDevices.PrivilegedOperations.All"]
	// On-demand Remediation needs it too (ADR-009).
	if !reflect.DeepEqual(priv.Capabilities, []model.Capability{model.CapWipe, model.CapRetire, model.CapRunRemediation}) {
		t.Errorf("PrivilegedOperations.All = %v, want wipe, retire and run_remediation", priv.Capabilities)
	}
	rw := c.AppPermissions["DeviceManagementManagedDevices.ReadWrite.All"]
	if !reflect.DeepEqual(rw.Capabilities, []model.Capability{model.CapDelete}) {
		t.Errorf("ManagedDevices.ReadWrite.All = %v, want delete only", rw.Capabilities)
	}
	ga := c.EntraRoles["62e90394-69f5-4237-9190-012177145e10"]
	ia := c.EntraRoles["3a2c62db-5318-420d-8d74-23affee5d9d5"]
	for _, r := range []EntraRole{ga, ia} {
		if !reflect.DeepEqual(r.Capabilities, model.Capabilities) {
			t.Errorf("%s capabilities = %v, want all", r.Name, r.Capabilities)
		}
	}
	groups := c.EntraRoles["fdd7a751-b60b-444a-984c-02652fe8fa1c"]
	if len(groups.Capabilities) != 0 || !slices.Contains(groups.Powers, PowerAddGroupMember) {
		t.Errorf("Groups Administrator = %+v", groups)
	}
	if slices.Contains(groups.Powers, PowerAddRoleAssignableGroupMember) {
		t.Error("Groups Administrator must not manage role-assignable groups")
	}
	caps, _ := c.IntuneGrants([]string{"Microsoft.Intune_RemoteTasks_Wipe", "Microsoft.Intune_RemoteTasks_Retire", "Microsoft.Intune_ManagedDevices_Read"})
	if !reflect.DeepEqual(caps, []model.Capability{model.CapWipe, model.CapRetire}) {
		t.Errorf("help-desk actions = %v", caps)
	}
	caps, powers := c.IntuneGrants([]string{"Microsoft.Intune_ManagedDevices_Read", "Microsoft.Intune_MobileApps_Read"})
	if len(caps)+len(powers) != 0 {
		t.Errorf("read-only actions granted %v %v", caps, powers)
	}
	// Assign without Create is not deploy_app.
	if caps, _ := c.IntuneGrants([]string{"Microsoft.Intune_MobileApps_Assign"}); len(caps) != 0 {
		t.Errorf("MobileApps_Assign alone = %v", caps)
	}
	if got := c.Protection(model.CapWipe); !reflect.DeepEqual(got, []string{"deviceWipe"}) {
		t.Errorf("Protection(wipe) = %v", got)
	}
	// Script channels (ADR-009): the script policy covers Windows platform
	// scripts only; the other channels are unproven and get no credit.
	if got := c.Protection(model.CapRunPlatformScript); !reflect.DeepEqual(got, []string{"script"}) {
		t.Errorf("Protection(run_platform_script) = %v", got)
	}
	for _, ch := range []model.Capability{model.CapRunRemediation, model.CapRunShellScript} {
		if got := c.Protection(ch); len(got) != 0 {
			t.Errorf("Protection(%s) = %v, want none", ch, got)
		}
	}
	var unproven []model.Capability
	for _, u := range c.MAAPolicyTypes["script"].Unproven {
		unproven = append(unproven, u.Capability)
	}
	if !reflect.DeepEqual(unproven, []model.Capability{model.CapRunRemediation, model.CapRunShellScript}) {
		t.Errorf("script policy unproven = %v", unproven)
	}
	caps, _ = c.IntuneGrants([]string{"Microsoft.Intune_DeviceConfigurations_Create", "Microsoft.Intune_DeviceConfigurations_Assign"})
	if !reflect.DeepEqual(caps, model.ScriptChannels) {
		t.Errorf("Device configurations Create + Assign = %v, want every script channel", caps)
	}
}

// TestAppPermissionsAreWrites cross-checks the catalog against the token
// audit's classifier: anything that grants a capability or power must be a
// write permission.
func TestAppPermissionsAreWrites(t *testing.T) {
	for name := range mustDefault(t).AppPermissions {
		if auth.IsReadOnlyPermission(name) {
			t.Errorf("%s grants power but auth classifies it as read-only", name)
		}
	}
}

func TestFixtureEntraRolesAreCatalogued(t *testing.T) {
	c := mustDefault(t)
	dirs, err := bluebook.Dirs("../../fixtures")
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range dirs {
		tn, err := bluebook.Load(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range tn.EntraRoles {
			if !r.BuiltIn {
				continue
			}
			cr, ok := c.EntraRoles[r.TemplateID]
			if !ok {
				t.Errorf("%s: %s (%s) is not in entra_roles.yaml", dir, r.Name, r.TemplateID)
			} else if cr.Name != r.Name {
				t.Errorf("%s: template %s is %q in the fixture, %q in the catalog", dir, r.TemplateID, r.Name, cr.Name)
			}
		}
	}
}

func TestFindingsCatalog(t *testing.T) {
	c := mustDefault(t)
	for i := 1; i <= 8; i++ {
		id := "EXM-R-00" + string(rune('0'+i))
		if _, ok := c.Findings[id]; !ok {
			t.Errorf("%s missing from findings.yaml", id)
		}
	}
	if !c.Findings["EXM-R-007"].Experimental {
		t.Error("EXM-R-007 must be marked experimental")
	}
}

func TestUnverifiedListsNullEntries(t *testing.T) {
	u := mustDefault(t).Unverified()
	joined := strings.Join(u, "\n")
	if !strings.Contains(joined, "DeviceManagementConfiguration.ReadWrite.All") || !strings.Contains(joined, "Remote tasks / Wipe") {
		t.Errorf("Unverified() = %v", u)
	}
}

// override returns the embedded catalogs with one file replaced.
func override(t *testing.T, file, content string) fs.FS {
	t.Helper()
	m := fstest.MapFS{}
	entries, err := fs.ReadDir(catalogs.FS, ".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		raw, err := fs.ReadFile(catalogs.FS, e.Name())
		if err != nil {
			t.Fatal(err)
		}
		m[e.Name()] = &fstest.MapFile{Data: raw}
	}
	m[file] = &fstest.MapFile{Data: []byte(content)}
	return m
}

func TestLoadRejects(t *testing.T) {
	const perm = "graph_app_permissions.yaml"
	cases := map[string]struct{ file, body string }{
		"missing verified": {perm, "version: 1\npermissions:\n  - {permission: A.ReadWrite.All, capabilities: [wipe], source: x}\n"},
		"missing source":   {perm, "version: 1\npermissions:\n  - {permission: A.ReadWrite.All, capabilities: [wipe], verified: null}\n"},
		"bad date":         {perm, "version: 1\npermissions:\n  - {permission: A.ReadWrite.All, capabilities: [wipe], source: x, verified: yes}\n"},
		"guid permission":  {perm, "version: 1\npermissions:\n  - {permission: 01234567-89ab-cdef-0123-456789abcdef, capabilities: [wipe], source: x, verified: null}\n"},
		"bad capability":   {perm, "version: 1\npermissions:\n  - {permission: A.ReadWrite.All, capabilities: [explode], source: x, verified: null}\n"},
		"bad power":        {perm, "version: 1\npermissions:\n  - {permission: A.ReadWrite.All, powers: [fly], source: x, verified: null}\n"},
		"grants nothing":   {perm, "version: 1\npermissions:\n  - {permission: A.ReadWrite.All, source: x, verified: null}\n"},
		"unknown key":      {perm, "version: 1\npermissions:\n  - {permission: A.ReadWrite.All, capabilities: [wipe], source: x, verified: null, verifed: null}\n"},
		"bad version":      {perm, "version: 2\npermissions: []\n"},
		"weights sum":      {"scoring.yaml", "version: 1\nweights: {blast_share: 0.5, personal: 0.5, no_brake: 0.5, standing: 0, app_only: 0, closeness: 0}\n"},
		"bad severity":     {"findings.yaml", "version: 1\nfindings:\n  - {id: EXM-R-001, title: t, severity: apocalyptic}\n"},
		"unknown role":     {"findings.yaml", "version: 1\nfindings:\n  - {id: EXM-R-005, title: t, severity: high, roles: [00000000-0000-0000-0000-000000000000]}\n"},
		"rule both":        {"intune_actions.yaml", "version: 1\nrules:\n  - {capability: wipe, power: manage_maa, all_of: [x], source: s, verified: null}\n"},
		"rule empty":       {"intune_actions.yaml", "version: 1\nrules:\n  - {capability: wipe, all_of: [], source: s, verified: null}\n"},
		"role no guid":     {"entra_roles.yaml", "version: 1\nroles:\n  - {template_id: ga, name: GA, source: s, verified: null}\n"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Load(override(t, tc.file, tc.body)); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}
