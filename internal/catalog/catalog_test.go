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
			// A role is listed for Reach (entra_roles.yaml), for
			// credential reset (credential_reset.yaml, EXM-F-017) or for
			// device secrets (device_secrets.yaml, EXM-R-014).
			name := ""
			if cr, ok := c.EntraRoles[r.TemplateID]; ok {
				name = cr.Name
			} else if rr, ok := c.CredentialReset.Roles[r.TemplateID]; ok {
				name = rr.Name
			} else {
				for _, s := range c.DeviceSecrets {
					for _, sr := range s.Roles {
						if sr.TemplateID == r.TemplateID {
							name = sr.Name
						}
					}
				}
			}
			switch {
			case name == "":
				t.Errorf("%s: %s (%s) is in no catalog of Entra roles", dir, r.Name, r.TemplateID)
			case name != r.Name:
				t.Errorf("%s: template %s is %q in the fixture, %q in the catalog", dir, r.TemplateID, r.Name, name)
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

// TestAttackMapping checks that every finding maps to ATT&CK and that every
// cataloged technique is used, so attack.yaml holds no dead entries.
func TestAttackMapping(t *testing.T) {
	c := mustDefault(t)
	used := map[string]bool{}
	for id, def := range c.Findings {
		if len(c.AttackFor(id)) != len(def.Attack) || len(def.Attack) == 0 {
			t.Errorf("%s: attack %v", id, def.Attack)
		}
		for _, x := range def.Attack {
			used[x] = true
		}
	}
	for id := range c.Attack.Techniques {
		if !used[id] {
			t.Errorf("technique %s is in attack.yaml but no finding uses it", id)
		}
	}
	wipe := c.AttackFor("EXM-R-001")
	if len(wipe) == 0 || wipe[0].ID != "T1485" || wipe[0].Name != "Data Destruction" || wipe[0].URL() != "https://attack.mitre.org/techniques/T1485/" {
		t.Errorf("EXM-R-001 attack = %+v", wipe)
	}
	if u := (Technique{ID: "T1078.004"}).URL(); u != "https://attack.mitre.org/techniques/T1078/004/" {
		t.Errorf("sub-technique URL = %s", u)
	}
}

// TestDeviceSecrets pins the role lists the Entra permissions reference
// gives (read 2026-12-18).
func TestDeviceSecrets(t *testing.T) {
	c := mustDefault(t)
	want := map[string]int{SecretLAPSPassword: 3, SecretBitLockerKey: 7}
	for _, s := range c.DeviceSecrets {
		if len(s.Roles) != want[s.Secret] {
			t.Errorf("%s: %d roles, want %d", s.Secret, len(s.Roles), want[s.Secret])
		}
	}
	if c.DeviceSecrets[0].AppPermission != "DeviceLocalCredential.Read.All" || c.DeviceSecrets[1].AppPermission != "BitlockerKey.Read.All" {
		t.Errorf("permissions: %+v", c.DeviceSecrets)
	}
}

func TestUnverifiedListsNullEntries(t *testing.T) {
	u := mustDefault(t).Unverified()
	joined := strings.Join(u, "\n")
	if !strings.Contains(joined, "DeviceManagementConfiguration.ReadWrite.All") || !strings.Contains(joined, "Device configurations / Create + Assign") {
		t.Errorf("Unverified() = %v", u)
	}
	// The wipe string was confirmed in a lab tenant on 2026-12-22 (V-008).
	if strings.Contains(joined, "Remote tasks / Wipe") {
		t.Errorf("Unverified() still lists Remote tasks / Wipe: %v", u)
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
		"missing verified":  {perm, "version: 1\npermissions:\n  - {permission: A.ReadWrite.All, capabilities: [wipe], source: x}\n"},
		"missing source":    {perm, "version: 1\npermissions:\n  - {permission: A.ReadWrite.All, capabilities: [wipe], verified: null}\n"},
		"bad date":          {perm, "version: 1\npermissions:\n  - {permission: A.ReadWrite.All, capabilities: [wipe], source: x, verified: yes}\n"},
		"guid permission":   {perm, "version: 1\npermissions:\n  - {permission: 01234567-89ab-cdef-0123-456789abcdef, capabilities: [wipe], source: x, verified: null}\n"},
		"bad capability":    {perm, "version: 1\npermissions:\n  - {permission: A.ReadWrite.All, capabilities: [explode], source: x, verified: null}\n"},
		"bad power":         {perm, "version: 1\npermissions:\n  - {permission: A.ReadWrite.All, powers: [fly], source: x, verified: null}\n"},
		"grants nothing":    {perm, "version: 1\npermissions:\n  - {permission: A.ReadWrite.All, source: x, verified: null}\n"},
		"unknown key":       {perm, "version: 1\npermissions:\n  - {permission: A.ReadWrite.All, capabilities: [wipe], source: x, verified: null, verifed: null}\n"},
		"bad version":       {perm, "version: 2\npermissions: []\n"},
		"weight NaN":        {"scoring.yaml", "version: 1\nweights: {blast_share: .nan, personal: 0.5, no_brake: 0.5, standing: 0, app_only: 0, closeness: 0}\n"},
		"weights sum":       {"scoring.yaml", "version: 1\nweights: {blast_share: 0.5, personal: 0.5, no_brake: 0.5, standing: 0, app_only: 0, closeness: 0}\n"},
		"bad severity":      {"findings.yaml", "version: 1\nfindings:\n  - {id: EXM-R-001, title: t, severity: apocalyptic}\n"},
		"unknown role":      {"findings.yaml", "version: 1\nfindings:\n  - {id: EXM-R-005, title: t, severity: high, attack: [T1485], roles: [00000000-0000-0000-0000-000000000000]}\n"},
		"unknown secret":    {"device_secrets.yaml", "version: 1\nsecrets:\n  - {secret: wifi_key, label: l, impact: i, directory_action: microsoft.directory/x, app_permission: A.Read.All, roles: [{template_id: 62e90394-69f5-4237-9190-012177145e10, name: GA}], source: s, verified: null}\n"},
		"secret role id":    {"device_secrets.yaml", "version: 1\nsecrets:\n  - {secret: laps_password, label: l, impact: i, directory_action: microsoft.directory/x, app_permission: A.Read.All, roles: [{template_id: ga, name: GA}], source: s, verified: null}\n"},
		"one secret":        {"device_secrets.yaml", "version: 1\nsecrets:\n  - {secret: laps_password, label: l, impact: i, directory_action: microsoft.directory/x, app_permission: A.Read.All, roles: [{template_id: 62e90394-69f5-4237-9190-012177145e10, name: GA}], source: s, verified: null}\n"},
		"no technique":      {"findings.yaml", "version: 1\nfindings:\n  - {id: EXM-R-001, title: t, severity: high}\n"},
		"unknown technique": {"findings.yaml", "version: 1\nfindings:\n  - {id: EXM-R-001, title: t, severity: high, attack: [T9999]}\n"},
		"bad technique id":  {"attack.yaml", "version: 1\nattack_version: \"20.1\"\ndomain: enterprise-attack\ntechniques:\n  - {id: TA0040, name: Impact, tactics: [impact], source: s, verified: null}\n"},
		"bad tactic":        {"attack.yaml", "version: 1\nattack_version: \"20.1\"\ndomain: enterprise-attack\ntechniques:\n  - {id: T1485, name: Data Destruction, tactics: [defense-evasion], source: s, verified: null}\n"},
		"attack no source":  {"attack.yaml", "version: 1\nattack_version: \"20.1\"\ndomain: enterprise-attack\ntechniques:\n  - {id: T1485, name: Data Destruction, tactics: [impact], verified: null}\n"},
		"rule both":         {"intune_actions.yaml", "version: 1\nrules:\n  - {capability: wipe, power: manage_maa, all_of: [x], source: s, verified: null}\n"},
		"rule empty":        {"intune_actions.yaml", "version: 1\nrules:\n  - {capability: wipe, all_of: [], source: s, verified: null}\n"},
		"role no guid":      {"entra_roles.yaml", "version: 1\nroles:\n  - {template_id: ga, name: GA, source: s, verified: null}\n"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Load(override(t, tc.file, tc.body)); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

// TestCredentialReset pins Learn's "Who can reset passwords" table as the
// catalog encodes it (EXM-F-017).
func TestCredentialReset(t *testing.T) {
	cr := mustDefault(t).CredentialReset
	role := func(template string) ResetRule {
		r, ok := cr.Roles[template]
		if !ok {
			t.Fatalf("no reset rule for %s", template)
		}
		return r
	}
	helpdesk := role("729827e3-9c14-49f7-bb1b-9608f156bbb8")
	userAdmin := role("fe930be7-5e62-47db-91af-98c3a49a38b1")
	authAdmin := role("c4e39bd9-1100-46d3-8c65-fb160da0071f")
	paa := role("7be44c8a-adaf-4e2a-84d6-ab2649e08a13")
	ga := role("62e90394-69f5-4237-9190-012177145e10")
	cases := []struct {
		name    string
		rule    ResetRule
		classes []string
		want    bool
	}{
		{"helpdesk resets a user with no admin role", helpdesk, []string{TargetNoAdminRole}, true},
		{"helpdesk resets a helpdesk admin", helpdesk, []string{"Helpdesk Administrator"}, true},
		{"helpdesk cannot reset a user admin", helpdesk, []string{"User Administrator"}, false},
		{"user admin resets a groups admin", userAdmin, []string{"Groups Administrator"}, true},
		{"user admin cannot reset an auth admin", userAdmin, []string{"Authentication Administrator"}, false},
		{"auth admin cannot reset a helpdesk admin", authAdmin, []string{"Helpdesk Administrator"}, false},
		{"several roles need every one allowed", helpdesk, []string{"Helpdesk Administrator", "User Administrator"}, false},
		{"role-assignable group members: not user admin", userAdmin, []string{TargetRoleAssignableGroup}, false},
		{"role-assignable group members: privileged auth admin", paa, []string{TargetRoleAssignableGroup}, true},
		{"other roles: global admin", ga, []string{TargetOtherRoles}, true},
		{"other roles: not helpdesk", helpdesk, []string{TargetOtherRoles}, false},
		{"no classes allows nothing", helpdesk, nil, false},
	}
	for _, tt := range cases {
		if got := tt.rule.Allows(tt.classes); got != tt.want {
			t.Errorf("%s: Allows = %v", tt.name, got)
		}
	}
	if !slices.Contains(authAdmin.Resets, ResetMethods) || slices.Contains(userAdmin.Resets, ResetMethods) || slices.Contains(helpdesk.Resets, ResetMethods) {
		t.Error("only Authentication, Privileged Authentication and Global Administrators reset methods")
	}
	for _, p := range []string{"User-PasswordProfile.ReadWrite.All", "UserAuthenticationMethod.ReadWrite.All"} {
		if r, ok := cr.AppPermissions[p]; !ok || !r.Allows([]string{TargetRoleAssignableGroup}) || r.Verified != "" {
			t.Errorf("%s: %+v (weakest reading: every user, unverified, V-026)", p, r)
		}
	}
}
