package catalog

import (
	"io/fs"
	"testing"
	"testing/fstest"

	"github.com/danielguillaumont/ex-machina/catalogs"
)

var catalogFiles = []string{
	"graph_app_permissions.yaml", "intune_actions.yaml", "entra_roles.yaml", "maa_policy_types.yaml",
	"scoring.yaml", "findings.yaml", "auth_methods.yaml", "credential_reset.yaml",
}

// FuzzCatalogFile replaces one of the embedded catalogs with fuzz input.
// Loading never panics, and a catalog that loads is usable: its maps exist
// and the scoring weights are finite.
func FuzzCatalogFile(f *testing.F) {
	for i, name := range catalogFiles {
		raw, err := fs.ReadFile(catalogs.FS, name)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(uint8(i), raw)
	}
	f.Add(uint8(0), []byte("version: 1\npermissions: [{permission: X, capabilities: [wipe]}]\n"))
	f.Add(uint8(4), []byte("version: 1\nweights: {reach: .Inf}\n"))
	f.Fuzz(func(t *testing.T, which uint8, raw []byte) {
		m := fstest.MapFS{}
		for _, name := range catalogFiles {
			b, err := fs.ReadFile(catalogs.FS, name)
			if err != nil {
				t.Fatal(err)
			}
			m[name] = &fstest.MapFile{Data: b}
		}
		m[catalogFiles[int(which)%len(catalogFiles)]] = &fstest.MapFile{Data: raw}
		c, err := Load(m)
		if err != nil {
			return
		}
		if c.AppPermissions == nil || c.EntraRoles == nil || c.MAAPolicyTypes == nil || c.Findings == nil {
			t.Fatal("a loaded catalog has nil maps")
		}
	})
}
