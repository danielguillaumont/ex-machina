package collect

import (
	"reflect"
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/store"
)

func TestCustomRolePermissions(t *testing.T) {
	cond := "$ResourceIsSelf"
	empty := ""
	got := customRolePermissions("r1", []rolePermissionJSON{
		{AllowedResourceActions: []string{"microsoft.directory/devices/standard/read", "microsoft.directory/deviceLocalCredentials/password/read"}},
		{AllowedResourceActions: []string{"microsoft.directory/devices/standard/read", ""}, Condition: &empty},
		{AllowedResourceActions: []string{"microsoft.directory/bitlockerKeys/key/read"}, Condition: &cond},
	})
	want := []any{
		store.EntraRolePermission{RoleDefinitionID: "r1", Action: "microsoft.directory/devices/standard/read"},
		store.EntraRolePermission{RoleDefinitionID: "r1", Action: "microsoft.directory/deviceLocalCredentials/password/read"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
}
