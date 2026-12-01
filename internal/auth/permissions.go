package auth

import "strings"

// oidcScopes are OpenID Connect scopes that grant no Graph data access.
// Source: https://learn.microsoft.com/entra/identity-platform/scopes-oidc#openid-connect-scopes
var oidcScopes = map[string]bool{
	"openid":         true,
	"profile":        true,
	"email":          true,
	"offline_access": true,
}

// readOnlyOperations are the operation segments of Graph permission names
// ("Resource.Operation[.Constraint]") that only allow reading.
// TODO(verify): confirm the "Resource.Operation.Constraint" naming pattern in
// https://learn.microsoft.com/graph/permissions-overview (section on naming).
var readOnlyOperations = map[string]bool{
	"Read":      true,
	"ReadBasic": true,
}

// IsReadOnlyPermission reports whether a Graph permission name is read-only.
//
// The classification is deny-by-default: a permission counts as read-only
// only if its operation segment is Read or ReadBasic (for example
// "Directory.Read.All", "User.ReadBasic.All", "RoleManagement.Read.Directory"),
// or it is an OpenID Connect scope. Everything else, including names we do
// not recognize such as "Directory.AccessAsUser.All", "User.Invite.All" or
// "DeviceManagementManagedDevices.PrivilegedOperations.All", is treated as
// able to write. A false alarm costs a warning; a miss would hide a weapon.
func IsReadOnlyPermission(name string) bool {
	if oidcScopes[name] {
		return true
	}
	parts := strings.Split(name, ".")
	if len(parts) < 2 {
		return false
	}
	return readOnlyOperations[parts[1]]
}

// WritePermissionsOf returns the permissions in perms that are not provably
// read-only, in their original order.
func WritePermissionsOf(perms []string) []string {
	var out []string
	for _, p := range perms {
		if !IsReadOnlyPermission(p) {
			out = append(out, p)
		}
	}
	return out
}
