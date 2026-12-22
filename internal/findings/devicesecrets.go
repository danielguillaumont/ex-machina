package findings

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/danielguillaumont/ex-machina/internal/catalog"
	"github.com/danielguillaumont/ex-machina/internal/model"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

// globalAdminTemplate is Global Administrator. Its holders are left out of
// EXM-R-014: they can do anything, and EXM-R-005 already reports them.
const globalAdminTemplate = "62e90394-69f5-4237-9190-012177145e10"

// secretAccess is how one principal can read one device secret.
type secretAccess struct {
	origins  []string // role or permission names, "(eligible)" marked
	standing bool     // at least one origin needs no PIM activation
}

// EXM-R-014: a principal can read Windows LAPS passwords or BitLocker
// recovery keys stored in Entra ID (ADR-032). Either hands over a device
// without Intune, so Intune RBAC scope and Multi Admin Approval do not
// apply. Sources: built-in roles and custom roles that hold the directory
// action, and the Graph application permission. Only tenant-wide role
// assignments count. High when the principal can read LAPS passwords
// without PIM activation; medium otherwise.
func (d *deriver) deviceSecrets() {
	access := map[string]map[string]*secretAccess{} // principal -> secret -> access
	grant := func(principal, secret, origin string, standing bool) {
		if access[principal] == nil {
			access[principal] = map[string]*secretAccess{}
		}
		a := access[principal][secret]
		if a == nil {
			a = &secretAccess{}
			access[principal][secret] = a
		}
		if !standing {
			origin += " (eligible)"
		}
		if !slices.Contains(a.origins, origin) {
			a.origins = append(a.origins, origin)
		}
		a.standing = a.standing || standing
	}

	members := map[string][]string{}
	for _, m := range d.snap.GroupMembers {
		if m.Transitive {
			members[m.GroupID] = append(members[m.GroupID], m.MemberID)
		}
	}
	defs := map[string]store.EntraRoleDefinition{}
	for _, def := range d.snap.EntraRoleDefinitions {
		defs[def.ID] = def
	}
	actions := map[string][]string{}
	for _, p := range d.snap.EntraRolePermissions {
		actions[p.RoleDefinitionID] = append(actions[p.RoleDefinitionID], p.Action)
	}
	globalAdmins := map[string]bool{}
	for _, a := range d.snap.EntraRoleAssignments {
		def, ok := defs[a.RoleDefinitionID]
		if !ok || !model.IsTenantWide(a.DirectoryScopeID) {
			continue
		}
		holders := append([]string{a.PrincipalID}, members[a.PrincipalID]...)
		standing := a.Kind != store.AssignmentEligible && a.AssignmentType != "Activated"
		if templateOf(def) == globalAdminTemplate {
			for _, h := range holders {
				globalAdmins[h] = true
			}
			continue
		}
		for _, s := range d.cat.DeviceSecrets {
			if !roleReads(s, def, actions[def.ID]) {
				continue
			}
			for _, h := range holders {
				grant(h, s.Secret, def.DisplayName, standing)
			}
		}
	}
	for _, a := range d.snap.AppRoleAssignments {
		for _, s := range d.cat.DeviceSecrets {
			if a.PermissionName == s.AppPermission {
				grant(a.PrincipalID, s.Secret, s.AppPermission, true)
			}
		}
	}

	kind := d.principalKinds()
	windows := 0
	for _, dev := range d.snap.ManagedDevices {
		if strings.HasPrefix(strings.ToLower(dev.OperatingSystem), "windows") {
			windows++
		}
	}
	ids := make([]string, 0, len(access))
	for id := range access {
		if _, ok := kind[id]; ok && !globalAdmins[id] {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	for _, id := range ids {
		var labels, roles []string
		var origins [][]string
		severity := "medium"
		for _, s := range d.cat.DeviceSecrets {
			a := access[id][s.Secret]
			if a == nil {
				continue
			}
			labels = append(labels, s.Label)
			origins = append(origins, a.origins)
			for _, o := range a.origins {
				if r := strings.TrimSuffix(o, " (eligible)"); !slices.Contains(roles, r) {
					roles = append(roles, r)
				}
			}
			if s.Secret == catalog.SecretLAPSPassword && a.standing {
				severity = "high"
			}
		}
		// One "through" clause when every secret comes the same way.
		var what string
		if len(origins) == 1 || slices.Equal(origins[0], origins[1]) {
			what = fmt.Sprintf("%s through %s", strings.Join(labels, " and "), strings.Join(origins[0], ", "))
		} else {
			what = fmt.Sprintf("%s through %s, and %s through %s", labels[0], strings.Join(origins[0], ", "), labels[1], strings.Join(origins[1], ", "))
		}
		f := Finding{Principal: d.name(id), PrincipalID: id, PrincipalKind: string(kind[id]), Role: strings.Join(roles, ", "),
			Devices: intp(windows)}
		f.Detail = fmt.Sprintf("%s can read %s, for up to %d Windows devices. Reading them is a Microsoft Entra action, so Intune RBAC scope and Multi Admin Approval do not apply.",
			f.Principal, what, windows)
		if windows == 0 {
			f.Detail = fmt.Sprintf("%s can read %s, for every Windows device joined later (the tenant has none today). Reading them is a Microsoft Entra action, so Intune RBAC scope and Multi Admin Approval do not apply.",
				f.Principal, what)
		}
		d.add(ReachDeviceSecrets, f)
		d.out[len(d.out)-1].Severity = severity
	}
}

// templateOf is a role definition's template ID; custom roles use their ID.
func templateOf(def store.EntraRoleDefinition) string {
	if def.TemplateID != "" {
		return def.TemplateID
	}
	return def.ID
}

// roleReads reports whether a role definition can read secret s: a
// built-in role the catalog lists, or a custom role with the directory
// action.
func roleReads(s catalog.DeviceSecret, def store.EntraRoleDefinition, actions []string) bool {
	if !def.IsBuiltIn {
		return slices.Contains(actions, s.DirectoryAction)
	}
	return slices.ContainsFunc(s.Roles, func(r catalog.SecretRole) bool { return r.TemplateID == templateOf(def) })
}

// principalKinds maps every enabled user and service principal to its node
// kind. Disabled accounts are left out.
func (d *deriver) principalKinds() map[string]model.NodeKind {
	out := map[string]model.NodeKind{}
	for _, u := range d.snap.Users {
		if u.AccountEnabled {
			out[u.ID] = model.KindUser
		}
	}
	for _, sp := range d.snap.ServicePrincipals {
		if sp.AccountEnabled {
			out[sp.ID] = model.SPKind(sp)
		}
	}
	return out
}
