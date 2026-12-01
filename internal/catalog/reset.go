package catalog

import (
	"fmt"
	"slices"
)

// Reset kinds (credential_reset.yaml).
const (
	ResetPassword = "password"
	ResetMethods  = "methods"
)

// Reset target classes, beside built-in role names (credential_reset.yaml).
const (
	TargetAny                 = "any"
	TargetNoAdminRole         = "no_admin_role"
	TargetRoleAssignableGroup = "role_assignable_group"
	TargetOtherRoles          = "other_roles"
)

// ResetRule says what an actor (an Entra role or a Graph application
// permission) can reset, and for which targets (EXM-F-017).
type ResetRule struct {
	TemplateID string   `yaml:"template_id"`
	Name       string   `yaml:"name"`
	Permission string   `yaml:"permission"`
	Resets     []string `yaml:"resets"`
	Targets    []string `yaml:"targets"`
	Provenance `yaml:",inline"`
}

// CredentialReset is credential_reset.yaml.
type CredentialReset struct {
	// TargetRoles are the built-in roles Learn's table lists as targets.
	TargetRoles []string
	// Roles by template ID, and AppPermissions by permission name.
	Roles          map[string]ResetRule
	AppPermissions map[string]ResetRule
}

// Allows reports whether the rule lets its actor reset a target that falls
// into every one of classes (role names or Target* classes). A target in
// several classes needs an actor allowed for all of them.
func (r ResetRule) Allows(classes []string) bool {
	if slices.Contains(r.Targets, TargetAny) {
		return true
	}
	for _, c := range classes {
		if !slices.Contains(r.Targets, c) {
			return false
		}
	}
	return len(classes) > 0
}

func (c *Catalog) loadCredentialReset(raw []byte) error {
	var f struct {
		Version        int         `yaml:"version"`
		TargetRoles    []string    `yaml:"target_roles"`
		Roles          []ResetRule `yaml:"roles"`
		AppPermissions []ResetRule `yaml:"app_permissions"`
	}
	if err := decode(raw, &f); err != nil {
		return err
	}
	for _, key := range []string{"roles", "app_permissions"} {
		if err := requireProvenance(raw, key); err != nil {
			return err
		}
	}
	c.CredentialReset = CredentialReset{TargetRoles: f.TargetRoles, Roles: map[string]ResetRule{}, AppPermissions: map[string]ResetRule{}}
	valid := append([]string{TargetAny, TargetNoAdminRole, TargetRoleAssignableGroup, TargetOtherRoles}, f.TargetRoles...)
	check := func(where string, r ResetRule) error {
		if len(r.Resets) == 0 || len(r.Targets) == 0 {
			return fmt.Errorf("%s: needs resets and targets", where)
		}
		for _, k := range r.Resets {
			if k != ResetPassword && k != ResetMethods {
				return fmt.Errorf("%s: unknown reset %q", where, k)
			}
		}
		for _, t := range r.Targets {
			if !slices.Contains(valid, t) {
				return fmt.Errorf("%s: unknown target %q (not a target class or listed in target_roles)", where, t)
			}
		}
		return nil
	}
	for _, r := range f.Roles {
		if !guidRe.MatchString(r.TemplateID) || r.Name == "" {
			return fmt.Errorf("roles: entry needs a template_id GUID and a name: %+v", r)
		}
		if err := check(r.Name, r); err != nil {
			return err
		}
		if _, dup := c.CredentialReset.Roles[r.TemplateID]; dup {
			return fmt.Errorf("%s listed twice", r.Name)
		}
		c.CredentialReset.Roles[r.TemplateID] = r
	}
	for _, p := range f.AppPermissions {
		if p.Permission == "" {
			return fmt.Errorf("app_permissions: entry with no permission")
		}
		if err := check(p.Permission, p); err != nil {
			return err
		}
		if _, dup := c.CredentialReset.AppPermissions[p.Permission]; dup {
			return fmt.Errorf("%s listed twice", p.Permission)
		}
		c.CredentialReset.AppPermissions[p.Permission] = p
	}
	return nil
}
