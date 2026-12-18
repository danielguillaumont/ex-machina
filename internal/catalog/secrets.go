package catalog

import (
	"fmt"
	"strings"
)

// Device secrets (device_secrets.yaml, EXM-R-014).
const (
	SecretLAPSPassword = "laps_password"
	SecretBitLockerKey = "bitlocker_key"
)

// DeviceSecret is a device secret stored in Entra ID and who can read it.
type DeviceSecret struct {
	Secret          string       `yaml:"secret"`
	Label           string       `yaml:"label"`
	Impact          string       `yaml:"impact"`
	DirectoryAction string       `yaml:"directory_action"`
	AppPermission   string       `yaml:"app_permission"`
	Roles           []SecretRole `yaml:"roles"`
	Provenance      `yaml:",inline"`
}

// SecretRole is a built-in role that can read a device secret.
type SecretRole struct {
	TemplateID string `yaml:"template_id"`
	Name       string `yaml:"name"`
}

func (c *Catalog) loadDeviceSecrets(raw []byte) error {
	var f struct {
		Version int            `yaml:"version"`
		Secrets []DeviceSecret `yaml:"secrets"`
	}
	if err := decode(raw, &f); err != nil {
		return err
	}
	if err := requireProvenance(raw, "secrets"); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, s := range f.Secrets {
		if s.Secret != SecretLAPSPassword && s.Secret != SecretBitLockerKey {
			return fmt.Errorf("unknown secret %q", s.Secret)
		}
		if seen[s.Secret] {
			return fmt.Errorf("secret %s listed twice", s.Secret)
		}
		seen[s.Secret] = true
		if s.Label == "" || s.Impact == "" || !strings.HasPrefix(s.DirectoryAction, "microsoft.directory/") ||
			!permissionNameRe.MatchString(s.AppPermission) || len(s.Roles) == 0 {
			return fmt.Errorf("secret %s: needs a label, an impact, a microsoft.directory action, a permission name and roles", s.Secret)
		}
		for _, r := range s.Roles {
			if !guidRe.MatchString(r.TemplateID) || r.Name == "" {
				return fmt.Errorf("secret %s: role %q needs a template ID and a name", s.Secret, r.Name)
			}
		}
		c.DeviceSecrets = append(c.DeviceSecrets, s)
	}
	if len(c.DeviceSecrets) != 2 {
		return fmt.Errorf("want %s and %s", SecretLAPSPassword, SecretBitLockerKey)
	}
	return nil
}
