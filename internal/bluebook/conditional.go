package bluebook

import (
	"fmt"
	"slices"

	"github.com/danielguillaumont/ex-machina/internal/endpoints"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

// CAPolicySpec is a Conditional Access policy. Users, groups and roles are
// fixture keys; "All" in users means every user.
type CAPolicySpec struct {
	Key           string   `yaml:"key"`
	Name          string   `yaml:"name"`
	State         string   `yaml:"state"` // default enabled
	Users         []string `yaml:"users"`
	ExcludeUsers  []string `yaml:"exclude_users"`
	Groups        []string `yaml:"groups"`
	ExcludeGroups []string `yaml:"exclude_groups"`
	Roles         []string `yaml:"roles"` // Entra role keys
	ExcludeRoles  []string `yaml:"exclude_roles"`
	Apps          []string `yaml:"apps"` // default [All]
	ExcludeApps   []string `yaml:"exclude_apps"`
	// ClientAppTypes defaults to [all].
	ClientAppTypes []string `yaml:"client_app_types"`
	// Other names extra conditions to set: locations, platforms or
	// signInRiskLevels.
	Other        []string `yaml:"other"`
	Operator     string   `yaml:"operator"` // default OR
	Controls     []string `yaml:"controls"`
	AuthStrength string   `yaml:"auth_strength"`
}

// caOther is the Graph value written for each supported extra condition.
// Shapes from the conditionalAccessConditionSet resource on Learn (v1.0).
var caOther = map[string]any{
	"locations":        obj{"includeLocations": []string{"All"}, "excludeLocations": []string{"AllTrusted"}},
	"platforms":        obj{"includePlatforms": []string{"android", "iOS"}, "excludePlatforms": []string{}},
	"signInRiskLevels": []string{"high"},
}

// conditionalAccess resolves the spec's policies into store records.
func (t *Tenant) conditionalAccess() error {
	for _, ps := range t.Spec.ConditionalAccess {
		p := store.ConditionalAccessPolicy{
			ID: guid(t.Spec.Name, "ca", ps.Key), DisplayName: ps.Name, State: ps.State,
			IncludeApplications: ps.Apps, ExcludeApplications: ps.ExcludeApps, ClientAppTypes: ps.ClientAppTypes,
			Operator: ps.Operator, BuiltInControls: ps.Controls, AuthStrength: ps.AuthStrength,
		}
		if p.State == "" {
			p.State = "enabled"
		}
		if p.IncludeApplications == nil {
			p.IncludeApplications = []string{"All"}
		}
		if p.ClientAppTypes == nil {
			p.ClientAppTypes = []string{"all"}
		}
		if p.Operator == "" {
			p.Operator = "OR"
		}
		for _, o := range ps.Other {
			if _, ok := caOther[o]; !ok {
				return fmt.Errorf("bluebook: conditional access %q: unsupported condition %q", ps.Key, o)
			}
		}
		p.OtherConditions = slices.Sorted(slices.Values(ps.Other))
		var err error
		ids := func(keys []string, kind string) []string {
			var out []string
			for _, k := range keys {
				if err != nil {
					return nil
				}
				id, e := t.caID(k, kind)
				if e != nil {
					err = fmt.Errorf("bluebook: conditional access %q: %w", ps.Key, e)
				}
				out = append(out, id)
			}
			return out
		}
		p.IncludeUsers, p.ExcludeUsers = ids(ps.Users, refUser), ids(ps.ExcludeUsers, refUser)
		p.IncludeGroups, p.ExcludeGroups = ids(ps.Groups, refGroup), ids(ps.ExcludeGroups, refGroup)
		p.IncludeRoles, p.ExcludeRoles = ids(ps.Roles, "role"), ids(ps.ExcludeRoles, "role")
		if err != nil {
			return err
		}
		t.CAPolicies = append(t.CAPolicies, p)
	}
	return nil
}

// caID resolves a key to the ID a policy lists: a user or group object ID,
// or an Entra role's template ID.
func (t *Tenant) caID(key, kind string) (string, error) {
	if kind == "role" {
		r, ok := t.roles[key]
		if !ok {
			return "", fmt.Errorf("unknown Entra role %q", key)
		}
		return r.TemplateID, nil
	}
	if kind == refUser && key == "All" {
		return key, nil
	}
	r, err := t.lookup(key)
	if err != nil {
		return "", err
	}
	if r.Kind != kind {
		return "", fmt.Errorf("%q is a %s, not a %s", key, r.Kind, kind)
	}
	return r.ID, nil
}

func (w *writer) conditionalAccess() {
	if w.t.Spec.ConditionalAccess == nil {
		w.forbidden(endpoints.ConditionalAccessPolicies, "Policy.Read.All not granted")
		return
	}
	items := make([]obj, 0, len(w.t.CAPolicies))
	for _, p := range w.t.CAPolicies {
		cond := obj{
			"userRiskLevels": []string{}, "signInRiskLevels": []string{}, "platforms": nil, "locations": nil, "devices": nil,
			"clientAppTypes": nonNil(p.ClientAppTypes),
			"applications": obj{"includeApplications": nonNil(p.IncludeApplications), "excludeApplications": nonNil(p.ExcludeApplications),
				"includeUserActions": []string{}, "includeAuthenticationContextClassReferences": []string{}},
			"users": obj{"includeUsers": nonNil(p.IncludeUsers), "excludeUsers": nonNil(p.ExcludeUsers),
				"includeGroups": nonNil(p.IncludeGroups), "excludeGroups": nonNil(p.ExcludeGroups),
				"includeRoles": nonNil(p.IncludeRoles), "excludeRoles": nonNil(p.ExcludeRoles)},
		}
		for _, o := range p.OtherConditions {
			cond[o] = caOther[o]
		}
		var strength any
		if p.AuthStrength != "" {
			strength = obj{"id": guid(w.t.Spec.Name, "authstrength", p.AuthStrength), "displayName": p.AuthStrength}
		}
		items = append(items, obj{"id": p.ID, "displayName": p.DisplayName, "state": p.State,
			"createdDateTime": "2026-01-01T00:00:00Z", "conditions": cond,
			"grantControls": obj{"operator": p.Operator, "builtInControls": nonNil(p.BuiltInControls),
				"customAuthenticationFactors": []string{}, "termsOfUse": []string{}, "authenticationStrength": strength},
			"sessionControls": nil})
	}
	w.list(endpoints.ConditionalAccessPolicies, "", items)
}
