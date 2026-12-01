package collect

import (
	"bytes"
	"fmt"
	"regexp"

	"go.yaml.in/yaml/v3"

	"github.com/danielguillaumont/ex-machina/internal/store"
)

// ExclusionsFile is the conventional name of the MAA exclusions file. In
// replay mode, collect reads it from the fixture directory when present.
const ExclusionsFile = "maa-exclusions.yaml"

// Exclusions lists enterprise applications excluded from Intune Multi Admin
// Approval access policies. Intune shows exclusions in the admin center, but
// Microsoft Graph documents no property for them (V-017), so the tenant
// owner lists them in a file:
//
//	version: 1
//	exclusions:
//	  - policy: Wipe needs approval       # access policy display name or ID
//	    app_id: 11111111-2222-3333-4444-555555555555   # application (client) ID
//	    note: patch automation            # optional
type Exclusions struct {
	Version    int         `yaml:"version"`
	Exclusions []Exclusion `yaml:"exclusions"`
}

// Exclusion is one excluded application.
type Exclusion struct {
	Policy string `yaml:"policy"`
	AppID  string `yaml:"app_id"`
	Note   string `yaml:"note,omitempty"`
}

var appIDRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// ParseExclusions reads an exclusions file strictly.
func ParseExclusions(raw []byte) (*Exclusions, error) {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	var e Exclusions
	if err := dec.Decode(&e); err != nil {
		return nil, fmt.Errorf("maa exclusions: %w", err)
	}
	if e.Version != 1 {
		return nil, fmt.Errorf("maa exclusions: version %d not supported (want 1)", e.Version)
	}
	for i, x := range e.Exclusions {
		if x.Policy == "" {
			return nil, fmt.Errorf("maa exclusions: entry %d has no policy", i+1)
		}
		if !appIDRe.MatchString(x.AppID) {
			return nil, fmt.Errorf("maa exclusions: entry %d: app_id %q is not an application (client) ID", i+1, x.AppID)
		}
	}
	return &e, nil
}

// Resolve matches each exclusion to a collected access policy, by ID or by
// exact display name, and returns the records to store. source says where
// the list came from. An exclusion that names no policy, or a display name
// shared by two policies, is an error: a silently dropped exclusion would
// hide a bypass.
func (e *Exclusions) Resolve(policies []store.MAAPolicy, source string) ([]store.MAAExclusion, error) {
	var out []store.MAAExclusion
	seen := map[[2]string]bool{}
	for _, x := range e.Exclusions {
		var match []store.MAAPolicy
		for _, p := range policies {
			if p.ID == x.Policy || p.DisplayName == x.Policy {
				match = append(match, p)
			}
		}
		switch len(match) {
		case 0:
			return nil, fmt.Errorf("maa exclusions: no access policy has the ID or name %q", x.Policy)
		case 1:
		default:
			return nil, fmt.Errorf("maa exclusions: %d access policies are named %q; use the policy ID", len(match), x.Policy)
		}
		k := [2]string{match[0].ID, x.AppID}
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, store.MAAExclusion{PolicyID: match[0].ID, AppID: x.AppID, Source: source})
	}
	return out, nil
}
