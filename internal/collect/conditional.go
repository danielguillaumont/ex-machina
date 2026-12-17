package collect

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/danielguillaumont/ex-machina/internal/endpoints"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

// caPolicy is the part of a conditionalAccessPolicy that Ex Machina reads.
// Source: https://learn.microsoft.com/graph/api/resources/conditionalaccesspolicy?view=graph-rest-1.0
type caPolicy struct {
	ID            string                     `json:"id"`
	DisplayName   string                     `json:"displayName"`
	State         string                     `json:"state"`
	Conditions    map[string]json.RawMessage `json:"conditions"`
	GrantControls *struct {
		Operator               string   `json:"operator"`
		BuiltInControls        []string `json:"builtInControls"`
		AuthenticationStrength *struct {
			ID          string `json:"id"`
			DisplayName string `json:"displayName"`
		} `json:"authenticationStrength"`
	} `json:"grantControls"`
}

type caUsers struct {
	IncludeUsers  []string `json:"includeUsers"`
	ExcludeUsers  []string `json:"excludeUsers"`
	IncludeGroups []string `json:"includeGroups"`
	ExcludeGroups []string `json:"excludeGroups"`
	IncludeRoles  []string `json:"includeRoles"`
	ExcludeRoles  []string `json:"excludeRoles"`
}

// caApplications lists the fields that decide which sign-ins a policy
// covers. Any other field that is set narrows it and is named in
// OtherConditions.
type caApplications struct {
	IncludeApplications []string `json:"includeApplications"`
	ExcludeApplications []string `json:"excludeApplications"`
	IncludeUserActions  []string `json:"includeUserActions"`
}

// caKnown are the condition fields stored as columns. Every other set
// condition, including ones Graph adds later, makes the policy partial.
var caKnown = []string{"users", "applications", "clientAppTypes"}

// caKnownApp are the applications fields stored as columns.
var caKnownApp = []string{"includeApplications", "excludeApplications", "includeUserActions"}

// collectConditionalAccess reads Conditional Access policies. Optional: it
// needs Policy.Read.All. Records are written only when every policy was
// read.
func collectConditionalAccess(ctx context.Context, r *run) (int, error) {
	var recs []any
	err := list(ctx, r, endpoints.ConditionalAccessPolicies, func(p caPolicy) error {
		rec, err := caRecord(p)
		if err != nil {
			return err
		}
		recs = append(recs, rec)
		return nil
	})
	if err != nil {
		return 0, err
	}
	b := r.buffer(ctx)
	return len(recs), finish(b, b.add(recs...))
}

func caRecord(p caPolicy) (store.ConditionalAccessPolicy, error) {
	rec := store.ConditionalAccessPolicy{ID: p.ID, DisplayName: p.DisplayName, State: p.State}
	var u caUsers
	if err := decodeSet(p.Conditions["users"], &u); err != nil {
		return rec, fmt.Errorf("conditional access policy %s users: %w", p.ID, err)
	}
	rec.IncludeUsers, rec.ExcludeUsers = nonEmpty(u.IncludeUsers), nonEmpty(u.ExcludeUsers)
	rec.IncludeGroups, rec.ExcludeGroups = nonEmpty(u.IncludeGroups), nonEmpty(u.ExcludeGroups)
	rec.IncludeRoles, rec.ExcludeRoles = nonEmpty(u.IncludeRoles), nonEmpty(u.ExcludeRoles)

	var a caApplications
	if err := decodeSet(p.Conditions["applications"], &a); err != nil {
		return rec, fmt.Errorf("conditional access policy %s applications: %w", p.ID, err)
	}
	rec.IncludeApplications, rec.ExcludeApplications = nonEmpty(a.IncludeApplications), nonEmpty(a.ExcludeApplications)
	rec.IncludeUserActions = nonEmpty(a.IncludeUserActions)
	var apps map[string]json.RawMessage
	if err := decodeSet(p.Conditions["applications"], &apps); err != nil {
		return rec, fmt.Errorf("conditional access policy %s applications: %w", p.ID, err)
	}
	for k, v := range apps {
		if !slices.Contains(caKnownApp, k) && isSet(v) {
			rec.OtherConditions = append(rec.OtherConditions, "applications."+k)
		}
	}

	var types []string
	if err := decodeSet(p.Conditions["clientAppTypes"], &types); err != nil {
		return rec, fmt.Errorf("conditional access policy %s clientAppTypes: %w", p.ID, err)
	}
	rec.ClientAppTypes = nonEmpty(types)
	for k, v := range p.Conditions {
		if !slices.Contains(caKnown, k) && isSet(v) {
			rec.OtherConditions = append(rec.OtherConditions, k)
		}
	}
	slices.Sort(rec.OtherConditions)
	rec.OtherConditions = nonEmpty(rec.OtherConditions)

	if g := p.GrantControls; g != nil {
		rec.Operator, rec.BuiltInControls = g.Operator, nonEmpty(g.BuiltInControls)
		if s := g.AuthenticationStrength; s != nil {
			rec.AuthStrength = s.DisplayName
			if rec.AuthStrength == "" {
				rec.AuthStrength = s.ID
			}
		}
	}
	return rec, nil
}

// decodeSet decodes raw into v unless it is absent or null.
func decodeSet(raw json.RawMessage, v any) error {
	if !isSet(raw) {
		return nil
	}
	return json.Unmarshal(raw, v)
}

// isSet reports whether a condition value narrows the policy: anything but
// absent, null, an empty list or an empty object. An "@odata.type" alone
// does not count.
func isSet(raw json.RawMessage) bool {
	t := bytes.TrimSpace(raw)
	switch string(t) {
	case "", "null", "[]", "{}", `""`:
		return false
	}
	if t[0] == '{' {
		var m map[string]json.RawMessage
		if json.Unmarshal(t, &m) == nil {
			for k, v := range m {
				if k != "@odata.type" && isSet(v) {
					return true
				}
			}
			return false
		}
	}
	return true
}
