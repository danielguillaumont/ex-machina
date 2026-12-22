// Package brakes plans emergency Conditional Access policies that cut off
// the identities able to destroy devices (BUILD_PLAN.md Session 3, Wuxi).
// It only writes the policies out, in report-only state, for an
// administrator to review and import. Ex Machina never creates or changes
// a policy: its Graph client refuses every write (ADR-002, ADR-037).
package brakes

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/danielguillaumont/ex-machina/internal/catalog"
	"github.com/danielguillaumont/ex-machina/internal/model"
	"github.com/danielguillaumont/ex-machina/internal/reach"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

// ReportOnly is the policy state Ex Machina writes: Conditional Access
// evaluates and logs the policy but does not enforce it
// (conditionalAccessPolicy.state, Graph v1.0).
const ReportOnly = "enabledForReportingButNotEnforced"

// Target is an identity a brake cuts off, or one no brake can cover.
type Target struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Kind    string `json:"kind"`
	Devices int    `json:"devices"`
	// Standing is true when the identity can destroy devices without PIM
	// activation.
	Standing bool `json:"standing"`
	// Why is set on identities left out: why no brake covers them.
	Why string `json:"why,omitempty"`
}

// Plan is the brake set for one snapshot.
type Plan struct {
	BreakGlass []Target  `json:"breakGlass"`
	Users      []Target  `json:"users"`
	Apps       []Target  `json:"apps"`
	Uncovered  []Target  `json:"uncovered"`
	Policies   []*Policy `json:"policies"`
}

// Policy is a conditionalAccessPolicy as Graph v1.0 accepts it on create.
// Only the fields a block policy needs are set.
type Policy struct {
	DisplayName   string        `json:"displayName"`
	State         string        `json:"state"`
	Conditions    Conditions    `json:"conditions"`
	GrantControls GrantControls `json:"grantControls"`
}

// Conditions is conditionalAccessConditionSet.
type Conditions struct {
	ClientAppTypes     []string            `json:"clientAppTypes"`
	Applications       Applications        `json:"applications"`
	Users              *Users              `json:"users,omitempty"`
	ClientApplications *ClientApplications `json:"clientApplications,omitempty"`
}

// Applications is conditionalAccessApplications.
type Applications struct {
	IncludeApplications []string `json:"includeApplications"`
}

// Users is conditionalAccessUsers.
type Users struct {
	IncludeUsers []string `json:"includeUsers"`
	ExcludeUsers []string `json:"excludeUsers"`
}

// ClientApplications is conditionalAccessClientApplications: service
// principals, for Conditional Access for workload identities.
type ClientApplications struct {
	IncludeServicePrincipals []string `json:"includeServicePrincipals"`
}

// GrantControls is conditionalAccessGrantControls.
type GrantControls struct {
	Operator        string   `json:"operator"`
	BuiltInControls []string `json:"builtInControls"`
}

// Policy display names. They start with "Ex Machina brake" so they are easy
// to find in the portal and in sign-in logs.
const (
	UsersPolicyName = "Ex Machina brake: block users who can destroy devices"
	AppsPolicyName  = "Ex Machina brake: block apps that can destroy devices"
)

// ErrNoBreakGlass is returned when no break-glass account is given.
var ErrNoBreakGlass = errors.New("brakes: name at least one break-glass account to exclude")

// Build plans the brakes. breakGlass names the emergency access accounts
// every brake excludes, by UPN or object ID; at least one is required, so
// a brake can never lock every administrator out.
func Build(snap *store.Snapshot, cat *catalog.Catalog, breakGlass []string) (*Plan, error) {
	if len(breakGlass) == 0 {
		return nil, ErrNoBreakGlass
	}
	users := map[string]store.User{}
	byUPN := map[string]store.User{}
	for _, u := range snap.Users {
		users[u.ID] = u
		byUPN[strings.ToLower(u.UserPrincipalName)] = u
	}
	p := &Plan{}
	excluded := map[string]bool{}
	for _, b := range breakGlass {
		u, ok := users[b]
		if !ok {
			u, ok = byUPN[strings.ToLower(b)]
		}
		if !ok {
			return nil, fmt.Errorf("brakes: break-glass account %q is not a user in this snapshot", b)
		}
		if !excluded[u.ID] {
			excluded[u.ID] = true
			p.BreakGlass = append(p.BreakGlass, Target{ID: u.ID, Name: u.UserPrincipalName, Kind: string(model.KindUser)})
		}
	}
	registered := map[string]bool{} // appId of app registrations in this tenant
	for _, a := range snap.Applications {
		registered[a.AppID] = true
	}
	sps := map[string]store.ServicePrincipal{}
	for _, sp := range snap.ServicePrincipals {
		sps[sp.ID] = sp
	}

	res := reach.Analyze(snap, cat, reach.Options{})
	for _, pr := range res.Principals {
		var devices reach.Set
		standing := false
		for _, c := range model.Capabilities {
			if !c.DeviceDestroying() {
				continue
			}
			devices = devices.Union(pr.Any[c])
			for _, g := range pr.Holdings {
				if g.Capability == c && g.Origin.Standing() && g.Devices.Len() > 0 {
					standing = true
				}
			}
		}
		n, _ := res.Fleet.Count(devices)
		if n == 0 {
			continue
		}
		t := Target{ID: pr.ID, Name: pr.Name, Kind: string(pr.Kind), Devices: n, Standing: standing}
		switch {
		case pr.Kind == model.KindUser && excluded[pr.ID]:
			// Never braked. Its reach is shown so the plan says what stays
			// open; protect it the way docs/brakes.md describes.
			for i := range p.BreakGlass {
				if p.BreakGlass[i].ID == pr.ID {
					p.BreakGlass[i].Devices, p.BreakGlass[i].Standing = n, standing
				}
			}
		case pr.Kind == model.KindUser:
			p.Users = append(p.Users, t)
		case pr.Kind == model.KindServicePrincipal && registered[sps[pr.ID].AppID]:
			p.Apps = append(p.Apps, t)
		case pr.Kind == model.KindServicePrincipal:
			t.Why = "Conditional Access for workload identities covers only apps registered in this tenant, not multitenant or Microsoft apps. Remove its permissions or disable the service principal instead."
			p.Uncovered = append(p.Uncovered, t)
		case pr.Kind == model.KindManagedIdentity:
			t.Why = "Conditional Access does not cover managed identities. Remove its role assignments instead."
			p.Uncovered = append(p.Uncovered, t)
		case pr.Kind == model.KindAgentIdentity:
			// TODO(verify): whether Conditional Access can target Entra
			// Agent ID identities, and with which condition (V-037).
			t.Why = "Ex Machina does not write a Conditional Access brake for agent identities yet. Remove its access or disable it instead."
			p.Uncovered = append(p.Uncovered, t)
		default:
			t.Why = "No Conditional Access brake covers this kind of identity. Remove its access instead."
			p.Uncovered = append(p.Uncovered, t)
		}
	}
	for _, ts := range [][]Target{p.Users, p.Apps, p.Uncovered} {
		sortTargets(ts)
	}
	exclude := make([]string, 0, len(p.BreakGlass))
	for _, b := range p.BreakGlass {
		exclude = append(exclude, b.ID)
	}
	if len(p.Users) > 0 {
		pol := block(UsersPolicyName)
		pol.Conditions.Users = &Users{IncludeUsers: ids(p.Users), ExcludeUsers: exclude}
		p.Policies = append(p.Policies, pol)
	}
	if len(p.Apps) > 0 {
		pol := block(AppsPolicyName)
		pol.Conditions.ClientApplications = &ClientApplications{IncludeServicePrincipals: ids(p.Apps)}
		p.Policies = append(p.Policies, pol)
	}
	return p, nil
}

func block(name string) *Policy {
	return &Policy{
		DisplayName:   name,
		State:         ReportOnly,
		Conditions:    Conditions{ClientAppTypes: []string{"all"}, Applications: Applications{IncludeApplications: []string{"All"}}},
		GrantControls: GrantControls{Operator: "OR", BuiltInControls: []string{"block"}},
	}
}

// sortTargets orders by devices, standing access first, then name.
func sortTargets(ts []Target) {
	sort.Slice(ts, func(i, j int) bool {
		a, b := ts[i], ts[j]
		if a.Devices != b.Devices {
			return a.Devices > b.Devices
		}
		if a.Standing != b.Standing {
			return a.Standing
		}
		return a.Name < b.Name
	})
}

func ids(ts []Target) []string {
	out := make([]string, 0, len(ts))
	for _, t := range ts {
		out = append(out, t.ID)
	}
	sort.Strings(out)
	return out
}
