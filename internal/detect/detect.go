// Package detect writes detection rules tailored to one tenant (ADR-027).
// Each rule names this tenant's own dangerous identities, MAA approver
// groups, excluded apps and Conditional Access policies, so it watches the
// few objects an attacker needs instead of every event.
//
// A rule is data. The same Rule renders to KQL and is evaluated by Match on
// normalized events, and every rule ships with a synthetic log that must
// fire it and one that must not (Samples). Match is a model of the KQL, not
// the KQL itself: the generated test queries (KQLTest) let an operator run
// the real query against the same samples in Log Analytics.
package detect

import (
	"slices"
	"sort"
	"time"

	"github.com/danielguillaumont/ex-machina/internal/catalog"
	"github.com/danielguillaumont/ex-machina/internal/model"
	"github.com/danielguillaumont/ex-machina/internal/reach"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

// Table is a Log Analytics table.
type Table string

// Tables read by the rules.
// Source: https://learn.microsoft.com/azure/azure-monitor/reference/tables/intuneauditlogs
// and https://learn.microsoft.com/azure/azure-monitor/reference/tables/auditlogs
const (
	IntuneAudit Table = "IntuneAuditLogs"
	EntraAudit  Table = "AuditLogs"
)

// Window is the bin for threshold rules. The Stryker wipes ran for about
// three hours, so an hourly rule fires late; five minutes does not.
const Window = 5 * time.Minute

// Rule is one detection.
type Rule struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Severity string `json:"severity"` // high or medium
	Why      string `json:"why"`
	Table    Table  `json:"table"`
	// Operations are exact OperationName (Intune) or ActivityDisplayName
	// (Entra) values. OperationContains matches a substring instead.
	Operations        []string `json:"operations,omitempty"`
	OperationContains string   `json:"operationContains,omitempty"`
	// Actors are object or application IDs; an event matches when its
	// actor's object ID or application ID is listed. Empty means any.
	Actors []string `json:"actors,omitempty"`
	// Targets are object IDs; an event matches when any target is listed.
	// Empty means any.
	Targets []string `json:"targets,omitempty"`
	// Threshold > 0 sums the targets of matching events per actor in each
	// Window bin and fires at Threshold or more. 0 fires on every event.
	Threshold int `json:"threshold,omitempty"`
	// Watching names what Actors and Targets stand for, for people.
	Watching []string `json:"watching"`
}

// Options tunes the rules.
type Options struct {
	// Bulk is the device count per Window for EXM-D-001. Default 5.
	Bulk int
}

// Intune remote action operation names in IntuneAuditLogs.
// TODO(verify): "wipe ManagedDevice" and "retire ManagedDevice" are used by
// Splunk's "Microsoft Intune Bulk Wipe" and community queries; "delete
// ManagedDevice" is assumed by analogy. Learn documents no list (V-031).
var destructiveOps = []string{"wipe ManagedDevice", "retire ManagedDevice", "delete ManagedDevice"}

// Rules derives the rules for snap. A rule with nothing to watch in this
// tenant is left out, with the reason in skipped.
func Rules(snap *store.Snapshot, cat *catalog.Catalog, opts Options) (rules []Rule, skipped []string) {
	if opts.Bulk <= 0 {
		opts.Bulk = 5
	}
	t := newTenant(snap, cat)
	add := func(r Rule, empty string) {
		if len(r.Actors) == 0 && len(r.Targets) == 0 {
			skipped = append(skipped, r.ID+": "+empty)
			return
		}
		rules = append(rules, r)
	}
	add(Rule{
		ID: "EXM-D-001", Name: "Bulk device wipe, retire or delete by an identity that can reach the fleet", Severity: "high",
		Why:   "These identities can destroy devices in this tenant. Stryker's wipes ran for about three hours; a 5-minute bin fires in the first minutes.",
		Table: IntuneAudit, Operations: destructiveOps, Actors: t.destroyers.ids(), Threshold: opts.Bulk, Watching: t.destroyers.names(),
	}, "no identity can wipe, retire or delete a device")
	add(Rule{
		ID: "EXM-D-002", Name: "Device wipe, retire or delete by an app excluded from Multi Admin Approval", Severity: "high",
		Why:   "An excluded app skips the second approver, so a single action is already unapproved.",
		Table: IntuneAudit, Operations: destructiveOps, Actors: t.excluded.ids(), Watching: t.excluded.names(),
	}, "no MAA exclusions")
	add(Rule{
		ID: "EXM-D-003", Name: "Membership change in an MAA approver group", Severity: "high",
		Why: "Adding a member to an approver group gives an attacker a second key.",
		// Source: https://learn.microsoft.com/entra/identity/monitoring-health/reference-audit-activities
		Table: EntraAudit, Operations: []string{"Add member to group", "Remove member from group"}, Targets: t.approverGroups.ids(), Watching: t.approverGroups.names(),
	}, "no MAA approver groups")
	add(Rule{
		ID: "EXM-D-004", Name: "Password or security info reset of an MAA approver", Severity: "high",
		Why:   "A reset lets someone sign in as an approver and approve their own request (EXM-F-017).",
		Table: EntraAudit, Operations: []string{"Reset password", "Admin started password reset", "Admin registered security info", "Admin updated security info", "Admin deleted security info"},
		Targets: t.approvers.ids(), Watching: t.approvers.names(),
	}, "no MAA approvers")
	add(Rule{
		ID: "EXM-D-005", Name: "Change to a Conditional Access policy", Severity: "medium",
		Why:   "Weakening an MFA policy is a quiet first step before signing in as an admin or approver.",
		Table: EntraAudit, Operations: []string{"Update Conditional Access policy", "Delete Conditional Access policy"},
		Targets: t.caPolicies.ids(), Watching: t.caPolicies.names(),
	}, "no Conditional Access policies collected")
	add(Rule{
		ID: "EXM-D-006", Name: "New credential on an app that can wipe devices", Severity: "high",
		Why: "A new secret or certificate on such an app is a way in that needs no sign-in (EXM-R-002).",
		// TODO(verify): the application activity is listed on Learn with a
		// hyphen; logs are reported to use an en dash, so the rule matches
		// the shared suffix (V-031).
		Table: EntraAudit, OperationContains: "Certificates and secrets management", Operations: []string{"Add service principal credentials"},
		Targets: t.destroyerApps.ids(), Watching: t.destroyerApps.names(),
	}, "no app can wipe, retire or delete a device")
	add(Rule{
		ID: "EXM-D-007", Name: "Membership change in a group on a path to destroying devices", Severity: "high",
		Why: "Joining one of these groups gives a path to wipe, retire or delete devices. One alert per group catches every identity that would use it (exmachina tripwires).",
		// Source: https://learn.microsoft.com/entra/identity/monitoring-health/reference-audit-activities
		Table: EntraAudit, Operations: []string{"Add member to group"}, Targets: t.pathGroups.ids(), Watching: t.pathGroups.names(),
	}, "no group is on a path to destroying devices")
	add(Rule{
		ID: "EXM-D-008", Name: "Assignment of an Entra role on a path to destroying devices", Severity: "high",
		Why: "Being given one of these roles, active or eligible, gives a path to wipe, retire or delete devices.",
		// Source: https://learn.microsoft.com/entra/identity/monitoring-health/reference-audit-activities
		// TODO(verify): which ID the role carries in TargetResources (role
		// definition, template or directoryRole object). The rule lists the
		// definition and template IDs (V-036).
		Table: EntraAudit, Operations: []string{"Add member to role", "Add eligible member to role", "Add scoped member to role"},
		Targets: t.pathRoles.ids(), Watching: t.pathRoles.names(),
	}, "no Entra role is on a path to destroying devices")
	return rules, skipped
}

// named is a set of IDs with a name for each object.
type named map[string]string

func (n named) ids() []string {
	out := make([]string, 0, len(n))
	for id := range n {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// names are sorted and unique: one object may appear under several IDs.
func (n named) names() []string {
	var out []string
	for _, v := range n {
		out = append(out, v)
	}
	sort.Strings(out)
	return slices.Compact(out)
}

type tenant struct {
	destroyers, destroyerApps, excluded, approverGroups, approvers, caPolicies named
	// pathGroups and pathRoles are the groups and Entra roles that a path
	// to wiping, retiring or deleting devices passes through.
	pathGroups, pathRoles named
}

func newTenant(snap *store.Snapshot, cat *catalog.Catalog) *tenant {
	t := &tenant{named{}, named{}, named{}, named{}, named{}, named{}, named{}, named{}}
	res := reach.Analyze(snap, cat, reach.Options{})
	sps := map[string]store.ServicePrincipal{}
	for _, sp := range snap.ServicePrincipals {
		sps[sp.ID] = sp
	}
	appObj := map[string]store.Application{}
	for _, a := range snap.Applications {
		appObj[a.AppID] = a
	}
	for _, p := range res.Principals {
		if !destroys(res, p) {
			continue
		}
		t.destroyers[p.ID] = p.Name
		if sp, ok := sps[p.ID]; ok {
			// Intune logs an app actor by application ID (V-031).
			t.destroyers[sp.AppID] = p.Name
			t.destroyerApps[sp.ID] = p.Name
			if a, ok := appObj[sp.AppID]; ok {
				t.destroyerApps[a.ID] = p.Name
			}
		}
	}
	spByApp := map[string]string{}
	for _, sp := range snap.ServicePrincipals {
		spByApp[sp.AppID] = sp.DisplayName
	}
	for _, x := range snap.MAAExclusions {
		name := spByApp[x.AppID]
		if name == "" {
			name = x.AppID
		}
		t.excluded[x.AppID] = name
	}
	groups := map[string]string{}
	for _, g := range snap.Groups {
		groups[g.ID] = g.DisplayName
	}
	users := map[string]string{}
	for _, u := range snap.Users {
		users[u.ID] = u.UserPrincipalName
	}
	for _, p := range snap.MAAPolicies {
		for _, g := range p.ApproverGroupIDs {
			t.approverGroups[g] = groups[g]
		}
	}
	for _, m := range snap.GroupMembers {
		if !m.Transitive {
			continue
		}
		if _, ok := t.approverGroups[m.GroupID]; !ok {
			continue
		}
		if n, ok := users[m.MemberID]; ok {
			t.approvers[m.MemberID] = n
		}
	}
	// A nested group's membership is the approver group's membership too.
	for _, m := range snap.GroupMembers {
		if _, ok := t.approverGroups[m.GroupID]; ok && m.Transitive {
			if n, ok := groups[m.MemberID]; ok {
				t.approverGroups[m.MemberID] = n
			}
		}
	}
	for _, p := range snap.ConditionalAccess {
		t.caPolicies[p.ID] = p.DisplayName
	}
	objs := objects(snap)
	for _, p := range res.Principals {
		for c, paths := range p.Paths {
			if !c.DeviceDestroying() {
				continue
			}
			for _, path := range paths {
				if path.DeviceCount == 0 {
					continue
				}
				for _, s := range path.Steps {
					if s.Kind == model.EdgeHasAppPermission {
						continue
					}
					o := objs[s.To]
					for _, id := range o.ids {
						switch o.kind {
						case TripGroup:
							t.pathGroups[id] = o.name
						case TripEntraRole:
							t.pathRoles[id] = o.name
						}
					}
				}
			}
		}
	}
	return t
}

// destroys reports whether p can wipe, retire or delete at least one
// device directly.
func destroys(res *reach.Result, p *reach.Principal) bool {
	for _, c := range model.Capabilities {
		if r := p.Direct[c]; c.DeviceDestroying() && r != nil {
			if n, _ := res.Fleet.Count(r.Devices); n > 0 {
				return true
			}
		}
	}
	return false
}
