package model

import (
	"fmt"
	"sort"

	"github.com/danielguillaumont/ex-machina/internal/store"
)

// Node ID prefixes for nodes that are not directory objects. Directory
// objects (users, groups, apps, service principals) use their object ID.
// IDs never contain colons: BloodHound OpenGraph rejects them
// (docs/research/opengraph.md).
const (
	prefixEntraRole  = "entrarole."
	prefixIntuneRole = "intunerole."
	prefixScopeTag   = "scopetag."
	prefixMAAPolicy  = "maa."
	prefixTenant     = "tenant."
)

// EntraRoleID returns the node ID of an Entra role definition.
func EntraRoleID(defID string) string { return prefixEntraRole + defID }

// IntuneRoleID returns the node ID of an Intune role definition.
func IntuneRoleID(defID string) string { return prefixIntuneRole + defID }

// ScopeTagID returns the node ID of an Intune scope tag.
func ScopeTagID(tagID string) string { return prefixScopeTag + tagID }

// MAAPolicyID returns the node ID of an MAA access policy.
func MAAPolicyID(polID string) string { return prefixMAAPolicy + polID }

// TenantID returns the node ID of the tenant.
func TenantID(tenant string) string { return prefixTenant + tenant }

// Agent identity markers documented by Microsoft Entra Agent ID.
// Source: https://learn.microsoft.com/graph/api/resources/agentidentity?view=graph-rest-1.0
const (
	ODataAgentIdentity      = "#microsoft.graph.agentIdentity"
	ODataAgentUser          = "#microsoft.graph.agentUser"
	SPTypeServiceIdentity   = "ServiceIdentity"
	SPTypeManagedIdentity   = "ManagedIdentity"
	AgentSourceDocumented   = "documented"
	AgentSourceDeclared     = "declared"
	memberTypeDevice        = "device"
	memberTypeOrgContact    = "orgContact"
	entraScopeTenantWide    = "/"
	intuneScopeTypeResource = "resourceScope"
)

// Result is a built graph plus warnings about rows that could not be placed
// (for example a membership pointing at an object that was not collected).
type Result struct {
	Graph    *Graph
	TenantID string
	Warnings []string
}

// Build creates the base graph from a snapshot. It adds nodes for every
// collected object and the base edges: MemberOf, OwnerOf, HasEntraRole,
// EligibleForEntraRole, HasIntuneRole and HasAppPermission. Derived edges are
// added later by analysis.
func Build(snap *store.Snapshot, tenantID string) *Result {
	b := &builder{g: New(), res: &Result{TenantID: tenantID}}
	b.res.Graph = b.g
	b.g.AddNode(&Node{ID: TenantID(tenantID), Kinds: []NodeKind{KindTenant}, Name: tenantID})
	b.nodes(snap)
	b.memberships(snap)
	b.owners(snap)
	b.entraRoles(snap)
	b.intuneRoles(snap)
	b.appPermissions(snap)
	sort.Strings(b.res.Warnings)
	return b.res
}

type builder struct {
	g   *Graph
	res *Result
}

func (b *builder) warn(format string, args ...any) {
	b.res.Warnings = append(b.res.Warnings, fmt.Sprintf(format, args...))
}

func (b *builder) edge(e *Edge) {
	if _, err := b.g.AddEdge(e); err != nil {
		b.warn("%v", err)
	}
}

// AgentSources classifies agent identities: principal ID to
// AgentSourceDocumented (an Entra Agent ID marker: the agentUser or
// agentIdentity OData type, or servicePrincipalType ServiceIdentity) or
// AgentSourceDeclared (listed in the user's agents.yaml). A documented
// marker wins over a declaration. Names are never used here.
func AgentSources(snap *store.Snapshot) map[string]string {
	out := map[string]string{}
	for _, u := range snap.Users {
		if u.ODataType == ODataAgentUser {
			out[u.ID] = AgentSourceDocumented
		}
	}
	for _, sp := range snap.ServicePrincipals {
		if sp.ODataType == ODataAgentIdentity || sp.ServicePrincipalType == SPTypeServiceIdentity {
			out[sp.ID] = AgentSourceDocumented
		}
	}
	for _, d := range snap.AgentDeclarations {
		if _, ok := out[d.PrincipalID]; !ok {
			out[d.PrincipalID] = AgentSourceDeclared
		}
	}
	return out
}

func (b *builder) nodes(snap *store.Snapshot) {
	agents := AgentSources(snap)
	for _, u := range snap.Users {
		n := &Node{ID: u.ID, Kinds: []NodeKind{KindUser}, Name: u.UserPrincipalName, Props: NodeProps{
			ObjectID: u.ID, UPN: u.UserPrincipalName, Enabled: u.AccountEnabled, UserType: u.UserType,
		}}
		if agents[u.ID] == AgentSourceDocumented {
			n.Kinds = append(n.Kinds, KindAgentIdentity)
			n.Props.AgentSource = AgentSourceDocumented
		}
		b.g.AddNode(n)
	}
	for _, gr := range snap.Groups {
		b.g.AddNode(&Node{ID: gr.ID, Kinds: []NodeKind{KindGroup}, Name: gr.DisplayName, Props: NodeProps{
			ObjectID: gr.ID, RoleAssignable: gr.IsAssignableToRole, Dynamic: gr.IsDynamic(),
		}})
	}
	for _, sp := range snap.ServicePrincipals {
		kind := KindServicePrincipal
		props := NodeProps{ObjectID: sp.ID, AppID: sp.AppID, Enabled: sp.AccountEnabled, SPType: sp.ServicePrincipalType}
		switch {
		case agents[sp.ID] == AgentSourceDocumented:
			kind = KindAgentIdentity
			props.AgentSource = AgentSourceDocumented
		case sp.ServicePrincipalType == SPTypeManagedIdentity:
			kind = KindManagedIdentity
		}
		b.g.AddNode(&Node{ID: sp.ID, Kinds: []NodeKind{kind}, Name: sp.DisplayName, Props: props})
	}
	for _, a := range snap.Applications {
		b.g.AddNode(&Node{ID: a.ID, Kinds: []NodeKind{KindApplication}, Name: a.DisplayName, Props: NodeProps{ObjectID: a.ID, AppID: a.AppID}})
	}
	for _, d := range snap.AgentDeclarations {
		n := b.g.Node(d.PrincipalID)
		if n == nil {
			b.warn("agents.yaml declares %s, which was not collected", d.PrincipalID)
			continue
		}
		if !n.Is(KindAgentIdentity) {
			n.Kinds = append(n.Kinds, KindAgentIdentity)
			n.Props.AgentSource = AgentSourceDeclared
		}
	}
	for _, rd := range snap.EntraRoleDefinitions {
		b.g.AddNode(&Node{ID: EntraRoleID(rd.ID), Kinds: []NodeKind{KindEntraRole}, Name: rd.DisplayName, Props: NodeProps{TemplateID: rd.TemplateID, BuiltIn: rd.IsBuiltIn}})
	}
	for _, rd := range snap.IntuneRoleDefinitions {
		b.g.AddNode(&Node{ID: IntuneRoleID(rd.ID), Kinds: []NodeKind{KindIntuneRole}, Name: rd.DisplayName, Props: NodeProps{BuiltIn: rd.IsBuiltIn}})
	}
	for _, t := range snap.ScopeTags {
		b.g.AddNode(&Node{ID: ScopeTagID(t.ID), Kinds: []NodeKind{KindScopeTag}, Name: t.DisplayName, Props: NodeProps{BuiltIn: t.IsBuiltIn}})
	}
	for _, p := range snap.MAAPolicies {
		b.g.AddNode(&Node{ID: MAAPolicyID(p.ID), Kinds: []NodeKind{KindMAAPolicy}, Name: p.DisplayName, Props: NodeProps{PolicyType: p.PolicyType}})
		for _, gid := range p.ApproverGroupIDs {
			if !b.g.Label(gid, KindApproverGroup) {
				b.warn("MAA policy %s names approver group %s, which was not collected", p.ID, gid)
			}
		}
	}
}

func (b *builder) memberships(snap *store.Snapshot) {
	direct := map[[2]string]bool{}
	transitive := map[[2]string]bool{}
	for _, m := range snap.GroupMembers {
		if m.Transitive {
			transitive[[2]string{m.GroupID, m.MemberID}] = true
		} else {
			direct[[2]string{m.GroupID, m.MemberID}] = true
		}
	}
	for _, m := range snap.GroupMembers {
		if m.MemberType == memberTypeDevice || m.MemberType == memberTypeOrgContact {
			continue // devices are resolved into device sets, not nodes
		}
		if !m.Transitive && transitive[[2]string{m.GroupID, m.MemberID}] {
			continue // the transitive row carries the edge
		}
		if b.g.Node(m.MemberID) == nil {
			b.warn("group %s has member %s (%s), which was not collected", m.GroupID, m.MemberID, m.MemberType)
			continue
		}
		b.edge(&Edge{Kind: EdgeMemberOf, From: m.MemberID, To: m.GroupID, Props: EdgeProps{Direct: direct[[2]string{m.GroupID, m.MemberID}]}})
	}
}

func (b *builder) owners(snap *store.Snapshot) {
	for _, o := range snap.Owners {
		if b.g.Node(o.OwnerID) == nil {
			b.warn("%s %s has owner %s, which was not collected", o.ObjectKind, o.ObjectID, o.OwnerID)
			continue
		}
		b.edge(&Edge{Kind: EdgeOwnerOf, From: o.OwnerID, To: o.ObjectID})
	}
}

func (b *builder) entraRoles(snap *store.Snapshot) {
	for _, a := range snap.EntraRoleAssignments {
		kind := EdgeHasEntraRole
		if a.Kind == store.AssignmentEligible {
			kind = EdgeEligibleForEntraRole
		}
		if b.g.Node(a.PrincipalID) == nil {
			b.warn("Entra role assignment %s names principal %s, which was not collected", a.ID, a.PrincipalID)
			continue
		}
		b.edge(&Edge{Kind: kind, From: a.PrincipalID, To: EntraRoleID(a.RoleDefinitionID), Props: EdgeProps{
			AssignmentID: a.ID, DirectoryScope: a.DirectoryScopeID, AssignmentType: a.AssignmentType,
		}})
	}
}

func (b *builder) intuneRoles(snap *store.Snapshot) {
	for _, a := range snap.IntuneRoleAssignments {
		scopeType := a.ScopeType
		if scopeType == "" {
			scopeType = intuneScopeTypeResource
		}
		for _, gid := range a.Members {
			if b.g.Node(gid) == nil {
				b.warn("Intune role assignment %s has admin group %s, which was not collected", a.ID, gid)
				continue
			}
			b.edge(&Edge{Kind: EdgeHasIntuneRole, From: gid, To: IntuneRoleID(a.RoleDefinitionID), Props: EdgeProps{
				AssignmentID: a.ID, ScopeType: scopeType, ScopeGroups: a.ResourceScopes, ScopeTags: a.ScopeTagIDs,
			}})
		}
	}
}

func (b *builder) appPermissions(snap *store.Snapshot) {
	for _, a := range snap.AppRoleAssignments {
		if b.g.Node(a.PrincipalID) == nil || b.g.Node(a.ResourceID) == nil {
			b.warn("app role assignment %s joins objects that were not collected", a.ID)
			continue
		}
		perm := a.PermissionName
		if perm == "" {
			perm = "appRole:" + a.AppRoleID // unresolved; kept visible rather than dropped
		}
		b.edge(&Edge{Kind: EdgeHasAppPermission, From: a.PrincipalID, To: a.ResourceID, Props: EdgeProps{AssignmentID: a.ID, Permission: perm}})
	}
}

// IsTenantWide reports whether an Entra role assignment applies to the whole
// directory.
func IsTenantWide(directoryScopeID string) bool {
	return directoryScopeID == "" || directoryScopeID == entraScopeTenantWide
}
