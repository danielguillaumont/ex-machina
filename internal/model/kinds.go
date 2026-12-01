// Package model is Ex Machina's typed graph: identities, roles, policies and
// device sets as nodes, and the relationships between them as edges.
//
// Base edges (membership, ownership, role assignments, app permissions) are
// built from a snapshot by Build. Derived edges (CanBecome, CanGrant,
// CanAddMember, the destructive Can* capabilities, ProtectedBy, CanApprove)
// are added by the reach and foureyes packages. See BUILD_PLAN.md §1.7.
package model

// NodeKind is the kind of a node.
type NodeKind string

// Node kinds (BUILD_PLAN.md §1.7).
const (
	KindUser             NodeKind = "User"
	KindGroup            NodeKind = "Group"
	KindServicePrincipal NodeKind = "ServicePrincipal"
	KindApplication      NodeKind = "Application"
	KindManagedIdentity  NodeKind = "ManagedIdentity"
	KindAgentIdentity    NodeKind = "AgentIdentity" // experimental
	KindEntraRole        NodeKind = "EntraRole"
	KindIntuneRole       NodeKind = "IntuneRole"
	KindScopeTag         NodeKind = "ScopeTag"
	KindDeviceSet        NodeKind = "DeviceSet"
	KindMAAPolicy        NodeKind = "MAAPolicy"
	KindApproverGroup    NodeKind = "ApproverGroup"
	KindTenant           NodeKind = "Tenant"
)

// IsPrincipal reports whether nodes of this kind can act (sign in or hold a
// token). Findings are raised for principals; groups and roles appear in
// paths.
func (k NodeKind) IsPrincipal() bool {
	switch k {
	case KindUser, KindServicePrincipal, KindManagedIdentity, KindAgentIdentity:
		return true
	}
	return false
}

// EdgeKind is the kind of an edge.
type EdgeKind string

// Edge kinds (BUILD_PLAN.md §1.7).
const (
	// Base edges, built from the snapshot.
	EdgeMemberOf             EdgeKind = "MemberOf"
	EdgeOwnerOf              EdgeKind = "OwnerOf"
	EdgeHasEntraRole         EdgeKind = "HasEntraRole"
	EdgeEligibleForEntraRole EdgeKind = "EligibleForEntraRole"
	EdgeHasIntuneRole        EdgeKind = "HasIntuneRole"
	EdgeHasAppPermission     EdgeKind = "HasAppPermission"

	// Derived edges, added by analysis.
	EdgeCanBecome     EdgeKind = "CanBecome"
	EdgeCanGrant      EdgeKind = "CanGrant"
	EdgeCanAddMember  EdgeKind = "CanAddMember"
	EdgeCanWipe       EdgeKind = "CanWipe"
	EdgeCanRetire     EdgeKind = "CanRetire"
	EdgeCanDelete     EdgeKind = "CanDelete"
	EdgeCanRunScript  EdgeKind = "CanRunScript"
	EdgeCanDeployApp  EdgeKind = "CanDeployApp"
	EdgeCanChangeRBAC EdgeKind = "CanChangeRBAC"
	EdgeProtectedBy   EdgeKind = "ProtectedBy"
	EdgeCanApprove    EdgeKind = "CanApprove"
)

// Capability is a destructive power over devices.
type Capability string

// Capabilities, in report order.
const (
	CapWipe       Capability = "wipe"
	CapRetire     Capability = "retire"
	CapDelete     Capability = "delete"
	CapRunScript  Capability = "run_script"
	CapDeployApp  Capability = "deploy_app"
	CapChangeRBAC Capability = "change_rbac"
)

// Capabilities lists every capability in report order.
var Capabilities = []Capability{CapWipe, CapRetire, CapDelete, CapRunScript, CapDeployApp, CapChangeRBAC}

// DeviceDestroying reports whether the capability erases or removes devices
// (the scope of EXM-R-001).
func (c Capability) DeviceDestroying() bool {
	return c == CapWipe || c == CapRetire || c == CapDelete
}

// EdgeKind returns the Can* edge kind for a capability.
func (c Capability) EdgeKind() EdgeKind {
	switch c {
	case CapWipe:
		return EdgeCanWipe
	case CapRetire:
		return EdgeCanRetire
	case CapDelete:
		return EdgeCanDelete
	case CapRunScript:
		return EdgeCanRunScript
	case CapDeployApp:
		return EdgeCanDeployApp
	case CapChangeRBAC:
		return EdgeCanChangeRBAC
	}
	return ""
}

// Valid reports whether c is a known capability.
func (c Capability) Valid() bool { return c.EdgeKind() != "" }
