// Package model is Ex Machina's typed graph: identities, roles, policies and
// device sets as nodes, and the relationships between them as edges.
//
// Base edges (membership, ownership, role assignments, app permissions) are
// built from a snapshot by Build. Derived edges (CanBecome, CanGrant,
// CanAddMember, the destructive Can* capabilities, ProtectedBy, CanApprove)
// are added by the reach and foureyes packages. See BUILD_PLAN.md §1.7.
package model

import "github.com/danielguillaumont/ex-machina/internal/store"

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
	// EdgeCanResetCredentials: can reset an approver's password or
	// authentication methods (EXM-F-017).
	EdgeCanResetCredentials EdgeKind = "CanResetCredentials" //nolint:gosec // an edge kind name, not a credential
)

// Capability is a destructive power over devices.
type Capability string

// Capabilities, in report order. Scripts are split by channel, because an
// MAA script access policy does not cover every channel (ADR-009). Each
// channel is a separate Graph resource type.
const (
	CapWipe   Capability = "wipe"
	CapRetire Capability = "retire"
	CapDelete Capability = "delete"
	// CapRunPlatformScript deploys Windows PowerShell platform scripts
	// (deviceManagementScripts).
	CapRunPlatformScript Capability = "run_platform_script"
	// CapRunRemediation deploys Remediations or runs one on demand
	// (deviceHealthScripts).
	CapRunRemediation Capability = "run_remediation"
	// CapRunShellScript deploys macOS shell scripts (deviceShellScripts).
	CapRunShellScript Capability = "run_shell_script"
	CapDeployApp      Capability = "deploy_app"
	CapChangeRBAC     Capability = "change_rbac"
)

// Capabilities lists every capability in report order.
var Capabilities = []Capability{CapWipe, CapRetire, CapDelete, CapRunPlatformScript, CapRunRemediation, CapRunShellScript,
	CapDeployApp, CapChangeRBAC}

// ScriptChannels lists the script capabilities.
var ScriptChannels = []Capability{CapRunPlatformScript, CapRunRemediation, CapRunShellScript}

// IsScript reports whether c runs code on devices through a script channel.
func (c Capability) IsScript() bool {
	return c == CapRunPlatformScript || c == CapRunRemediation || c == CapRunShellScript
}

// Label is the capability's name in report text.
func (c Capability) Label() string {
	switch c {
	case CapRunPlatformScript:
		return "Windows platform scripts"
	case CapRunRemediation:
		return "Remediations"
	case CapRunShellScript:
		return "macOS shell scripts"
	case CapDeployApp:
		return "apps"
	case CapChangeRBAC:
		return "Intune RBAC"
	}
	return string(c)
}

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
	case CapRunPlatformScript, CapRunRemediation, CapRunShellScript:
		// One edge kind for every channel (BUILD_PLAN §1.7); the channel
		// is an edge property.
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

// SPKind is the node kind of a service principal: an agent identity, a
// managed identity or a plain service principal.
func SPKind(sp store.ServicePrincipal) NodeKind {
	switch {
	case sp.ODataType == ODataAgentIdentity || sp.ServicePrincipalType == SPTypeServiceIdentity:
		return KindAgentIdentity
	case sp.ServicePrincipalType == SPTypeManagedIdentity:
		return KindManagedIdentity
	}
	return KindServicePrincipal
}
