package opengraph

import (
	"strings"

	"github.com/danielguillaumont/ex-machina/internal/model"
)

// Names used in the payloads.
const (
	// SourceKind is metadata.source_kind of the graph payload.
	SourceKind = "ExMachina"
	// KindPrefix starts every node and edge kind.
	KindPrefix = "EXM_"
	// IDPrefix starts every node ID, so EXM nodes never merge with
	// AzureHound nodes that use the same object ID.
	IDPrefix = "EXM."

	KindDeviceSet = KindPrefix + string(model.KindDeviceSet)
	// KindNewUser stands for a user account a service principal creates and
	// a human signs in with. One per creating principal.
	KindNewUser = KindPrefix + "NewUser"
	// KindSelfGrant stands for a role or permission a principal assigns to
	// itself. One per principal and grant type.
	KindSelfGrant = KindPrefix + "SelfGrant"

	EdgeContains = KindPrefix + "Contains"
	EdgeSameAs   = KindPrefix + "SameAs"
)

// Payload is one OpenGraph file.
type Payload struct {
	Metadata *Metadata `json:"metadata,omitempty"`
	Graph    Graph     `json:"graph"`
}

// Metadata is the payload metadata. BloodHound accepts only source_kind.
type Metadata struct {
	SourceKind string `json:"source_kind"`
}

// Graph holds the nodes and edges. Both are always present.
type Graph struct {
	Nodes []Node `json:"nodes"`
	Edges []Edge `json:"edges"`
}

// Node is an OpenGraph node. Properties are strings, numbers, booleans or
// arrays of one of those; never null.
type Node struct {
	ID         string         `json:"id"`
	Kinds      []string       `json:"kinds"`
	Properties map[string]any `json:"properties"`
}

// Edge is an OpenGraph edge. Endpoints always match by ID.
type Edge struct {
	Kind       string         `json:"kind"`
	Start      Endpoint       `json:"start"`
	End        Endpoint       `json:"end"`
	Properties map[string]any `json:"properties"`
}

// Endpoint names an edge end by node ID.
type Endpoint struct {
	MatchBy string `json:"match_by"`
	Value   string `json:"value"`
}

// ID returns the OpenGraph node ID for a model node ID in a tenant. IDs are
// uppercase so they match the same way whether or not BloodHound uppercases
// object IDs.
//
// Directory objects keep their globally unique object ID (EXM.<ID>), and so
// does the tenant node. Every other node is scoped by tenant
// (EXM.<TENANT>.<ID>): role definition IDs, built-in Intune roles and scope
// tag "0" repeat across tenants, and one BloodHound may hold several
// tenants (V-027).
func ID(tenantID, modelID string) string {
	if !strings.Contains(modelID, ".") || strings.HasPrefix(modelID, "tenant.") {
		return IDPrefix + strings.ToUpper(modelID)
	}
	if tenantID == "" {
		tenantID = "notenant"
	}
	return IDPrefix + strings.ToUpper(tenantID) + "." + strings.ToUpper(modelID)
}
