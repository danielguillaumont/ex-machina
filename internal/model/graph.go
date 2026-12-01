package model

import (
	"fmt"
	"slices"
	"sort"
)

// Node is a vertex. Kinds[0] is the primary kind; further kinds are labels
// (for example a Group that is also an ApproverGroup).
type Node struct {
	ID    string
	Kinds []NodeKind
	Name  string // display name or UPN
	Props NodeProps
}

// Kind returns the primary kind.
func (n *Node) Kind() NodeKind { return n.Kinds[0] }

// Is reports whether the node carries kind k.
func (n *Node) Is(k NodeKind) bool { return slices.Contains(n.Kinds, k) }

// NodeProps are typed node properties. Zero values mean "not set".
type NodeProps struct {
	ObjectID       string // directory object ID, when the node is a directory object
	AppID          string
	UPN            string
	Enabled        bool
	UserType       string
	RoleAssignable bool   // groups: isAssignableToRole
	Dynamic        bool   // groups: rule-based membership
	TemplateID     string // Entra roles
	BuiltIn        bool   // roles, scope tags
	PolicyType     string // MAA policies
	AgentSource    string // agent identities: documented | declared
	SPType         string // servicePrincipalType
}

// Edge is a directed relationship. Several edges of the same kind may join
// the same pair of nodes when they come from different assignments.
type Edge struct {
	Kind  EdgeKind
	From  string
	To    string
	Props EdgeProps
}

// EdgeProps are typed edge properties. Zero values mean "not set".
type EdgeProps struct {
	AssignmentID   string   // role assignment that produced the edge
	DirectoryScope string   // Entra role assignments: "/" is tenant-wide
	AssignmentType string   // Entra: Assigned | Activated
	ScopeType      string   // Intune: resourceScope | allDevices | ...
	ScopeGroups    []string // Intune: scope group IDs
	ScopeTags      []string // Intune: scope tag IDs
	Permission     string   // app permission name, or the grant power
	Direct         bool     // MemberOf: the membership is direct
	Devices        int      // Can*: devices reached
	Personal       int      // Can*: personal devices reached
	Reason         string   // derived edges: why the edge exists
	Heuristic      bool     // derived from heuristics; label it in reports
	Policies       []string // ProtectedBy: MAA policy IDs
}

// key identifies an edge for de-duplication.
func (e *Edge) key() string {
	return fmt.Sprintf("%s\x00%s\x00%s\x00%s\x00%s", e.Kind, e.From, e.To, e.Props.AssignmentID, e.Props.Permission)
}

// Graph is a directed multigraph. It is not safe for concurrent writes.
type Graph struct {
	nodes map[string]*Node
	edges []*Edge
	seen  map[string]*Edge
	out   map[string][]*Edge
	in    map[string][]*Edge
}

// New returns an empty graph.
func New() *Graph {
	return &Graph{
		nodes: map[string]*Node{},
		seen:  map[string]*Edge{},
		out:   map[string][]*Edge{},
		in:    map[string][]*Edge{},
	}
}

// AddNode adds n, or merges its extra kinds into an existing node with the
// same ID and returns the existing node.
func (g *Graph) AddNode(n *Node) *Node {
	if len(n.Kinds) == 0 {
		panic("model: node without a kind") // programming error
	}
	if old, ok := g.nodes[n.ID]; ok {
		for _, k := range n.Kinds {
			if !old.Is(k) {
				old.Kinds = append(old.Kinds, k)
			}
		}
		return old
	}
	g.nodes[n.ID] = n
	return n
}

// Label adds kind k to an existing node. It returns false if the node does
// not exist.
func (g *Graph) Label(id string, k NodeKind) bool {
	n, ok := g.nodes[id]
	if !ok {
		return false
	}
	if !n.Is(k) {
		n.Kinds = append(n.Kinds, k)
	}
	return true
}

// Node returns the node with id, or nil.
func (g *Graph) Node(id string) *Node { return g.nodes[id] }

// AddEdge adds e unless an identical edge (same kind, ends, assignment and
// permission) exists, in which case it returns the existing edge. Both ends
// must already be nodes.
func (g *Graph) AddEdge(e *Edge) (*Edge, error) {
	if g.nodes[e.From] == nil || g.nodes[e.To] == nil {
		return nil, fmt.Errorf("model: edge %s %s -> %s references a missing node", e.Kind, e.From, e.To)
	}
	k := e.key()
	if old, ok := g.seen[k]; ok {
		return old, nil
	}
	g.seen[k] = e
	g.edges = append(g.edges, e)
	g.out[e.From] = append(g.out[e.From], e)
	g.in[e.To] = append(g.in[e.To], e)
	return e, nil
}

// Out returns edges leaving id, optionally filtered by kind, in insertion order.
func (g *Graph) Out(id string, kinds ...EdgeKind) []*Edge { return filter(g.out[id], kinds) }

// In returns edges entering id, optionally filtered by kind.
func (g *Graph) In(id string, kinds ...EdgeKind) []*Edge { return filter(g.in[id], kinds) }

func filter(es []*Edge, kinds []EdgeKind) []*Edge {
	if len(kinds) == 0 {
		return slices.Clone(es)
	}
	var out []*Edge
	for _, e := range es {
		if slices.Contains(kinds, e.Kind) {
			out = append(out, e)
		}
	}
	return out
}

// Nodes returns every node with kind k (any position), sorted by ID. With no
// kind, it returns every node.
func (g *Graph) Nodes(kinds ...NodeKind) []*Node {
	var out []*Node
	for _, n := range g.nodes {
		if len(kinds) == 0 || slices.ContainsFunc(kinds, n.Is) {
			out = append(out, n)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Edges returns every edge, optionally filtered by kind, in insertion order.
func (g *Graph) Edges(kinds ...EdgeKind) []*Edge { return filter(g.edges, kinds) }

// Principals returns every node that can act, sorted by ID.
func (g *Graph) Principals() []*Node {
	var out []*Node
	for _, n := range g.Nodes() {
		if n.Kind().IsPrincipal() {
			out = append(out, n)
		}
	}
	return out
}
