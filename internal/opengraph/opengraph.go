package opengraph

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/danielguillaumont/ex-machina/internal/catalog"
	"github.com/danielguillaumont/ex-machina/internal/findings"
	"github.com/danielguillaumont/ex-machina/internal/foureyes"
	"github.com/danielguillaumont/ex-machina/internal/model"
	"github.com/danielguillaumont/ex-machina/internal/reach"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

// Input is what an export needs.
type Input struct {
	Snapshot *store.Snapshot
	TenantID string
	Catalog  *catalog.Catalog
	// Analysis, when set, adds the doomsday rank and finding IDs to
	// principal nodes.
	Analysis *findings.Analysis
}

// Result is an export: the graph payload, the AZ links payload, and notes
// about anything left out.
type Result struct {
	Graph    *Payload
	Links    *Payload
	Warnings []string
}

// Export builds both payloads from a snapshot.
func Export(in Input) (*Result, error) {
	m := model.Build(in.Snapshot, in.TenantID)
	res := reach.Analyze(in.Snapshot, in.Catalog, reach.Options{})
	fe := foureyes.Analyze(in.Snapshot, res, in.Catalog)
	x := &exporter{tenant: in.TenantID, nodes: map[string]*Node{}, edges: map[edgeKey]*Edge{}, names: map[string]string{}, fleet: res.Fleet}
	x.policies = append(x.policies, in.Snapshot.MAAPolicies...)
	for _, n := range m.Graph.Nodes() {
		if err := x.modelNode(n); err != nil {
			return nil, err
		}
	}
	for _, e := range m.Graph.Edges() {
		x.edge(KindPrefix+string(e.Kind), x.id(e.From), x.id(e.To), baseEdgeProps(e))
	}
	x.capabilities(res)
	x.escalations(res)
	x.fourEyes(fe)
	if in.Analysis != nil {
		x.summaries(in.Analysis)
	}
	tenant := x.id(model.TenantID(in.TenantID))
	for id := range x.nodes {
		if id != tenant {
			x.edge(EdgeContains, tenant, id, nil)
		}
	}
	out := &Result{Graph: x.payload(), Links: x.links(m.Graph), Warnings: x.warnings}
	sort.Strings(out.Warnings)
	return out, nil
}

type edgeKey struct{ kind, start, end string }

type exporter struct {
	tenant   string
	nodes    map[string]*Node
	edges    map[edgeKey]*Edge
	names    map[string]string // OpenGraph ID -> display name
	fleet    *reach.Fleet
	policies []store.MAAPolicy
	warnings []string
}

// id is the OpenGraph ID of a model node in the exported tenant.
func (x *exporter) id(modelID string) string { return ID(x.tenant, modelID) }

func (x *exporter) warn(format string, args ...any) {
	x.warnings = append(x.warnings, fmt.Sprintf(format, args...))
}

func (x *exporter) node(id string, kinds []string, name string, props map[string]any) {
	if _, ok := x.nodes[id]; ok {
		return
	}
	if name == "" {
		name = id
	}
	p := map[string]any{"name": strings.ToUpper(name), "displayname": name}
	for k, v := range props {
		p[k] = v
	}
	n := &Node{ID: id, Kinds: kinds, Properties: p}
	x.nodes[id] = n
	x.names[id] = name
}

func (x *exporter) modelNode(n *model.Node) error {
	// The source kind is merged into every node at ingest, and BloodHound
	// accepts at most 3 kinds, so a node keeps at most 2 of its own.
	if len(n.Kinds) > 2 {
		return fmt.Errorf("opengraph: node %s has %d kinds; at most 2 fit beside the source kind", n.ID, len(n.Kinds))
	}
	var kinds []string
	for _, k := range n.Kinds {
		kinds = append(kinds, KindPrefix+string(k))
	}
	x.node(x.id(n.ID), kinds, n.Name, nodeProps(n))
	return nil
}

// edge adds an edge, or merges props into the edge with the same kind and
// endpoints: BloodHound keeps one edge per kind between two nodes.
func (x *exporter) edge(kind, start, end string, props map[string]any) {
	if x.nodes[start] == nil || x.nodes[end] == nil {
		x.warn("%s edge from %s to %s left out: an end is not in the graph", kind, start, end)
		return
	}
	k := edgeKey{kind, start, end}
	if e, ok := x.edges[k]; ok {
		mergeProps(e.Properties, props)
		return
	}
	p := map[string]any{}
	mergeProps(p, props)
	x.edges[k] = &Edge{Kind: kind, Start: Endpoint{"id", start}, End: Endpoint{"id", end}, Properties: p}
}

// andKeys are boolean properties that hold only if they hold for every
// merged source; other booleans hold if any source has them.
var andKeys = map[string]bool{"maaprotected": true, "pimrequired": true}

func mergeProps(dst, src map[string]any) {
	for k, v := range src {
		if s, isList := v.([]string); isList {
			// BloodHound rejects null values: an empty list is left out.
			if v = union(nil, s); len(v.([]string)) == 0 {
				continue
			}
		}
		old, ok := dst[k]
		if !ok {
			dst[k] = v
			continue
		}
		switch nv := v.(type) {
		case []string:
			dst[k] = union(old.([]string), nv)
		case bool:
			if andKeys[k] {
				dst[k] = old.(bool) && nv
			} else {
				dst[k] = old.(bool) || nv
			}
		case int:
			dst[k] = max(old.(int), nv)
		default:
			dst[k] = v
		}
	}
}

func union(a, b []string) []string {
	out := slices.Clone(a)
	for _, s := range b {
		if s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// deviceSet returns the ID of the node for a set of devices, adding it the
// first time. Equal sets share one node.
func (x *exporter) deviceSet(s reach.Set) string {
	h := sha256.New()
	s.Each(func(i int) { fmt.Fprintf(h, "%d,", i) })
	id := x.id("deviceset." + hex.EncodeToString(h.Sum(nil))[:16])
	devices, personal := x.fleet.Count(s)
	name := fmt.Sprintf("%d devices", devices)
	all := s.Equal(x.fleet.All())
	if all {
		name = fmt.Sprintf("All %d devices", devices)
	}
	x.node(id, []string{KindDeviceSet}, name, map[string]any{"devices": devices, "personal": personal, "alldevices": all})
	return id
}

func (x *exporter) policyNames(ids []string) []string {
	var out []string
	for _, p := range x.policies {
		if slices.Contains(ids, p.ID) {
			out = append(out, p.DisplayName)
		}
	}
	return out
}

// capabilities adds one Can* edge per holder, capability and device set.
// The holder is what the assignment names: a user, a group or a service
// principal. Intune role assignments apply only to the user members of a
// group (docs/methodology.md section 3).
func (x *exporter) capabilities(res *reach.Result) {
	for _, holder := range res.Grants.Holders() {
		for _, gr := range res.Grants.Held(holder) {
			if gr.Capability == "" || gr.Devices.Len() == 0 {
				continue
			}
			ds := x.deviceSet(gr.Devices)
			devices, personal := x.fleet.Count(gr.Devices)
			policies := x.policyNames(res.ProtectedBy(gr.Capability, gr.Origin))
			props := map[string]any{
				"devices": devices, "personal": personal,
				"via": []string{gr.Origin.Name}, "origins": []string{gr.Origin.Kind},
				"standing": gr.Origin.Standing(), "pimrequired": gr.Origin.Eligible,
				"maaprotected": len(policies) > 0, "maapolicies": policies,
			}
			if gr.Capability.IsScript() {
				props["channels"] = []string{string(gr.Capability)}
			}
			x.edge(KindPrefix+string(gr.Capability.EdgeKind()), x.id(holder), ds, props)
		}
	}
}

func isSelfGrant(id string) bool {
	return id == reach.GrantEntraRoleID || id == reach.GrantAppPermissionID || id == reach.GrantIntuneRoleID
}

// escalations adds the derived CanBecome, CanAddMember and CanGrant edges
// from every Reach path. A new user or a self-assigned grant becomes a
// placeholder node that belongs to the principal that creates it.
func (x *exporter) escalations(res *reach.Result) {
	escalation := []model.EdgeKind{model.EdgeCanBecome, model.EdgeCanAddMember, model.EdgeCanGrant}
	for _, p := range res.Principals {
		for _, c := range model.Capabilities {
			for _, path := range p.Paths[c] {
				creator := ""
				rewrite := func(id string, actor string) string {
					switch {
					case id == reach.NewUserID:
						return x.newUser(creator)
					case isSelfGrant(id):
						return x.selfGrant(id, actor)
					}
					return x.id(id)
				}
				for i, s := range path.Steps {
					if s.From == reach.NewUserID && creator == "" {
						creator = p.ID
						if i > 0 {
							creator = path.Steps[i-1].From
						}
						x.edge(KindPrefix+string(model.EdgeCanBecome), x.id(creator), x.newUser(creator),
							map[string]any{"via": []string{string(catalog.PowerCreateUser)}})
					}
					placeholder := s.From == reach.NewUserID || isSelfGrant(s.To)
					if !slices.Contains(escalation, s.Kind) && !placeholder {
						continue
					}
					x.edge(KindPrefix+string(s.Kind), rewrite(s.From, s.From), rewrite(s.To, s.From), map[string]any{"via": []string{s.Via}})
				}
				if n := len(path.Steps); n > 0 && isSelfGrant(path.Steps[n-1].To) {
					last := path.Steps[n-1]
					policies := x.policyNames(path.ProtectedBy)
					props := map[string]any{
						"devices": path.DeviceCount, "personal": path.Personal, "via": []string{last.Via},
						"maaprotected": len(policies) > 0, "maapolicies": policies,
					}
					if c.IsScript() {
						props["channels"] = []string{string(c)}
					}
					x.edge(KindPrefix+string(c.EdgeKind()), x.selfGrant(last.To, last.From), x.deviceSet(path.Devices), props)
				}
			}
		}
	}
}

func (x *exporter) newUser(creator string) string {
	id := x.id("newuser." + creator)
	x.node(id, []string{KindNewUser}, "New user created by "+x.names[x.id(creator)], map[string]any{"placeholder": true})
	return id
}

func (x *exporter) selfGrant(grant, actor string) string {
	id := x.id(grant + "." + actor)
	what := map[string]string{
		reach.GrantEntraRoleID: "Entra role", reach.GrantAppPermissionID: "app permission", reach.GrantIntuneRoleID: "Intune role",
	}[grant]
	x.node(id, []string{KindSelfGrant}, what+" assigned to itself by "+x.names[x.id(actor)], map[string]any{"placeholder": true})
	return id
}

// fourEyes adds who can approve which MAA policy, who can add approvers,
// and who can reset an approver's credentials.
func (x *exporter) fourEyes(fe *foureyes.Result) {
	for _, g := range fe.Groups {
		for _, a := range g.Approvers {
			for _, p := range g.Policies {
				x.edge(KindPrefix+string(model.EdgeCanApprove), x.id(a.ID), x.id(model.MAAPolicyID(p.ID)),
					map[string]any{"enabled": a.Enabled, "via": []string{g.Name}})
			}
		}
		for _, a := range g.Adders {
			x.edge(KindPrefix+string(model.EdgeCanAddMember), x.id(a.PrincipalID), x.id(g.ID), map[string]any{"via": []string{a.Via()}})
		}
	}
	for _, t := range fe.Takeovers {
		for _, ap := range t.Approvers {
			x.edge(KindPrefix+string(model.EdgeCanResetCredentials), x.id(t.PrincipalID), x.id(ap),
				map[string]any{"via": t.Vias, "methods": t.Methods, "pimrequired": t.Eligible})
		}
	}
}

// summaries adds each principal's doomsday rank and finding IDs.
func (x *exporter) summaries(a *findings.Analysis) {
	for _, r := range a.Doomsday {
		n := x.nodes[x.id(r.PrincipalID)]
		if n == nil {
			continue
		}
		n.Properties["exmscore"] = r.Score
		n.Properties["exmdevices"] = r.Devices
		n.Properties["exmpersonal"] = r.Personal
		n.Properties["exmbrake"] = r.Brake
		if r.SecondKey != "" {
			n.Properties["exmsecondkey"] = r.SecondKey
		}
	}
	for _, f := range a.Findings {
		n := x.nodes[x.id(f.PrincipalID)]
		if f.PrincipalID == "" || n == nil {
			continue
		}
		old, _ := n.Properties["exmfindings"].([]string)
		n.Properties["exmfindings"] = union(old, []string{f.ID})
	}
}

func (x *exporter) payload() *Payload {
	p := &Payload{Metadata: &Metadata{SourceKind: SourceKind}, Graph: Graph{Nodes: []Node{}, Edges: []Edge{}}}
	for _, n := range x.nodes {
		p.Graph.Nodes = append(p.Graph.Nodes, *n)
	}
	sort.Slice(p.Graph.Nodes, func(i, j int) bool { return p.Graph.Nodes[i].ID < p.Graph.Nodes[j].ID })
	for _, e := range x.edges {
		p.Graph.Edges = append(p.Graph.Edges, *e)
	}
	sortEdges(p.Graph.Edges)
	return p
}

func sortEdges(es []Edge) {
	sort.Slice(es, func(i, j int) bool {
		a, b := es[i], es[j]
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.Start.Value != b.Start.Value {
			return a.Start.Value < b.Start.Value
		}
		return a.End.Value < b.End.Value
	})
}

// links joins each directory object's AzureHound node to its EXM node.
// AzureHound uses the object ID for users, groups and service principals,
// and the appId for applications (docs/research/opengraph.md section 6.4).
func (x *exporter) links(g *model.Graph) *Payload {
	p := &Payload{Graph: Graph{Nodes: []Node{}, Edges: []Edge{}}}
	for _, n := range g.Nodes() {
		az := n.Props.ObjectID
		if n.Is(model.KindApplication) {
			az = n.Props.AppID
		}
		if az == "" {
			continue
		}
		p.Graph.Edges = append(p.Graph.Edges, Edge{Kind: EdgeSameAs, Start: Endpoint{"id", strings.ToUpper(az)},
			End: Endpoint{"id", x.id(n.ID)}, Properties: map[string]any{}})
	}
	sortEdges(p.Graph.Edges)
	return p
}

func nodeProps(n *model.Node) map[string]any {
	p := map[string]any{}
	set := func(k, v string) {
		if v != "" {
			p[k] = v
		}
	}
	set("entraid", strings.ToUpper(n.Props.ObjectID))
	set("appid", strings.ToUpper(n.Props.AppID))
	set("userprincipalname", n.Props.UPN)
	set("usertype", n.Props.UserType)
	set("templateid", n.Props.TemplateID)
	set("policytype", n.Props.PolicyType)
	set("agentsource", n.Props.AgentSource)
	set("serviceprincipaltype", n.Props.SPType)
	switch {
	case n.Kind().IsPrincipal():
		p["enabled"] = n.Props.Enabled
	case n.Is(model.KindGroup):
		p["isassignabletorole"] = n.Props.RoleAssignable
		p["dynamic"] = n.Props.Dynamic
	case n.Is(model.KindEntraRole), n.Is(model.KindIntuneRole), n.Is(model.KindScopeTag):
		p["builtin"] = n.Props.BuiltIn
	}
	return p
}

func baseEdgeProps(e *model.Edge) map[string]any {
	p := map[string]any{}
	list := func(k string, vs ...string) {
		var out []string
		for _, v := range vs {
			if v != "" {
				out = append(out, v)
			}
		}
		if len(out) > 0 {
			p[k] = out
		}
	}
	list("assignmentids", e.Props.AssignmentID)
	list("directoryscopes", e.Props.DirectoryScope)
	list("assignmenttypes", e.Props.AssignmentType)
	list("scopetypes", e.Props.ScopeType)
	list("scopegroups", e.Props.ScopeGroups...)
	list("scopetags", e.Props.ScopeTags...)
	list("permissions", e.Props.Permission)
	if e.Kind == model.EdgeMemberOf {
		p["direct"] = e.Props.Direct
	}
	return p
}
