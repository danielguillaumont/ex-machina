package opengraph

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// The ingest rules BloodHound applies beyond its JSON schemas, from
// docs/research/opengraph.md section 0 (BloodHound v9.10.1).
var (
	edgeKindRe = regexp.MustCompile(`^[A-Za-z0-9_]+$`)
	tagRe      = regexp.MustCompile(`^[Tt][Aa][Gg](?:_|$)`)
)

// maxKinds is the most kinds a node may carry after BloodHound merges in
// metadata.source_kind.
const maxKinds = 3

// Check applies BloodHound's ingest rules to p and Ex Machina's own: EXM_
// kinds, uppercase IDs without colons, ID matching only, no null or nested
// property values, and (when internal is true) edges whose ends are nodes
// of the same payload. It returns every problem found.
func Check(p *Payload, internal bool) error {
	var errs []error
	bad := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	if p.Graph.Nodes == nil || p.Graph.Edges == nil {
		bad("graph needs both nodes and edges, even when empty")
	}
	if p.Metadata != nil && p.Metadata.SourceKind == "" {
		bad("metadata.source_kind is empty")
	}
	ids := map[string]bool{}
	for _, n := range p.Graph.Nodes {
		switch {
		case n.ID == "" || strings.Contains(n.ID, ":"):
			bad("node %q: an ID must be non-empty and have no colon", n.ID)
		case n.ID != strings.ToUpper(n.ID) || !strings.HasPrefix(n.ID, IDPrefix):
			bad("node %q: an ID must be uppercase and start with %s", n.ID, IDPrefix)
		case ids[n.ID]:
			bad("node %q: duplicate ID", n.ID)
		}
		ids[n.ID] = true
		kinds := slices.Clone(n.Kinds)
		if p.Metadata != nil && !slices.Contains(kinds, p.Metadata.SourceKind) {
			kinds = append(kinds, p.Metadata.SourceKind)
		}
		if len(n.Kinds) == 0 || len(kinds) > maxKinds {
			bad("node %s: %d kinds with the source kind; BloodHound accepts 1 to %d", n.ID, len(kinds), maxKinds)
		}
		for _, k := range n.Kinds {
			if !strings.HasPrefix(k, KindPrefix) || tagRe.MatchString(k) {
				bad("node %s: kind %q must start with %s", n.ID, k, KindPrefix)
			}
		}
		if _, ok := n.Properties["objectid"]; ok {
			bad("node %s: objectid is reserved", n.ID)
		}
		checkProps(bad, "node "+n.ID, n.Properties)
	}
	for _, e := range p.Graph.Edges {
		where := fmt.Sprintf("edge %s %s -> %s", e.Kind, e.Start.Value, e.End.Value)
		if !edgeKindRe.MatchString(e.Kind) || tagRe.MatchString(e.Kind) || !strings.HasPrefix(e.Kind, KindPrefix) {
			bad("%s: kind must match %s, start with %s and not with tag", where, edgeKindRe, KindPrefix)
		}
		for _, end := range []Endpoint{e.Start, e.End} {
			if end.MatchBy != "id" || end.Value == "" || end.Value != strings.ToUpper(end.Value) {
				bad("%s: endpoints match by an uppercase ID", where)
			}
		}
		if internal && (!ids[e.Start.Value] || !ids[e.End.Value]) {
			bad("%s: an end is not a node of this payload", where)
		}
		checkProps(bad, where, e.Properties)
	}
	return errors.Join(errs...)
}

func checkProps(bad func(string, ...any), where string, props map[string]any) {
	if props == nil {
		bad("%s: properties must be an object (older BloodHound v8 needs one)", where)
	}
	for k, v := range props {
		if k != strings.ToLower(k) {
			bad("%s: property %q must be lowercase", where, k)
		}
		switch x := v.(type) {
		case string, bool, int, float64:
		case []string:
			if len(x) == 0 {
				bad("%s: property %q is an empty list", where, k)
			}
		default:
			bad("%s: property %q has type %T; only strings, numbers, booleans and string lists are written", where, k, v)
		}
	}
}
