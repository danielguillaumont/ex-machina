package report

import (
	"fmt"
	"sort"

	"github.com/danielguillaumont/ex-machina/internal/findings"
)

// attackGraph is the HTML report's picture of the top doomsday paths: each
// principal on the left, the groups, roles and permissions its best path
// passes through in the middle, and the capability it ends in on the
// right. It is drawn as inline SVG, laid out here, so the page stays free
// of scripts.
type attackGraph struct {
	Width, Height int
	Nodes         []graphNode
	Edges         []graphEdge
	Desc          string
}

type graphNode struct {
	X, Y, W, H int
	Label      string // shortened to fit
	Title      string // full text, shown on hover
	Kind       string // principal | step | sink
	Href       string // principals link to their path card
}

type graphEdge struct {
	D     string // SVG path data
	Title string
}

const (
	graphMaxPrincipals = 8
	graphColW          = 200
	graphNodeW         = 172
	graphNodeH         = 34
	graphRowH          = 48
	graphPad           = 12
	graphLabelMax      = 23
	graphSinkW         = 260
	graphSinkLabelMax  = 36
)

func newAttackGraph(ranks []findings.Rank) *attackGraph {
	if len(ranks) > graphMaxPrincipals {
		ranks = ranks[:graphMaxPrincipals]
	}
	type node struct {
		id, label, kind, href string
		col, order            int
	}
	nodes := map[string]*node{}
	var order []string
	add := func(id, label, kind, href string, col int) {
		n := nodes[id]
		if n == nil {
			n = &node{id: id, label: label, kind: kind, href: href, order: len(order)}
			nodes[id] = n
			order = append(order, id)
		}
		n.col = max(n.col, col)
	}
	type edge struct{ from, to, title string }
	var edges []edge
	seen := map[string]bool{}
	link := func(e edge) {
		if k := e.from + "|" + e.to; !seen[k] {
			seen[k] = true
			edges = append(edges, e)
		}
	}
	sinkDevices := map[string]int{}
	maxCol := 0
	for _, r := range ranks {
		if len(r.Best.Steps) == 0 {
			continue
		}
		maxCol = max(maxCol, len(r.Best.Steps))
	}
	for _, r := range ranks {
		p := r.Best
		if len(p.Steps) == 0 {
			continue
		}
		add(r.PrincipalID, r.Principal, "principal", "#"+anchor(r.PrincipalID), 0)
		prev := r.PrincipalID
		for i, s := range p.Steps {
			add(s.To, s.ToName, "step", "", i+1)
			via := ""
			if s.Via != "" && s.Via != s.ToName {
				via = " (" + s.Via + ")"
			}
			link(edge{from: prev, to: s.To, title: fmt.Sprintf("%s %s %s%s", s.FromName, s.Kind, s.ToName, via)})
			prev = s.To
		}
		sink := "cap:" + p.Capability
		add(sink, p.Capability, "sink", "", maxCol+1)
		sinkDevices[sink] = max(sinkDevices[sink], p.Devices)
		link(edge{from: prev, to: sink, title: fmt.Sprintf("%s: %d devices (%d personal)", p.Capability, p.Devices, p.Personal)})
	}
	if len(order) == 0 {
		return nil
	}
	// Sinks always sit in the last column, shown with the most devices
	// any path into them reaches.
	for id, n := range nodes {
		if n.kind == "sink" {
			n.col = maxCol + 1
			n.label = fmt.Sprintf("%s \u00b7 %d devices", n.label, sinkDevices[id])
		}
	}
	preds := map[string][]string{}
	for _, e := range edges {
		preds[e.to] = append(preds[e.to], e.from)
	}
	cols := map[int][]*node{}
	for _, id := range order {
		n := nodes[id]
		cols[n.col] = append(cols[n.col], n)
	}
	g := &attackGraph{Width: (maxCol+1)*graphColW + graphSinkW + 2*graphPad}
	rows := 0
	for c := 0; c <= maxCol+1; c++ {
		rows = max(rows, len(cols[c]))
	}
	// Each column is placed in the middle, and ordered by the mean row of its nodes'
	// predecessors (one left-to-right pass), which keeps edges short and
	// mostly uncrossed. Principals keep doomsday order.
	row := map[string]float64{}
	pos := map[string]graphNode{}
	for c := 0; c <= maxCol+1; c++ {
		ns := cols[c]
		key := func(n *node) float64 {
			var sum float64
			k := 0
			for _, p := range preds[n.id] {
				if r, ok := row[p]; ok {
					sum += r
					k++
				}
			}
			if k == 0 {
				return float64(n.order)
			}
			return sum / float64(k)
		}
		if c > 0 {
			sort.SliceStable(ns, func(i, j int) bool { return key(ns[i]) < key(ns[j]) })
		}
		top := float64(rows-len(ns)) / 2
		for i, n := range ns {
			r := top + float64(i)
			row[n.id] = r
			gn := graphNode{X: graphPad + c*graphColW, Y: graphPad + int(r*graphRowH), W: graphNodeW, H: graphNodeH,
				Label: shorten(n.label, graphLabelMax), Title: n.label, Kind: n.kind, Href: n.href}
			if n.kind == "sink" {
				gn.W, gn.Label = graphSinkW, shorten(n.label, graphSinkLabelMax)
			}
			pos[n.id] = gn
			g.Nodes = append(g.Nodes, gn)
		}
	}
	g.Height = 2*graphPad + rows*graphRowH - (graphRowH - graphNodeH)
	for _, e := range edges {
		a, b := pos[e.from], pos[e.to]
		x1, y1 := a.X+a.W, a.Y+a.H/2
		x2, y2 := b.X, b.Y+b.H/2
		mid := (x1 + x2) / 2
		g.Edges = append(g.Edges, graphEdge{D: fmt.Sprintf("M%d %d C%d %d %d %d %d %d", x1, y1, mid, y1, mid, y2, x2, y2), Title: e.title})
	}
	principals := 0
	for _, n := range g.Nodes {
		if n.Kind == "principal" {
			principals++
		}
	}
	g.Desc = fmt.Sprintf("The best path of the top %d %s, from the identity on the left through groups, roles and permissions to the device action on the right. The same paths are listed as text in the path cards.",
		principals, plural(principals, "principal", "principals"))
	return g
}

// shorten cuts s to n characters, ending with an ellipsis.
func shorten(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "\u2026"
}
