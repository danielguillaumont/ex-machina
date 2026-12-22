package detect

import (
	"slices"
	"sort"

	"github.com/danielguillaumont/ex-machina/internal/catalog"
	"github.com/danielguillaumont/ex-machina/internal/model"
	"github.com/danielguillaumont/ex-machina/internal/reach"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

// Tripwire is one object that paths to destroying devices pass through: a
// group someone joins, a role someone is given, an app someone takes over.
// An alert on that object catches every identity whose path crosses it,
// before any device is touched (ADR-034).
type Tripwire struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Kind is group, entra_role, intune_role, app or user.
	Kind string `json:"kind"`
	// Identities counts the principals with a path to wipe, retire or
	// delete devices that passes through this object.
	Identities int `json:"identities"`
	// Devices is the most devices any one of those paths reaches.
	Devices int `json:"devices"`
	// Rules are the detection rules (EXM-D-*) that alert on this object.
	// Empty when Ex Machina has no verified log signal for it.
	Rules []string `json:"rules"`
	// Examples names up to three of the identities, most devices first.
	Examples []string `json:"examples"`
}

// Tripwire kinds.
const (
	TripGroup      = "group"
	TripEntraRole  = "entra_role"
	TripIntuneRole = "intune_role"
	TripApp        = "app"
	TripUser       = "user"
)

// Tripwires ranks the objects on paths to destroying devices by how many
// identities they would catch, then by devices at stake. It reads the
// same Reach result as the rules, so each tripwire names the rule that
// watches it.
func Tripwires(snap *store.Snapshot, cat *catalog.Catalog, opts Options) []Tripwire {
	res := reach.Analyze(snap, cat, reach.Options{})
	objs := objects(snap)
	rules, _ := Rules(snap, cat, opts)
	watchers := map[string][]string{}
	for _, r := range rules {
		for _, id := range r.Targets {
			watchers[id] = append(watchers[id], r.ID)
		}
	}
	type hit struct {
		name    string
		devices int
	}
	crossed := map[string]map[string]hit{} // object -> principal -> best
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
					// An app permission step ends at the resource app
					// (Microsoft Graph), which is not something to watch.
					if _, ok := objs[s.To]; !ok || s.To == p.ID || s.Kind == model.EdgeHasAppPermission {
						continue
					}
					m := crossed[s.To]
					if m == nil {
						m = map[string]hit{}
						crossed[s.To] = m
					}
					if h, ok := m[p.ID]; !ok || path.DeviceCount > h.devices {
						m[p.ID] = hit{p.Name, path.DeviceCount}
					}
				}
			}
		}
	}
	out := make([]Tripwire, 0, len(crossed))
	for node, m := range crossed {
		o := objs[node]
		var watched []string
		for _, id := range o.ids {
			watched = append(watched, watchers[id]...)
		}
		t := Tripwire{ID: o.ids[0], Name: o.name, Kind: o.kind, Identities: len(m), Rules: uniq(watched)}
		hits := make([]hit, 0, len(m))
		for _, h := range m {
			hits = append(hits, h)
			t.Devices = max(t.Devices, h.devices)
		}
		sort.Slice(hits, func(i, j int) bool {
			if hits[i].devices != hits[j].devices {
				return hits[i].devices > hits[j].devices
			}
			return hits[i].name < hits[j].name
		})
		for _, h := range hits[:min(3, len(hits))] {
			t.Examples = append(t.Examples, h.name)
		}
		if t.Rules == nil {
			t.Rules = []string{}
		}
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Identities != b.Identities {
			return a.Identities > b.Identities
		}
		if a.Devices != b.Devices {
			return a.Devices > b.Devices
		}
		return a.Name+a.ID < b.Name+b.ID
	})
	return out
}

// object is something a tripwire can sit on, by graph node ID.
type object struct {
	kind, name string
	// ids are the object IDs audit logs use for it: the directory object
	// ID, or a role's definition and template IDs.
	ids []string
}

// objects lists every object a tripwire can sit on, by graph node ID.
func objects(snap *store.Snapshot) map[string]object {
	out := map[string]object{}
	for _, g := range snap.Groups {
		out[g.ID] = object{TripGroup, g.DisplayName, []string{g.ID}}
	}
	for _, u := range snap.Users {
		out[u.ID] = object{TripUser, u.UserPrincipalName, []string{u.ID}}
	}
	for _, sp := range snap.ServicePrincipals {
		out[sp.ID] = object{TripApp, sp.DisplayName, []string{sp.ID}}
	}
	for _, r := range snap.EntraRoleDefinitions {
		ids := uniq([]string{r.ID, r.TemplateID})
		if ids[0] == "" {
			ids = ids[1:]
		}
		o := object{TripEntraRole, r.DisplayName, ids}
		for _, id := range ids {
			out[model.EntraRoleID(id)] = o
		}
	}
	for _, r := range snap.IntuneRoleDefinitions {
		out[model.IntuneRoleID(r.ID)] = object{TripIntuneRole, r.DisplayName, []string{r.ID}}
	}
	return out
}

func uniq(xs []string) []string {
	sorted := slices.Clone(xs)
	sort.Strings(sorted)
	return slices.Compact(sorted)
}
