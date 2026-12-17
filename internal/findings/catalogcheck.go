package findings

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/danielguillaumont/ex-machina/internal/catalog"
	"github.com/danielguillaumont/ex-machina/internal/model"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

// Catalog check statuses.
const (
	// CatalogCheckOK: every Intune action string in the catalog appears in
	// at least one of the tenant's role definitions.
	CatalogCheckOK = "ok"
	// CatalogCheckPartial: some catalog strings appear and some do not.
	// Expected in most tenants: a string can be valid and simply unused.
	CatalogCheckPartial = "partial"
	// CatalogCheckFail: the tenant has built-in role definitions, yet none
	// of the catalog's remote-task strings (wipe, retire, delete) appear in
	// any definition. The catalog strings are probably wrong (V-008).
	CatalogCheckFail = "fail"
	// CatalogCheckSkipped: no Intune role definitions were collected, so
	// there is nothing to check against.
	CatalogCheckSkipped = "skipped"
)

// remoteTaskCapabilities are the capabilities whose strings at least one
// built-in Intune role is documented to hold: Help Desk Operator "performs
// remote tasks on users and devices", and School Administrator can retire
// devices (https://learn.microsoft.com/intune/fundamentals/role-based-access-control/overview,
// updated 2026-04-16).
var remoteTaskCapabilities = []model.Capability{model.CapWipe, model.CapRetire, model.CapDelete}

// CatalogCheck compares the Intune action strings in
// catalogs/intune_actions.yaml with the strings the tenant's own role
// definitions use. Microsoft does not publish the strings (V-008), so this
// is how a run on a real tenant checks the catalog it depends on.
type CatalogCheck struct {
	Status string `json:"status"`
	// RoleDefinitions and BuiltIn count the tenant's Intune role
	// definitions, and how many of them are built in.
	RoleDefinitions int `json:"roleDefinitions"`
	BuiltIn         int `json:"builtIn"`
	// Strings lists every action string the catalog uses, sorted, with how
	// many role definitions allow it.
	Strings []CatalogString `json:"strings"`
}

// CatalogString is one catalog action string and where it was seen.
type CatalogString struct {
	Action string `json:"action"`
	// Uses names the capabilities and powers whose rules need it.
	Uses []string `json:"uses"`
	// Definitions counts the role definitions that allow it.
	Definitions int `json:"definitions"`
}

// Seen counts the catalog strings found in at least one definition.
func (c *CatalogCheck) Seen() int {
	n := 0
	for _, s := range c.Strings {
		if s.Definitions > 0 {
			n++
		}
	}
	return n
}

// Unseen returns the catalog strings found in no definition.
func (c *CatalogCheck) Unseen() []string {
	var out []string
	for _, s := range c.Strings {
		if s.Definitions == 0 {
			out = append(out, s.Action)
		}
	}
	return out
}

// checkCatalog runs the catalog check. The second result is a warning to
// show, or "".
func checkCatalog(defs []store.IntuneRoleDefinition, rules []catalog.IntuneRule) (*CatalogCheck, string) {
	uses := map[string][]string{}
	remote := map[string]bool{}
	for _, r := range rules {
		use := string(r.Capability)
		if use == "" {
			use = string(r.Power)
		}
		for _, a := range r.AllOf {
			if !slices.Contains(uses[a], use) {
				uses[a] = append(uses[a], use)
			}
			if slices.Contains(remoteTaskCapabilities, r.Capability) {
				remote[a] = true
			}
		}
	}
	c := &CatalogCheck{RoleDefinitions: len(defs)}
	count := map[string]int{}
	for _, d := range defs {
		if d.IsBuiltIn {
			c.BuiltIn++
		}
		seen := map[string]bool{}
		for _, a := range d.AllowedActions {
			if _, ok := uses[a]; ok && !seen[a] {
				seen[a] = true
				count[a]++
			}
		}
	}
	for a, u := range uses {
		sort.Strings(u)
		c.Strings = append(c.Strings, CatalogString{Action: a, Uses: u, Definitions: count[a]})
	}
	sort.Slice(c.Strings, func(i, j int) bool { return c.Strings[i].Action < c.Strings[j].Action })

	remoteSeen := false
	for a := range remote {
		if count[a] > 0 {
			remoteSeen = true
		}
	}
	switch {
	case len(defs) == 0:
		c.Status = CatalogCheckSkipped
	case c.BuiltIn > 0 && !remoteSeen:
		c.Status = CatalogCheckFail
	case c.Seen() == len(c.Strings):
		c.Status = CatalogCheckOK
	default:
		c.Status = CatalogCheckPartial
	}
	if c.Status != CatalogCheckFail {
		return c, ""
	}
	var rs []string
	for a := range remote {
		rs = append(rs, a)
	}
	sort.Strings(rs)
	return c, fmt.Sprintf("catalog check failed: none of the catalog's wipe, retire or delete action strings (%s) appear in any of this tenant's %d Intune role definitions, %d of them built in. "+
		"Microsoft documents built-in roles that perform remote tasks, so the catalog strings are probably wrong for this tenant (V-008). "+
		"Reach through Intune roles is under-reported; reach through Entra roles and app permissions is not affected. Please report it: docs/verify-list.md V-008",
		strings.Join(rs, ", "), c.RoleDefinitions, c.BuiltIn)
}
