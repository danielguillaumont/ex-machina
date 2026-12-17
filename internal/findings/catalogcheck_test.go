package findings

import (
	"strings"
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/catalog"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

func TestCheckCatalog(t *testing.T) {
	rules := []catalog.IntuneRule{
		{Capability: "wipe", AllOf: []string{"X_Wipe"}},
		{Capability: "retire", AllOf: []string{"X_Retire"}},
		{Capability: "run_platform_script", AllOf: []string{"X_Create", "X_Assign"}},
		{Power: "change_rbac", AllOf: []string{"X_Create"}},
	}
	def := func(builtIn bool, actions ...string) store.IntuneRoleDefinition {
		return store.IntuneRoleDefinition{ID: "d", IsBuiltIn: builtIn, AllowedActions: actions}
	}
	cases := []struct {
		name   string
		defs   []store.IntuneRoleDefinition
		status string
		seen   int
		warn   bool
	}{
		{"no definitions", nil, CatalogCheckSkipped, 0, false},
		{"every string seen", []store.IntuneRoleDefinition{def(true, "X_Wipe", "X_Retire"), def(false, "X_Create", "X_Assign")}, CatalogCheckOK, 4, false},
		{"some seen", []store.IntuneRoleDefinition{def(true, "X_Retire", "Other_Read")}, CatalogCheckPartial, 1, false},
		// Built-in roles exist, but no remote-task string matches: the
		// catalog strings are probably wrong.
		{"built-in, no remote-task string", []store.IntuneRoleDefinition{def(true, "Y_Wipe", "X_Create"), def(false, "X_Assign")}, CatalogCheckFail, 2, true},
		// Only custom roles: a tenant may simply grant no remote tasks.
		{"custom only, no remote-task string", []store.IntuneRoleDefinition{def(false, "X_Create")}, CatalogCheckPartial, 1, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, warn := checkCatalog(tc.defs, rules)
			if c.Status != tc.status || c.Seen() != tc.seen || (warn != "") != tc.warn {
				t.Fatalf("status %s, seen %d, warning %q; want %s, %d, warning %v", c.Status, c.Seen(), warn, tc.status, tc.seen, tc.warn)
			}
			if len(c.Strings) != 4 || c.Strings[0].Action != "X_Assign" {
				t.Errorf("strings %+v: want the 4 catalog strings, sorted", c.Strings)
			}
			if tc.warn && !strings.Contains(warn, "X_Retire, X_Wipe") {
				t.Errorf("warning does not name the remote-task strings: %s", warn)
			}
		})
	}
}

func TestCheckCatalogUses(t *testing.T) {
	rules := []catalog.IntuneRule{
		{Capability: "run_platform_script", AllOf: []string{"X_Create"}},
		{Capability: "run_remediation", AllOf: []string{"X_Create"}},
		{Capability: "run_platform_script", AllOf: []string{"X_Create"}},
	}
	// One definition that lists a string twice counts once.
	c, _ := checkCatalog([]store.IntuneRoleDefinition{{AllowedActions: []string{"X_Create", "X_Create"}}}, rules)
	got := c.Strings[0]
	if strings.Join(got.Uses, ",") != "run_platform_script,run_remediation" || got.Definitions != 1 {
		t.Fatalf("got %+v", got)
	}
}

// The shipped catalog passes the check against its own wipe string, and every
// rule names at least one string to check.
func TestCatalogCheckPassesOwnStrings(t *testing.T) {
	cat, err := catalog.Default()
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range cat.IntuneRules {
		if len(rule.AllOf) == 0 {
			t.Errorf("rule %+v has no action strings", rule)
		}
	}
	c, warn := checkCatalog([]store.IntuneRoleDefinition{{IsBuiltIn: true, AllowedActions: []string{"Microsoft.Intune_RemoteTasks_Wipe"}}}, cat.IntuneRules)
	if c.Status == CatalogCheckFail || warn != "" {
		t.Fatalf("the catalog's own wipe string fails the check: %s", warn)
	}
}
