package brakes

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/bluebook"
	"github.com/danielguillaumont/ex-machina/internal/catalog"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

func fixture(t *testing.T, name string) *store.Snapshot {
	t.Helper()
	tn, err := bluebook.Load(filepath.Join("..", "..", "fixtures", name))
	if err != nil {
		t.Fatal(err)
	}
	return tn.Snapshot()
}

func mustCatalog(t *testing.T) *catalog.Catalog {
	t.Helper()
	c, err := catalog.Default()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func names(ts []Target) string {
	var out []string
	for _, t := range ts {
		out = append(out, t.Name)
	}
	return strings.Join(out, ",")
}

func userID(t *testing.T, snap *store.Snapshot, upn string) string {
	t.Helper()
	for _, u := range snap.Users {
		if u.UserPrincipalName == upn {
			return u.ID
		}
	}
	t.Fatalf("no user %s", upn)
	return ""
}

// Worked out by hand for bluebook-forged-key: hal wipes 40 devices through
// Ops-Wipe and the custom Intune role; BlueBook Autopatch holds Intune
// Administrator (100 devices); nathan, the break-glass account, can take
// Autopatch over, so it keeps that reach.
func TestBuildForgedKey(t *testing.T) {
	snap := fixture(t, "bluebook-forged-key")
	p, err := Build(snap, mustCatalog(t), []string{"NATHAN@forged.bluebook.test"})
	if err != nil {
		t.Fatal(err)
	}
	if got := names(p.Users); got != "hal@forged.bluebook.test" {
		t.Errorf("users = %s", got)
	}
	if got := names(p.Apps); got != "BlueBook Autopatch" {
		t.Errorf("apps = %s", got)
	}
	if len(p.Uncovered) != 0 || len(p.BreakGlass) != 1 || p.BreakGlass[0].Name != "nathan@forged.bluebook.test" || p.BreakGlass[0].Devices != 100 {
		t.Errorf("break glass %+v, uncovered %+v", p.BreakGlass, p.Uncovered)
	}
	if len(p.Policies) != 2 {
		t.Fatalf("%d policies", len(p.Policies))
	}
	users, apps := p.Policies[0], p.Policies[1]
	if users.DisplayName != UsersPolicyName || users.State != ReportOnly ||
		strings.Join(users.Conditions.Users.IncludeUsers, ",") != userID(t, snap, "hal@forged.bluebook.test") ||
		strings.Join(users.Conditions.Users.ExcludeUsers, ",") != userID(t, snap, "nathan@forged.bluebook.test") ||
		users.Conditions.ClientApplications != nil {
		t.Errorf("users policy %+v", users)
	}
	if apps.DisplayName != AppsPolicyName || apps.State != ReportOnly || apps.Conditions.Users != nil ||
		len(apps.Conditions.ClientApplications.IncludeServicePrincipals) != 1 {
		t.Errorf("apps policy %+v", apps)
	}
	// The JSON is the shape Graph v1.0 takes on create.
	b, err := json.Marshal(users)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"state":"enabledForReportingButNotEnforced"`, `"clientAppTypes":["all"]`,
		`"applications":{"includeApplications":["All"]}`, `"grantControls":{"operator":"OR","builtInControls":["block"]}`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("policy JSON has no %s:\n%s", want, b)
		}
	}
}

func TestBuildAgentsAndOrder(t *testing.T) {
	p, err := Build(fixture(t, "bluebook-agents"), mustCatalog(t), []string{"ana@agents.bluebook.test"})
	if err != nil {
		t.Fatal(err)
	}
	if got := names(p.Apps); got != "BlueBook Copilot Connector,BlueBook MCP Automation" {
		t.Errorf("apps = %s", got)
	}
	if got := names(p.Uncovered); got != "BlueBook Fleet Agent,BlueBook Patch Agent" {
		t.Errorf("uncovered = %s", got)
	}
	for _, u := range p.Uncovered {
		if u.Why == "" {
			t.Errorf("%s has no reason", u.Name)
		}
	}
	// Most devices first, then standing access, then name.
	p, err = Build(fixture(t, "bluebook-small"), mustCatalog(t), []string{"nathan@bluebook.test"})
	if err != nil {
		t.Fatal(err)
	}
	if got := names(p.Users); got != "kyoko@bluebook.test,ava@bluebook.test,caleb@bluebook.test,jay@bluebook.test,lena@bluebook.test,sam@bluebook.test" {
		t.Errorf("users = %s", got)
	}
}

func TestBuildBreakGlass(t *testing.T) {
	snap := fixture(t, "bluebook-forged-key")
	cat := mustCatalog(t)
	if _, err := Build(snap, cat, nil); !errors.Is(err, ErrNoBreakGlass) {
		t.Errorf("no break-glass: err = %v", err)
	}
	if _, err := Build(snap, cat, []string{"nobody@forged.bluebook.test"}); err == nil || !strings.Contains(err.Error(), "nobody@") {
		t.Errorf("unknown break-glass: err = %v", err)
	}
	// By object ID, named twice: listed once.
	id := userID(t, snap, "hal@forged.bluebook.test")
	p, err := Build(snap, cat, []string{id, "hal@forged.bluebook.test"})
	if err != nil {
		t.Fatal(err)
	}
	// hal is now the exception, and nathan, who can take over Autopatch, is braked.
	if len(p.BreakGlass) != 1 || p.BreakGlass[0].Devices != 40 || names(p.Users) != "nathan@forged.bluebook.test" || len(p.Policies) != 2 {
		t.Errorf("plan %+v", p)
	}
}
