package findings

import (
	"path/filepath"
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/model"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

func adminMFA(fs []Finding) map[string]Finding {
	out := map[string]Finding{}
	for _, f := range fs {
		if f.ID == ReachAdminMFA {
			out[f.Principal] = f
		}
	}
	return out
}

func TestAdminMFA(t *testing.T) {
	const hal, nathan = "hal@forged.bluebook.test", "nathan@forged.bluebook.test"
	dir := filepath.Join(fixturesRoot, "bluebook-forged-key")

	got := adminMFA(derive(t, fixtureSnapshot(t, dir), 10))
	if len(got) != 2 || got[hal].Severity != "critical" || got[nathan].Severity != "critical" {
		t.Fatalf("threshold 10%%: got %+v, want hal and nathan, both critical", got)
	}

	// Above every EXM-R-001, severity falls back to the catalog's high.
	got = adminMFA(derive(t, fixtureSnapshot(t, dir), 100.1))
	if got[hal].Severity != "high" || got[nathan].Severity != "high" {
		t.Errorf("no EXM-R-001: got %+v, want both high", got)
	}

	// A policy that requires MFA on every app for hal clears hal only.
	snap := fixtureSnapshot(t, dir)
	halID := ""
	for _, u := range snap.Users {
		if u.UserPrincipalName == hal {
			halID = u.ID
		}
	}
	snap.ConditionalAccess = append(snap.ConditionalAccess, store.ConditionalAccessPolicy{ID: "x", DisplayName: "hal MFA",
		State: "enabled", IncludeUsers: []string{halID}, IncludeApplications: []string{"All"}, ClientAppTypes: []string{"all"},
		Operator: "OR", BuiltInControls: []string{"mfa"}})
	got = adminMFA(derive(t, snap, 10))
	if _, ok := got[hal]; ok || len(got) != 1 {
		t.Errorf("hal covered: got %+v, want nathan only", got)
	}

	// Without Conditional Access there is nothing to judge.
	snap = fixtureSnapshot(t, dir)
	snap.ConditionalAccess = nil
	if got := adminMFA(derive(t, snap, 10)); len(got) != 0 {
		t.Errorf("no Conditional Access: got %+v", got)
	}
}

func TestActions(t *testing.T) {
	cases := []struct {
		caps []model.Capability
		want string
	}{
		{[]model.Capability{model.CapWipe}, "wipe"},
		{[]model.Capability{model.CapWipe, model.CapRetire}, "wipe or retire"},
		{[]model.Capability{model.CapRunRemediation}, "run scripts on"},
		{[]model.Capability{model.CapWipe, model.CapDelete, model.CapRunPlatformScript, model.CapRunRemediation}, "wipe, delete or run scripts on"},
	}
	for _, c := range cases {
		if got := actions(c.caps); got != c.want {
			t.Errorf("actions(%v) = %q, want %q", c.caps, got, c.want)
		}
	}
}
