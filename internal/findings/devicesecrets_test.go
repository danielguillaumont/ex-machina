package findings

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/store"
)

func TestDeviceSecrets(t *testing.T) {
	snap := fixtureSnapshot(t, filepath.Join(fixturesRoot, "bluebook-small"))
	got := derive(t, snap, 10)
	for who, sev := range map[string]string{
		"kyoko@bluebook.test":      "high",   // standing Intune Administrator
		"mia@bluebook.test":        "high",   // custom role with the LAPS action
		"ava@bluebook.test":        "medium", // LAPS only after PIM activation
		"omar@bluebook.test":       "medium",
		"audrey@bluebook.test":     "medium", // Global Reader: BitLocker keys only
		"BlueBook Recovery Portal": "medium",
	} {
		f := find(got, ReachDeviceSecrets, who, "")
		if f == nil || f.Severity != sev || f.Devices == nil || *f.Devices != 250 {
			t.Errorf("%s: %+v, want severity %s on 250 devices", who, f, sev)
		}
	}
	for _, who := range []string{"nathan@bluebook.test", "BlueBook Inventory", "staff001@bluebook.test"} {
		if f := find(got, ReachDeviceSecrets, who, ""); f != nil {
			t.Errorf("%s reported: %+v", who, f)
		}
	}

	id := func(upn string) string {
		for _, u := range snap.Users {
			if u.UserPrincipalName == upn {
				return u.ID
			}
		}
		t.Fatalf("no user %s", upn)
		return ""
	}

	// The custom role loses the password action: mia can read only
	// metadata, which is not a finding.
	mia := snapCopy(snap)
	mia.EntraRolePermissions = slices.DeleteFunc(mia.EntraRolePermissions, func(p store.EntraRolePermission) bool {
		return p.Action == "microsoft.directory/deviceLocalCredentials/password/read"
	})
	if f := find(derive(t, mia, 10), ReachDeviceSecrets, "mia@bluebook.test", ""); f != nil {
		t.Errorf("metadata-only custom role reported: %+v", f)
	}

	// A role held through a group reaches its members; a disabled member
	// is left out.
	grouped := snapCopy(snap)
	var auditors string
	for _, g := range grouped.Groups {
		if g.DisplayName == "Auditors" {
			auditors = g.ID
		}
	}
	for i, a := range grouped.EntraRoleAssignments {
		if a.PrincipalID == id("audrey@bluebook.test") {
			grouped.EntraRoleAssignments[i].PrincipalID = auditors
		}
	}
	if f := find(derive(t, grouped, 10), ReachDeviceSecrets, "audrey@bluebook.test", ""); f == nil {
		t.Error("role held through a group not found")
	}
	for i := range grouped.Users {
		if grouped.Users[i].ID == id("audrey@bluebook.test") {
			grouped.Users[i].AccountEnabled = false
		}
	}
	if f := find(derive(t, grouped, 10), ReachDeviceSecrets, "audrey@bluebook.test", ""); f != nil {
		t.Errorf("disabled user reported: %+v", f)
	}

	// An assignment active only through PIM activation is not standing.
	activated := snapCopy(snap)
	for i, a := range activated.EntraRoleAssignments {
		if a.PrincipalID == id("mia@bluebook.test") {
			activated.EntraRoleAssignments[i].AssignmentType = "Activated"
		}
	}
	if f := find(derive(t, activated, 10), ReachDeviceSecrets, "mia@bluebook.test", ""); f == nil || f.Severity != "medium" {
		t.Errorf("activated assignment: %+v, want medium", f)
	}
}

// snapCopy copies the slices TestDeviceSecrets changes.
func snapCopy(s *store.Snapshot) *store.Snapshot {
	c := *s
	c.Users = slices.Clone(s.Users)
	c.EntraRoleAssignments = slices.Clone(s.EntraRoleAssignments)
	c.EntraRolePermissions = slices.Clone(s.EntraRolePermissions)
	return &c
}
