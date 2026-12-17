package findings

import (
	"path/filepath"
	"testing"
)

func TestDormant(t *testing.T) {
	snap := fixtureSnapshot(t, filepath.Join(fixturesRoot, "bluebook-small"))
	if f := find(derive(t, snap, 10), ReachDormant, "jay@bluebook.test", ""); f == nil || f.Severity != "medium" {
		t.Fatalf("jay: %+v", f)
	}

	// One day short of the window: not dormant.
	for i := range snap.SignIns {
		if snap.SignIns[i].DaysIdle >= DormantDays {
			snap.SignIns[i].DaysIdle = DormantDays - 1
		}
	}
	if f := find(derive(t, snap, 10), ReachDormant, "jay@bluebook.test", ""); f != nil {
		t.Errorf("89 days idle reported: %+v", f)
	}

	// A disabled account cannot sign in and is left to other findings.
	snap = fixtureSnapshot(t, filepath.Join(fixturesRoot, "bluebook-small"))
	for i := range snap.Users {
		if snap.Users[i].UserPrincipalName == "jay@bluebook.test" {
			snap.Users[i].AccountEnabled = false
		}
	}
	if f := find(derive(t, snap, 10), ReachDormant, "jay@bluebook.test", ""); f != nil {
		t.Errorf("disabled account reported: %+v", f)
	}

	// No sign-in data collected: no finding.
	snap.SignIns = nil
	if f := find(derive(t, snap, 10), ReachDormant, "lena@bluebook.test", ""); f != nil {
		t.Errorf("no sign-in data, still found: %+v", f)
	}
}
