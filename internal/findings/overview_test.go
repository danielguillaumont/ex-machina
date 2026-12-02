package findings

import (
	"reflect"
	"slices"
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/store"
)

const forgedKeyDir = fixturesRoot + "/bluebook-forged-key"

func rank(a *Analysis, principal string) *Rank {
	for i := range a.Doomsday {
		if a.Doomsday[i].Principal == principal {
			return &a.Doomsday[i]
		}
	}
	return nil
}

func TestDoomsday(t *testing.T) {
	a := Analyze(fixtureSnapshot(t, forgedKeyDir), mustCatalog(t), Options{Threshold: 10})
	var got []string
	for _, r := range a.Doomsday {
		got = append(got, r.Principal)
	}
	// Autopatch is excluded from the wipe policy, so its wipe path has no
	// brake and scores highest. Only principals that reach a device appear.
	want := []string{"BlueBook Autopatch", "nathan@forged.bluebook.test", "hal@forged.bluebook.test"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("doomsday = %v, want %v", got, want)
	}
	for i := 1; i < len(a.Doomsday); i++ {
		if a.Doomsday[i-1].Score < a.Doomsday[i].Score {
			t.Errorf("not sorted by score: %v", a.Doomsday)
		}
	}
	// Autopatch also holds Intune Administrator: every capability, and it
	// can add members to MAA-Approvers. Its top path is still the excluded
	// app permission, with no brake.
	ap := a.Doomsday[0]
	if ap.Score != 100 || ap.Devices != 100 || ap.Personal != 10 || ap.Brake != BrakeNone || ap.SecondKey != SecondKeyAdd ||
		ap.Best.Capability != "wipe" || ap.PrincipalKind != "ServicePrincipal" ||
		len(ap.Best.Steps) != 1 || ap.Best.Steps[0].Kind != "HasAppPermission" {
		t.Errorf("Autopatch = %+v", ap)
	}
	if len(ap.Capabilities) != 8 {
		t.Errorf("Autopatch capabilities = %v", ap.Capabilities)
	}
	nathan := rank(a, "nathan@forged.bluebook.test")
	if nathan.SecondKey != SecondKeyForge || len(nathan.Capabilities) != 8 {
		t.Errorf("nathan = %+v", nathan)
	}
	// hal's top path is retire, which no policy covers.
	hal := rank(a, "hal@forged.bluebook.test")
	if hal.Devices != 40 || hal.Best.Capability != "retire" || hal.Brake != BrakeNone || hal.SecondKey != SecondKeyForge ||
		len(hal.Best.Steps) != 2 || hal.Best.Steps[0].FromName != "hal@forged.bluebook.test" {
		t.Errorf("hal = %+v", hal)
	}
}

// TestDoomsdayForgeableBrake: when the top path is protected by a policy
// whose approval the principal can forge, the brake is "forgeable".
func TestDoomsdayForgeableBrake(t *testing.T) {
	snap := fixtureSnapshot(t, forgedKeyDir)
	// Take retire away from hal's Intune role, so wipe (covered by a
	// policy hal can forge) is its only capability.
	for i, d := range snap.IntuneRoleDefinitions {
		snap.IntuneRoleDefinitions[i].AllowedActions = slices.DeleteFunc(slices.Clone(d.AllowedActions),
			func(s string) bool { return s == "Microsoft.Intune_RemoteTasks_Retire" })
	}
	a := Analyze(snap, mustCatalog(t), Options{Threshold: 10})
	hal := rank(a, "hal@forged.bluebook.test")
	if hal == nil || hal.Best.Capability != "wipe" || hal.Brake != BrakeForgeable || len(hal.Best.ProtectedBy) == 0 {
		t.Fatalf("hal = %+v", hal)
	}
	// Without Entra roles nobody can create an approver, and hal cannot
	// add one: the same path has an ordinary MAA brake.
	snap.EntraRoleAssignments = nil
	a = Analyze(snap, mustCatalog(t), Options{Threshold: 10})
	if hal = rank(a, "hal@forged.bluebook.test"); hal == nil || hal.Brake != BrakeMAA || hal.SecondKey != "" {
		t.Errorf("hal without forgery paths = %+v", hal)
	}
}

func TestCoverageMatrix(t *testing.T) {
	a := Analyze(fixtureSnapshot(t, forgedKeyDir), mustCatalog(t), Options{Threshold: 10})
	byCap := map[string]CoverageRow{}
	var order []string
	for _, c := range a.Coverage {
		byCap[c.Capability] = c
		order = append(order, c.Capability)
	}
	if want := []string{"wipe", "retire", "delete", "run_platform_script", "run_remediation", "run_shell_script", "deploy_app", "change_rbac"}; !reflect.DeepEqual(order, want) {
		t.Errorf("rows = %v", order)
	}
	wipe := byCap["wipe"]
	if wipe.Status != CoverageCovered || !reflect.DeepEqual(wipe.Policies, []string{"Wipe needs approval"}) ||
		!reflect.DeepEqual(wipe.Excluded, []string{"BlueBook Autopatch"}) || wipe.Holders != 3 {
		t.Errorf("wipe = %+v", wipe)
	}
	if r := byCap["retire"]; r.Status != CoverageNone || len(r.Policies) != 0 || r.Policies == nil {
		t.Errorf("retire = %+v (policies must be an empty list, not null)", r)
	}
	if r := byCap["run_remediation"]; r.Status != CoverageUnproven || !reflect.DeepEqual(r.UnprovenBy, []string{"Scripts need approval"}) ||
		r.Label != "Remediations" {
		t.Errorf("run_remediation = %+v", r)
	}
	if r := byCap["run_platform_script"]; r.Status != CoverageCovered || len(r.UnprovenBy) != 0 {
		t.Errorf("run_platform_script = %+v", r)
	}
}

func TestCollectionStatus(t *testing.T) {
	snap := fixtureSnapshot(t, forgedKeyDir)
	snap.CollectorRuns = []store.CollectorRun{
		{Name: "users", Status: store.CollectorOK},
		{Name: "scope_tags", Status: store.CollectorFailed, Error: "403"},
		{Name: "auth_methods", Status: store.CollectorSkipped, Error: "denied"},
	}
	a := Analyze(snap, mustCatalog(t), Options{Threshold: 10})
	want := []CollectorStatus{{Name: "auth_methods", Status: "skipped", Error: "denied"}, {Name: "scope_tags", Status: "failed", Error: "403"}}
	if !reflect.DeepEqual(a.Collection, want) {
		t.Errorf("collection = %+v", a.Collection)
	}
}
