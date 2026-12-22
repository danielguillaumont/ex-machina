package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

func sampleSnapshot() *Snapshot {
	return &Snapshot{
		Users: []User{
			{ID: "u2", UserPrincipalName: "kyoko@bluebook.test", DisplayName: "Kyoko", AccountEnabled: true, UserType: "Member"},
			{ID: "u1", UserPrincipalName: "nathan@bluebook.test", DisplayName: "Nathan Bateman", AccountEnabled: true, UserType: "Member", OnPremisesSyncEnabled: true},
		},
		Groups: []Group{
			{ID: "g1", DisplayName: "Helpdesk-L2", SecurityEnabled: true, GroupTypes: nil},
			{ID: "g2", DisplayName: "Devices-EU", SecurityEnabled: true, GroupTypes: []string{"DynamicMembership"}, MembershipRule: `(device.displayName -startsWith "EU")`},
		},
		GroupMembers: []GroupMember{
			{GroupID: "g1", MemberID: "u2", Transitive: true, MemberType: "user"},
			{GroupID: "g1", MemberID: "u2", Transitive: false, MemberType: "user"},
		},
		IntuneRoleAssignments: []IntuneRoleAssignment{
			{ID: "ra1", RoleDefinitionID: "rd1", Members: []string{"g1"}, ResourceScopes: []string{"g2"}, ScopeType: "resourceScope", ScopeTagIDs: []string{"0", "1"}},
		},
		ManagedDevices: []ManagedDevice{
			{ID: "d1", DeviceName: "BB-0001", OwnerType: "personal", ScopeTagIDs: []string{}},
		},
		CollectorRuns: []CollectorRun{{Name: "users", Status: CollectorOK, APIVersion: "v1.0", Items: 2}},
		TokenAudits:   []TokenAudit{{Principal: "exm-reader", AppOnly: true, Permissions: []string{"Directory.Read.All"}}},
	}
}

func tempPath(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "tenant"+Extension)
}

func TestRoundTrip(t *testing.T) {
	ctx := context.Background()
	path := tempPath(t)
	s, err := Create(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	want := sampleSnapshot()
	if err := s.WriteSnapshot(ctx, want); err != nil {
		t.Fatal(err)
	}
	sealed, err := s.Seal(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	s, err = Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	got, err := s.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got.Hash() != want.Hash() {
		t.Fatalf("hash after round trip differs")
	}
	if meta, _ := s.Meta(ctx, MetaContentHash); meta != sealed || sealed != want.Hash() {
		t.Errorf("sealed hash %q, meta %q, want %q", sealed, meta, want.Hash())
	}
	// Spot-check typed fields survive.
	var dyn Group
	for _, g := range got.Groups {
		if g.ID == "g2" {
			dyn = g
		}
	}
	if !dyn.IsDynamic() || dyn.MembershipRule == "" {
		t.Errorf("group fields lost: %+v", dyn)
	}
	ra := got.IntuneRoleAssignments[0]
	if !reflect.DeepEqual(ra.ScopeTagIDs, []string{"0", "1"}) || ra.ScopeMembers != nil {
		t.Errorf("slice fields lost: %+v", ra)
	}
	if len(got.GroupMembers) != 2 {
		t.Errorf("direct and transitive rows should both be kept: %+v", got.GroupMembers)
	}
}

func TestHashIgnoresOrderAndNilVsEmpty(t *testing.T) {
	a := sampleSnapshot()
	b := sampleSnapshot()
	b.Users[0], b.Users[1] = b.Users[1], b.Users[0]
	b.ManagedDevices[0].ScopeTagIDs = nil
	if a.Hash() != b.Hash() {
		t.Error("hash depends on row order or nil vs empty slices")
	}
}

func TestHashDetectsChanges(t *testing.T) {
	base := sampleSnapshot().Hash()
	mutations := map[string]func(*Snapshot){
		"bool":        func(s *Snapshot) { s.Users[0].AccountEnabled = false },
		"string":      func(s *Snapshot) { s.Groups[0].DisplayName = "Helpdesk-L3" },
		"slice":       func(s *Snapshot) { s.IntuneRoleAssignments[0].ScopeTagIDs = []string{"0"} },
		"int":         func(s *Snapshot) { s.CollectorRuns[0].Items = 3 },
		"row added":   func(s *Snapshot) { s.EntraDevices = append(s.EntraDevices, EntraDevice{ID: "x", DeviceID: "y"}) },
		"row removed": func(s *Snapshot) { s.Users = s.Users[:1] },
		"moved table": func(s *Snapshot) {
			s.ScopeTags = []ScopeTag{{ID: "u1"}}
		},
	}
	for name, m := range mutations {
		s := sampleSnapshot()
		m(s)
		if s.Hash() == base {
			t.Errorf("%s: hash did not change", name)
		}
	}
}

func TestCreateRefusesExistingFileAndBadExtension(t *testing.T) {
	ctx := context.Background()
	path := tempPath(t)
	s, err := Create(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	if _, err := Create(ctx, path); err == nil {
		t.Error("Create overwrote an existing snapshot")
	}
	if _, err := Create(ctx, filepath.Join(t.TempDir(), "tenant.db")); err == nil {
		t.Error("Create accepted a path without .exm.db")
	}
	if _, err := Open(ctx, filepath.Join(t.TempDir(), "x.sqlite")); err == nil {
		t.Error("Open accepted a path without .exm.db")
	}
	if _, err := Open(ctx, filepath.Join(t.TempDir(), "missing"+Extension)); err == nil {
		t.Error("Open accepted a missing file")
	}
}

func TestSnapshotFileIsPrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions only")
	}
	path := tempPath(t)
	s, err := Create(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v, want 0600", st.Mode().Perm())
	}
}

func TestOpenRejectsOtherSchemaVersion(t *testing.T) {
	ctx := context.Background()
	path := tempPath(t)
	s, err := Create(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetMeta(ctx, MetaSchemaVersion, "999"); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	if _, err := Open(ctx, path); !errors.Is(err, ErrSchemaVersion) {
		t.Fatalf("err = %v, want ErrSchemaVersion", err)
	}
}

// A snapshot written before a table existed still opens: the table reads as
// empty and the hash matches the one it was sealed with.
func TestOpenReadsOlderSchema(t *testing.T) {
	for _, tt := range []struct {
		version int
		drop    []string
	}{
		{1, []string{"conditional_access_policies", "federated_credentials", "pim_role_policies", "sign_in_activity", "entra_role_permissions", "maa_approval_requests", "autopilot_devices"}},
		{2, []string{"federated_credentials", "pim_role_policies", "sign_in_activity", "entra_role_permissions", "maa_approval_requests", "autopilot_devices"}},
		{3, []string{"pim_role_policies", "sign_in_activity", "entra_role_permissions", "maa_approval_requests", "autopilot_devices"}},
		{4, []string{"sign_in_activity", "entra_role_permissions", "maa_approval_requests", "autopilot_devices"}},
		{5, []string{"entra_role_permissions", "maa_approval_requests", "autopilot_devices"}},
		{6, []string{"maa_approval_requests", "autopilot_devices"}},
		{7, []string{"autopilot_devices"}},
	} {
		t.Run(strconv.Itoa(tt.version), func(t *testing.T) {
			ctx := context.Background()
			path := tempPath(t)
			s, err := Create(ctx, path)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Insert(ctx, User{ID: "u1", DisplayName: "Caleb"}); err != nil {
				t.Fatal(err)
			}
			// Make the file look like an older snapshot.
			for _, table := range tt.drop {
				if _, err := s.db.ExecContext(ctx, `DROP TABLE `+table); err != nil {
					t.Fatal(err)
				}
			}
			if err := s.SetMeta(ctx, MetaSchemaVersion, strconv.Itoa(tt.version)); err != nil {
				t.Fatal(err)
			}
			old := &Snapshot{Schema: tt.version, Users: []User{{ID: "u1", DisplayName: "Caleb"}}}
			current := &Snapshot{Users: old.Users}
			if old.Hash() == current.Hash() {
				t.Fatal("older and current hashes are equal; the version is not hashed")
			}
			_ = s.Close()

			o, err := Open(ctx, path)
			if err != nil {
				t.Fatalf("open version %d: %v", tt.version, err)
			}
			defer o.Close()
			snap, err := o.Load(ctx)
			if err != nil {
				t.Fatalf("load version %d: %v", tt.version, err)
			}
			if snap.Schema != tt.version || len(snap.Users) != 1 || snap.ConditionalAccess != nil || snap.FederatedCredentials != nil || snap.PIMRolePolicies != nil || snap.SignIns != nil || snap.EntraRolePermissions != nil || snap.MAARequests != nil || snap.AutopilotDevices != nil {
				t.Errorf("snap = %+v", snap)
			}
			if got := snap.Hash(); got != old.Hash() {
				t.Errorf("hash = %s, want the version %d hash %s", got, tt.version, old.Hash())
			}
		})
	}
}

func TestOpenRejectsNonSnapshot(t *testing.T) {
	path := tempPath(t)
	if err := os.WriteFile(path, []byte("not sqlite"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(context.Background(), path); err == nil {
		t.Fatal("garbage file accepted")
	}
}

func TestInsertErrors(t *testing.T) {
	ctx := context.Background()
	s, err := Create(ctx, tempPath(t))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Insert(ctx, struct{ X int }{1}); err == nil || !strings.Contains(err.Error(), "not a record type") {
		t.Errorf("non-record accepted: %v", err)
	}
	u := User{ID: "dup"}
	if err := s.Insert(ctx, u, u); err == nil {
		t.Error("duplicate primary key accepted")
	}
	// The failed transaction must leave nothing behind.
	snap, err := s.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Users) != 0 {
		t.Errorf("partial insert committed: %+v", snap.Users)
	}
	if err := s.Insert(ctx); err != nil {
		t.Errorf("empty insert: %v", err)
	}
}

func TestSchemaCoversEveryTable(t *testing.T) {
	counts := sampleSnapshot().Counts()
	// Every field but Schema is a table.
	if fields := reflect.TypeFor[Snapshot]().NumField() - 1; len(counts) != fields {
		t.Errorf("Counts has %d tables, Snapshot has %d table fields", len(counts), fields)
	}
	if counts["users"] != 2 || counts["maa_policies"] != 0 {
		t.Errorf("counts = %v", counts)
	}
}
