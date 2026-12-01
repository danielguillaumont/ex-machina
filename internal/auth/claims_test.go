package auth

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"testing"
)

// fakeJWT builds an unsigned token with the given claims. Test data only.
func fakeJWT(t *testing.T, claims map[string]any) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding
	return enc.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`)) + "." + enc.EncodeToString(payload) + ".sig"
}

func TestDecodeDelegatedToken(t *testing.T) {
	tok := fakeJWT(t, map[string]any{
		"aud": "https://graph.microsoft.com", "tid": "00000000-0000-0000-0000-0000000b100b",
		"upn": "caleb@bluebook.test", "idtyp": "user",
		"scp": "Directory.Read.All openid DeviceManagementManagedDevices.PrivilegedOperations.All User.Read",
	})
	c, err := DecodeClaims(tok)
	if err != nil {
		t.Fatal(err)
	}
	if c.AppOnly() {
		t.Error("delegated token reported as app-only")
	}
	if c.Principal() != "caleb@bluebook.test" {
		t.Errorf("Principal = %q", c.Principal())
	}
	if !c.IsGraphToken() {
		t.Error("Graph audience not recognized")
	}
	want := []string{"DeviceManagementManagedDevices.PrivilegedOperations.All"}
	if got := c.WritePermissions(); !slices.Equal(got, want) {
		t.Errorf("WritePermissions = %v, want %v", got, want)
	}
}

func TestDecodeAppOnlyToken(t *testing.T) {
	tok := fakeJWT(t, map[string]any{
		"aud": "00000003-0000-0000-c000-000000000000", "app_displayname": "exmachina-reader",
		"roles": []string{"Directory.Read.All", "DeviceManagementRBAC.Read.All", "DeviceManagementRBAC.Read.All"},
	})
	c, err := DecodeClaims(tok)
	if err != nil {
		t.Fatal(err)
	}
	if !c.AppOnly() {
		t.Error("app-only token not detected without idtyp")
	}
	if c.Principal() != "exmachina-reader" {
		t.Errorf("Principal = %q", c.Principal())
	}
	if got := c.Permissions(); len(got) != 2 {
		t.Errorf("Permissions not de-duplicated: %v", got)
	}
	if w := c.WritePermissions(); len(w) != 0 {
		t.Errorf("read-only app flagged: %v", w)
	}
}

func TestIDTypeWins(t *testing.T) {
	c := &Claims{IDType: "app", Scope: "User.Read"}
	if !c.AppOnly() {
		t.Error("idtyp=app ignored")
	}
}

func TestNonGraphAudience(t *testing.T) {
	c := &Claims{Audience: "https://management.azure.com"}
	if c.IsGraphToken() {
		t.Error("ARM token accepted as Graph")
	}
}

func TestDecodeMalformed(t *testing.T) {
	for _, tok := range []string{"", "a.b", "a.b.c.d", "a.!!!.c", "a." + base64.RawURLEncoding.EncodeToString([]byte("not json")) + ".c"} {
		if _, err := DecodeClaims(tok); !errors.Is(err, ErrMalformedToken) {
			t.Errorf("DecodeClaims(%q) err = %v", tok, err)
		}
	}
}

func TestIsReadOnlyPermission(t *testing.T) {
	readOnly := []string{
		"Directory.Read.All", "User.Read", "User.Read.All", "User.ReadBasic.All",
		"RoleManagement.Read.Directory", "RoleEligibilitySchedule.Read.Directory",
		"DeviceManagementManagedDevices.Read.All", "DeviceManagementRBAC.Read.All",
		"DeviceManagementConfiguration.Read.All", "Application.Read.All", "AuditLog.Read.All",
		"UserAuthenticationMethod.Read.All", "openid", "profile", "email", "offline_access",
	}
	write := []string{
		"Directory.ReadWrite.All", "Directory.AccessAsUser.All", "User.ReadWrite.All",
		"User-PasswordProfile.ReadWrite.All", "User.Invite.All", "User.EnableDisableAccount.All",
		"User.Create", "DeviceManagementManagedDevices.PrivilegedOperations.All",
		"DeviceManagementManagedDevices.ReadWrite.All", "DeviceManagementScripts.ReadWrite.All",
		"DeviceManagementRBAC.ReadWrite.All", "RoleManagement.ReadWrite.Directory",
		"Application.ReadWrite.OwnedBy", "AppRoleAssignment.ReadWrite.All",
		"GroupMember.ReadWrite.All", "Mail.Send", "Sites.FullControl.All",
		"user_impersonation", "SomethingNew", "", "Read", "x.read.all",
	}
	for _, p := range readOnly {
		if !IsReadOnlyPermission(p) {
			t.Errorf("%q should be read-only", p)
		}
	}
	for _, p := range write {
		if IsReadOnlyPermission(p) {
			t.Errorf("%q should be treated as write", p)
		}
	}
}

func TestWritePermissionsOf(t *testing.T) {
	got := WritePermissionsOf([]string{"Directory.Read.All", "DeviceManagementManagedDevices.PrivilegedOperations.All", "User.ReadBasic.All", "Group.ReadWrite.All"})
	want := []string{"DeviceManagementManagedDevices.PrivilegedOperations.All", "Group.ReadWrite.All"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if WritePermissionsOf(nil) != nil {
		t.Fatal("nil input should give nil")
	}
}
