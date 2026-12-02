package bluebook

import (
	"fmt"
)

// Scale sizes the synthetic "bluebook-large" tenant used to measure
// performance (docs/performance.md). It is generated on demand, never
// committed.
type Scale struct {
	Users          int // staff users; each owns DevicesPerUser devices
	DevicesPerUser int
	Regions        int // each region has its staff, devices, helpdesk and scope tag
}

// DefaultScale is about 100,000 devices and 20,000 users (BUILD_PLAN.md
// backlog: "about 100k devices, 20k users").
var DefaultScale = Scale{Users: 20_000, DevicesPerUser: 5, Regions: 50}

// Devices is the number of managed devices the scale produces.
func (s Scale) Devices() int { return s.Users * s.DevicesPerUser }

func (s Scale) check() error {
	switch {
	case s.Users <= 0 || s.DevicesPerUser <= 0 || s.Regions <= 0:
		return fmt.Errorf("bluebook: scale needs positive users, devices per user and regions: %+v", s)
	case s.Users%s.Regions != 0:
		return fmt.Errorf("bluebook: %d users do not split evenly into %d regions", s.Users, s.Regions)
	case s.DevicesPerUser > 26:
		return fmt.Errorf("bluebook: at most 26 devices per user")
	case s.Users > 99_999:
		return fmt.Errorf("bluebook: at most 99,999 users")
	}
	return nil
}

// Read permissions of the collecting identity, as in the committed
// fixtures.
var largeReadPermissions = []string{
	"Directory.Read.All", "RoleManagement.Read.Directory", "Application.Read.All",
	"DeviceManagementRBAC.Read.All", "DeviceManagementManagedDevices.Read.All",
	"DeviceManagementConfiguration.Read.All", "AuditLog.Read.All",
}

// LargeSpec builds the spec of a large, realistic tenant:
//
//   - Users u00001.. in Regions regions; each user has DevicesPerUser
//     devices (D<letter>-<user>) as primary user. 85% Windows, 10% macOS
//     and 5% personal iOS.
//   - Per region: a staff group, a device scope group, a scope tag, a
//     4-person helpdesk group holding an Intune wipe/retire role scoped to
//     the region's devices and tag. All-Staff nests every staff group.
//   - 20 standing Global Administrators, 10 Intune Administrators (half
//     PIM-eligible), 5 Groups Administrators.
//   - A fleet-ops group with an all-devices Intune role.
//   - 300 app registrations: most read-only, 10 with
//     PrivilegedOperations.All (one excluded from the wipe policy), some
//     owned by staff.
//   - MAA policies for wipe, scripts and apps with a 5-person approver
//     group.
func LargeSpec(s Scale) (*Spec, error) {
	if err := s.check(); err != nil {
		return nil, err
	}
	sp := &Spec{Name: "bluebook-large", Domain: "large.bluebook.test", PageSize: 999, PIM: true}
	sp.Token = TokenSpec{Principal: "exmachina-reader", AppOnly: true, Permissions: largeReadPermissions}

	userRange := func(lo, hi int) string { return fmt.Sprintf("u{%05d..%05d}", lo, hi) }
	sp.Users = []UserSpec{
		{Key: userRange(1, s.Users), Name: "Staff {}"},
		{Key: "ga{01..20}", Name: "Global Admin {}"},
		{Key: "ia{01..10}", Name: "Intune Admin {}"},
		{Key: "gr{1..5}", Name: "Groups Admin {}"},
		{Key: "ops{1..8}", Name: "Fleet Ops {}"},
		{Key: "ap{1..5}", Name: "Approver {}"},
		{Key: fmt.Sprintf("hd{%04d..%04d}", 1, 4*s.Regions), Name: "Helpdesk {}"},
	}
	sp.AuthMethods = []AuthMethodSpec{
		{Users: []string{"ap{1..3}"}, Methods: []string{"fido2SecurityKey"}},
		{Users: []string{"ap{4..5}"}, Methods: []string{"microsoftAuthenticatorPush"}},
	}

	// Devices: one spec per device letter, so every user owns one device
	// of each letter and is its primary user.
	n := s.Users
	windows := n * 85 / 100
	mac := n * 10 / 100
	for d := 0; d < s.DevicesPerUser; d++ {
		letter := string(rune('A' + d))
		name := func(lo, hi int) string { return fmt.Sprintf("D%s-{%05d..%05d}", letter, lo, hi) }
		sp.Devices = append(sp.Devices,
			DeviceSpec{Names: name(1, windows), Owner: "company", OS: "Windows", Tags: []string{"default"}, User: "u{}"},
			DeviceSpec{Names: name(windows+1, windows+mac), Owner: "company", OS: "macOS", Tags: []string{"default"}, User: "u{}"},
			DeviceSpec{Names: name(windows+mac+1, n), Owner: "personal", OS: "iOS", Tags: []string{"default"}, User: "u{}",
				Enrollment: "userEnrollment"},
		)
	}

	sp.ScopeTags = []ScopeTagSpec{{Key: "default", ID: "0", Name: "Default", BuiltIn: true}}
	sp.IntuneRoles = []IntuneRoleSpec{
		{Key: "helpdesk", Name: "BlueBook Regional Helpdesk", Actions: []string{
			"Microsoft.Intune_RemoteTasks_Wipe", "Microsoft.Intune_RemoteTasks_Retire",
			"Microsoft.Intune_ManagedDevices_Read", "Microsoft.Intune_Organization_Read"}},
		{Key: "fleet-ops", Name: "BlueBook Fleet Ops", Actions: []string{
			"Microsoft.Intune_RemoteTasks_Wipe", "Microsoft.Intune_ManagedDevices_Delete",
			"Microsoft.Intune_ManagedDevices_Read", "Microsoft.Intune_Organization_Read"}},
	}
	var staffGroups []string
	per := s.Users / s.Regions
	for r := 1; r <= s.Regions; r++ {
		lo, hi := (r-1)*per+1, r*per
		staff, devs, hd, tag := fmt.Sprintf("staff-r%02d", r), fmt.Sprintf("devices-r%02d", r), fmt.Sprintf("helpdesk-r%02d", r), fmt.Sprintf("tag-r%02d", r)
		staffGroups = append(staffGroups, staff)
		var devNames []string
		for d := 0; d < s.DevicesPerUser; d++ {
			devNames = append(devNames, fmt.Sprintf("D%c-{%05d..%05d}", 'A'+d, lo, hi))
		}
		sp.Groups = append(sp.Groups,
			GroupSpec{Key: staff, Name: fmt.Sprintf("Staff - Region %02d", r), Members: []string{userRange(lo, hi)}},
			GroupSpec{Key: devs, Name: fmt.Sprintf("Devices - Region %02d", r), Devices: devNames},
			GroupSpec{Key: hd, Name: fmt.Sprintf("Helpdesk - Region %02d", r), Members: []string{fmt.Sprintf("hd{%04d..%04d}", 4*r-3, 4*r)}},
		)
		sp.ScopeTags = append(sp.ScopeTags, ScopeTagSpec{Key: tag, Name: fmt.Sprintf("Region %02d", r)})
		sp.DeviceTags = append(sp.DeviceTags, DeviceTagSpec{Names: devNames, Tags: []string{tag}})
		sp.IntuneAssignments = append(sp.IntuneAssignments, IntuneAssignmentSpec{
			Key: fmt.Sprintf("helpdesk-r%02d", r), Name: fmt.Sprintf("Helpdesk - Region %02d", r), Role: "helpdesk",
			Members: []string{hd}, ScopeGroups: []string{devs}, ScopeTags: []string{tag}})
	}
	sp.Groups = append(sp.Groups,
		GroupSpec{Key: "all-staff", Name: "All-Staff", Members: staffGroups},
		GroupSpec{Key: "fleet-ops", Name: "Fleet-Ops", Members: []string{"ops{1..8}"}},
		GroupSpec{Key: "maa-approvers", Name: "MAA-Approvers", Members: []string{"ap{1..5}"}, Owners: []string{"ap1"}},
	)
	sp.IntuneAssignments = append(sp.IntuneAssignments, IntuneAssignmentSpec{
		Key: "fleet-ops", Name: "Fleet Ops - all devices", Role: "fleet-ops", Members: []string{"fleet-ops"}, ScopeType: "allDevices"})
	// One assignment scoped to a user group, so the scale test also runs the
	// primary-user path: a user group in scope reaches its members' devices.
	sp.IntuneAssignments = append(sp.IntuneAssignments, IntuneAssignmentSpec{
		Key: "staff-support-r01", Name: "Staff support - Region 01", Role: "helpdesk",
		Members: []string{"helpdesk-r01"}, ScopeGroups: []string{"staff-r01"}, ScopeTags: []string{"tag-r01"}})

	sp.EntraRoles = []EntraRoleSpec{
		{Key: "global-admin", Name: "Global Administrator", TemplateID: "62e90394-69f5-4237-9190-012177145e10"},
		{Key: "intune-admin", Name: "Intune Administrator", TemplateID: "3a2c62db-5318-420d-8d74-23affee5d9d5"},
		{Key: "groups-admin", Name: "Groups Administrator", TemplateID: "fdd7a751-b60b-444a-984c-02652fe8fa1c"},
	}
	for i := 1; i <= 20; i++ {
		sp.EntraAssignments = append(sp.EntraAssignments, EntraAssignmentSpec{Principal: fmt.Sprintf("ga%02d", i), Role: "global-admin"})
	}
	for i := 1; i <= 10; i++ {
		sp.EntraAssignments = append(sp.EntraAssignments, EntraAssignmentSpec{Principal: fmt.Sprintf("ia%02d", i), Role: "intune-admin", Eligible: i > 5})
	}
	for i := 1; i <= 5; i++ {
		sp.EntraAssignments = append(sp.EntraAssignments, EntraAssignmentSpec{Principal: fmt.Sprintf("gr%d", i), Role: "groups-admin"})
	}

	sp.Apps = []AppSpec{{Key: "graph", Name: "Microsoft Graph", AppID: "00000003-0000-0000-c000-000000000000", AppRoles: []string{
		"DeviceManagementManagedDevices.PrivilegedOperations.All", "DeviceManagementManagedDevices.ReadWrite.All",
		"DeviceManagementManagedDevices.Read.All", "DeviceManagementConfiguration.Read.All",
		"DeviceManagementRBAC.Read.All", "Directory.Read.All", "RoleManagement.Read.Directory",
		"Application.Read.All", "AuditLog.Read.All", "GroupMember.ReadWrite.All",
	}}}
	for i := 1; i <= 300; i++ {
		a := AppSpec{Key: fmt.Sprintf("app%03d", i), Name: fmt.Sprintf("BlueBook App %03d", i), Registration: true, Keys: 1,
			Permissions: []string{"Directory.Read.All"}}
		switch {
		case i <= 10:
			a.Permissions = []string{"DeviceManagementManagedDevices.PrivilegedOperations.All"}
		case i <= 20:
			a.Permissions = []string{"GroupMember.ReadWrite.All"}
		}
		if i%7 == 0 {
			a.AppOwners = []string{fmt.Sprintf("u%05d", (i-1)%s.Users+1)}
		}
		sp.Apps = append(sp.Apps, a)
	}
	sp.Apps = append(sp.Apps, AppSpec{Key: "exmachina-reader", Name: "exmachina-reader", Registration: true, Keys: 1,
		Permissions: largeReadPermissions})

	sp.MAAPolicies = []MAAPolicySpec{
		{Key: "wipe", Name: "Wipe needs approval", Type: "deviceWipe", Approvers: []string{"maa-approvers"}},
		{Key: "scripts", Name: "Scripts need approval", Type: "script", Platform: "windows10AndLater", Approvers: []string{"maa-approvers"}},
		{Key: "apps", Name: "Apps need approval", Type: "app", Approvers: []string{"maa-approvers"}},
	}
	sp.MAAExclusions = []MAAExclusionSpec{{Policy: "wipe", App: "app001"}}
	return sp, nil
}
