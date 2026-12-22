package bluebook

import (
	"slices"

	"github.com/danielguillaumont/ex-machina/internal/store"
)

// Snapshot loads the tenant straight into snapshot records, without going
// through Graph JSON. It fills every data table. CollectorRuns and
// TokenAudits describe a collection run, not the tenant, so they are left
// empty; compare snapshots with DataHash.
//
// It mirrors the documented collection rules: direct group members are
// collected only for MAA approver groups, Entra role eligibility and
// assignment types only when PIM answers, and authentication methods only
// when the report endpoint answers.
func (t *Tenant) Snapshot() *store.Snapshot {
	s := &store.Snapshot{}
	for _, u := range t.Users {
		userType := "Member"
		if u.Guest {
			userType = "Guest"
		}
		rec := store.User{ID: u.ID, UserPrincipalName: u.UPN, DisplayName: u.Name, AccountEnabled: u.Enabled,
			UserType: userType, OnPremisesSyncEnabled: u.Synced}
		if u.AgentUsr {
			rec.ODataType = odataAgentUsr
		}
		s.Users = append(s.Users, rec)
	}

	approver := map[string]bool{}
	for _, p := range t.MAAPolicies {
		for _, id := range p.ApproverIDs {
			approver[id] = true
		}
	}
	for _, g := range t.Groups {
		var types []string
		if g.Unified {
			types = append(types, "Unified")
		}
		if g.MembershipRule != "" {
			types = append(types, "DynamicMembership")
		}
		s.Groups = append(s.Groups, store.Group{ID: g.ID, DisplayName: g.Name, IsAssignableToRole: g.RoleAssignable,
			SecurityEnabled: g.Security, MailEnabled: g.MailEnabled, GroupTypes: types, MembershipRule: g.MembershipRule})
		for _, r := range g.transitive {
			s.GroupMembers = append(s.GroupMembers, store.GroupMember{GroupID: g.ID, MemberID: r.ID, Transitive: true, MemberType: r.Kind})
		}
		for _, d := range g.transitiveDevices {
			s.GroupMembers = append(s.GroupMembers, store.GroupMember{GroupID: g.ID, MemberID: d.EntraObjectID, Transitive: true, MemberType: "device"})
		}
		if approver[g.ID] {
			for _, r := range g.Direct {
				s.GroupMembers = append(s.GroupMembers, store.GroupMember{GroupID: g.ID, MemberID: r.ID, MemberType: r.Kind})
			}
			for _, d := range g.DirectDevices {
				s.GroupMembers = append(s.GroupMembers, store.GroupMember{GroupID: g.ID, MemberID: d.EntraObjectID, MemberType: "device"})
			}
		}
		for _, r := range g.Owners {
			s.Owners = append(s.Owners, store.Owner{ObjectID: g.ID, OwnerID: r.ID, ObjectKind: "group", OwnerType: r.Kind})
		}
	}

	for _, a := range t.Apps {
		org := t.TenantID
		if a.AppID == graphAppID {
			org = microsoftTenantID
		}
		s.ServicePrincipals = append(s.ServicePrincipals, store.ServicePrincipal{ID: a.SPID, AppID: a.AppID, DisplayName: a.Name,
			ServicePrincipalType: a.Type, ODataType: a.ODataType, AccountEnabled: a.Enabled, AppOwnerOrganizationID: org,
			KeyCredentials: a.Keys, PasswordCredentials: a.Secrets})
		for _, r := range a.SPOwners {
			s.Owners = append(s.Owners, store.Owner{ObjectID: a.SPID, OwnerID: r.ID, ObjectKind: "servicePrincipal", OwnerType: r.Kind})
		}
		if a.Registration {
			s.Applications = append(s.Applications, store.Application{ID: a.AppObjectID, AppID: a.AppID, DisplayName: a.Name,
				KeyCredentials: a.Keys, PasswordCredentials: a.Secrets})
			for _, r := range a.AppOwners {
				s.Owners = append(s.Owners, store.Owner{ObjectID: a.AppObjectID, OwnerID: r.ID, ObjectKind: "application", OwnerType: r.Kind})
			}
			s.FederatedCredentials = append(s.FederatedCredentials, a.Federated...)
		}
	}
	if g := t.graphSP; g != nil {
		for _, name := range g.AppRoleOrder {
			s.AppRoles = append(s.AppRoles, store.AppRole{ResourceID: g.SPID, ID: g.AppRoles[name], Value: name, AllowedMemberTypes: []string{"Application"}})
		}
		for _, a := range t.Apps {
			for _, p := range a.Permissions {
				s.AppRoleAssignments = append(s.AppRoleAssignments, store.AppRoleAssignment{
					ID: guid(t.Spec.Name, "approleassignment", a.Key+"/"+p), PrincipalID: a.SPID, PrincipalType: "ServicePrincipal",
					ResourceID: g.SPID, AppRoleID: g.AppRoles[p], PermissionName: p,
				})
			}
		}
	}

	for _, r := range t.EntraRoles {
		s.EntraRoleDefinitions = append(s.EntraRoleDefinitions, store.EntraRoleDefinition{ID: r.ID, TemplateID: r.TemplateID, DisplayName: r.Name, IsBuiltIn: r.BuiltIn})
		for _, a := range slices.Compact(slices.Sorted(slices.Values(r.Actions))) {
			s.EntraRolePermissions = append(s.EntraRolePermissions, store.EntraRolePermission{RoleDefinitionID: r.ID, Action: a})
		}
	}
	for _, a := range t.EntraAssign {
		rec := store.EntraRoleAssignment{ID: a.ID, PrincipalID: a.PrincipalID, RoleDefinitionID: a.RoleID, DirectoryScopeID: a.Scope}
		if a.Eligible {
			if !t.Spec.PIM {
				continue
			}
			rec.Kind = store.AssignmentEligible
		} else {
			rec.Kind = store.AssignmentActive
			if t.Spec.PIM {
				rec.AssignmentType = "Assigned"
				if a.Activated {
					rec.AssignmentType = "Activated"
				}
			}
		}
		s.EntraRoleAssignments = append(s.EntraRoleAssignments, rec)
	}

	for _, r := range t.IntuneRoles {
		s.IntuneRoleDefinitions = append(s.IntuneRoleDefinitions, store.IntuneRoleDefinition{ID: r.ID, DisplayName: r.Name, IsBuiltIn: r.BuiltIn, AllowedActions: r.Actions})
	}
	for _, a := range t.IntuneAsgn {
		s.IntuneRoleAssignments = append(s.IntuneRoleAssignments, store.IntuneRoleAssignment{ID: a.ID, RoleDefinitionID: a.RoleID,
			DisplayName: a.Name, Members: a.Members, ResourceScopes: a.ScopeGroups, ScopeType: a.ScopeType, ScopeTagIDs: a.ScopeTagIDs})
	}
	for _, st := range t.ScopeTags {
		s.ScopeTags = append(s.ScopeTags, store.ScopeTag{ID: st.ID, DisplayName: st.Name, IsBuiltIn: st.BuiltIn})
	}
	for _, d := range t.Devices {
		s.ManagedDevices = append(s.ManagedDevices, store.ManagedDevice{ID: d.ManagedID, DeviceName: d.Name, OperatingSystem: d.OS,
			OwnerType: d.Owner, ScopeTagIDs: d.TagIDs, AzureADDeviceID: d.DeviceID, EnrollmentType: orDefault(d.Enrollment, "windowsAzureADJoin"), UserID: d.UserID})
		s.EntraDevices = append(s.EntraDevices, store.EntraDevice{ID: d.EntraObjectID, DeviceID: d.DeviceID})
	}
	for _, p := range t.MAAPolicies {
		s.MAAPolicies = append(s.MAAPolicies, store.MAAPolicy{ID: p.ID, DisplayName: p.Name, PolicyType: p.Type, PolicyPlatform: p.Platform, ApproverGroupIDs: p.ApproverIDs})
	}
	for _, x := range t.MAAExclusions {
		s.MAAExclusions = append(s.MAAExclusions, store.MAAExclusion{PolicyID: x.Policy.ID, AppID: x.App.AppID, Source: "file:" + ExclusionsFile})
	}
	for _, a := range t.Agents {
		id := ""
		if a.App != nil {
			id = a.App.SPID
		} else {
			id = a.User.ID
		}
		s.AgentDeclarations = append(s.AgentDeclarations, store.AgentDeclaration{PrincipalID: id, Source: "file:" + AgentsFile})
	}
	for _, am := range t.Spec.AuthMethods {
		keys, _ := expandAll(am.Users) // validated by Entries
		for _, k := range keys {
			r := t.refs[k]
			s.AuthMethods = append(s.AuthMethods, store.AuthMethods{UserID: r.ID, IsMfaRegistered: len(am.Methods) > 0, MethodsRegistered: am.Methods})
		}
	}
	s.ConditionalAccess = append(s.ConditionalAccess, t.CAPolicies...)
	s.PIMRolePolicies = append(s.PIMRolePolicies, t.PIMPolicies...)
	s.SignIns = append(s.SignIns, t.signIns()...)
	s.MAARequests = append(s.MAARequests, t.maaRequestRecords()...)
	s.AutopilotDevices = append(s.AutopilotDevices, t.autopilotRecords()...)
	return s
}

// DataHash hashes a snapshot's tenant data, ignoring the tables that describe
// the collection run (collector status and token audit).
func DataHash(s *store.Snapshot) string {
	c := *s
	c.CollectorRuns = nil
	c.TokenAudits = nil
	return c.Hash()
}
