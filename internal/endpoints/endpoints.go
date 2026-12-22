// Package endpoints is the single list of Microsoft Graph calls Ex Machina
// makes. Collectors use it to build requests; the BlueBook generator uses it
// to write replay fixtures, so the two cannot drift apart.
//
// Every endpoint names its API version and documentation source. Facts that
// the documentation does not confirm are marked TODO(verify) and listed in
// docs/verify-list.md. See docs/research/graph-endpoints.md for detail.
package endpoints

import (
	"net/url"
	"strconv"
	"strings"
)

// API versions.
const (
	V1   = "v1.0"
	Beta = "beta"
)

// MicrosoftGraphAppID is the well-known application ID of Microsoft Graph,
// used to find its service principal and resolve app permission IDs.
// Source: https://learn.microsoft.com/graph/permissions-reference
const MicrosoftGraphAppID = "00000003-0000-0000-c000-000000000000"

// Endpoint is one Graph collection or object read.
type Endpoint struct {
	Version string
	// Path is relative to the version, with {id} for a per-object parameter.
	Path   string
	Select []string
	// Top is the requested page size; 0 means use the service default.
	Top int
	// Filter and Expand are written as $filter and $expand, as given.
	Filter string
	Expand string
	Source string
}

// URL returns "/{version}{path}?$select=...&$top=..." with {id} replaced.
func (e Endpoint) URL(id string) string {
	return "/" + e.Version + e.Relative(id)
}

// Relative returns the path and query without the version prefix, for use
// inside a $batch request.
func (e Endpoint) Relative(id string) string {
	p := strings.ReplaceAll(e.Path, "{id}", url.PathEscape(id))
	var q []string
	if len(e.Select) > 0 {
		q = append(q, "$select="+strings.Join(e.Select, ","))
	}
	if e.Top > 0 {
		q = append(q, "$top="+strconv.Itoa(e.Top))
	}
	if e.Filter != "" {
		q = append(q, "$filter="+url.QueryEscape(e.Filter))
	}
	if e.Expand != "" {
		q = append(q, "$expand="+url.QueryEscape(e.Expand))
	}
	if len(q) > 0 {
		p += "?" + strings.Join(q, "&")
	}
	return p
}

// Directory (Entra) endpoints, v1.0.
var (
	Users = Endpoint{
		Version: V1, Path: "/users", Top: 999,
		Select: []string{"id", "userPrincipalName", "displayName", "accountEnabled", "userType", "onPremisesSyncEnabled"},
		Source: "https://learn.microsoft.com/graph/api/user-list?view=graph-rest-1.0",
	}
	// Sign-in activity of every user. Optional: it needs AuditLog.Read.All
	// and Entra ID P1 or P2. With signInActivity selected the page size is
	// at most 500.
	UserSignIns = Endpoint{
		Version: V1, Path: "/users", Top: 500,
		Select: []string{"id", "createdDateTime", "signInActivity"},
		Source: "https://learn.microsoft.com/graph/api/user-list?view=graph-rest-1.0",
	}
	Groups = Endpoint{
		Version: V1, Path: "/groups", Top: 999,
		Select: []string{"id", "displayName", "isAssignableToRole", "securityEnabled", "mailEnabled", "groupTypes", "membershipRule"},
		Source: "https://learn.microsoft.com/graph/api/group-list?view=graph-rest-1.0",
	}
	// TODO(verify): whether $select on transitiveMembers, members and owners
	// needs ConsistencyLevel: eventual (V-003). We request only id; the
	// @odata.type of each object is always returned.
	GroupTransitiveMembers = Endpoint{
		Version: V1, Path: "/groups/{id}/transitiveMembers", Top: 999, Select: []string{"id"},
		Source: "https://learn.microsoft.com/graph/api/group-list-transitivemembers?view=graph-rest-1.0",
	}
	GroupMembers = Endpoint{
		Version: V1, Path: "/groups/{id}/members", Top: 999, Select: []string{"id"},
		Source: "https://learn.microsoft.com/graph/api/group-list-members?view=graph-rest-1.0",
	}
	GroupOwners = Endpoint{
		Version: V1, Path: "/groups/{id}/owners", Select: []string{"id"},
		Source: "https://learn.microsoft.com/graph/api/group-list-owners?view=graph-rest-1.0",
	}
	// Default and maximum page size for servicePrincipals is 100.
	ServicePrincipals = Endpoint{
		Version: V1, Path: "/servicePrincipals", Top: 100,
		Select: []string{"id", "appId", "displayName", "servicePrincipalType", "accountEnabled", "appOwnerOrganizationId", "keyCredentials", "passwordCredentials"},
		Source: "https://learn.microsoft.com/graph/api/serviceprincipal-list?view=graph-rest-1.0",
	}
	// Agent identities, listed by OData cast. Needs AgentIdentity.Read.All;
	// optional.
	AgentIdentities = Endpoint{
		Version: V1, Path: "/servicePrincipals/microsoft.graph.agentIdentity", Top: 100, Select: []string{"id"},
		Source: "https://learn.microsoft.com/graph/api/agentidentity-list?view=graph-rest-1.0",
	}
	ServicePrincipalOwners = Endpoint{
		Version: V1, Path: "/servicePrincipals/{id}/owners", Select: []string{"id"},
		Source: "https://learn.microsoft.com/graph/api/serviceprincipal-list-owners?view=graph-rest-1.0",
	}
	// GraphServicePrincipal reads the Microsoft Graph service principal by
	// its alternate key, to resolve app role IDs to permission names.
	GraphServicePrincipal = Endpoint{
		Version: V1, Path: "/servicePrincipals(appId='" + MicrosoftGraphAppID + "')",
		Select: []string{"id", "appId", "displayName", "appRoles"},
		Source: "https://learn.microsoft.com/graph/permissions-reference",
	}
	// AppRoleAssignedTo on the Microsoft Graph service principal lists every
	// principal granted a Graph app permission.
	AppRoleAssignedTo = Endpoint{
		Version: V1, Path: "/servicePrincipals/{id}/appRoleAssignedTo", Top: 999,
		Source: "https://learn.microsoft.com/graph/api/serviceprincipal-list-approleassignedto?view=graph-rest-1.0",
	}
	Applications = Endpoint{
		Version: V1, Path: "/applications", Top: 999,
		Select: []string{"id", "appId", "displayName", "keyCredentials", "passwordCredentials"},
		Source: "https://learn.microsoft.com/graph/api/application-list?view=graph-rest-1.0",
	}
	ApplicationOwners = Endpoint{
		Version: V1, Path: "/applications/{id}/owners", Select: []string{"id"},
		Source: "https://learn.microsoft.com/graph/api/application-list-owners?view=graph-rest-1.0",
	}
	// Federated identity credentials of one application: the external
	// token issuers (GitHub Actions, other clouds) it trusts. Optional
	// collector; Application.Read.All is least privileged.
	ApplicationFederatedCredentials = Endpoint{
		Version: V1, Path: "/applications/{id}/federatedIdentityCredentials",
		Source: "https://learn.microsoft.com/graph/api/application-list-federatedidentitycredentials?view=graph-rest-1.0",
	}
	OAuth2PermissionGrants = Endpoint{
		Version: V1, Path: "/oauth2PermissionGrants",
		Source: "https://learn.microsoft.com/graph/api/oauth2permissiongrant-list?view=graph-rest-1.0",
	}
	Devices = Endpoint{
		Version: V1, Path: "/devices", Top: 999, Select: []string{"id", "deviceId"},
		Source: "https://learn.microsoft.com/graph/api/device-list?view=graph-rest-1.0",
	}
)

// Entra role management endpoints, v1.0.
var (
	EntraRoleDefinitions = Endpoint{
		Version: V1, Path: "/roleManagement/directory/roleDefinitions",
		Select: []string{"id", "displayName", "templateId", "isBuiltIn"},
		Source: "https://learn.microsoft.com/graph/api/rbacapplication-list-roledefinitions?view=graph-rest-1.0",
	}
	// TODO(verify): the docs no longer say a $filter is required on this
	// list, but show no unfiltered example (V-004).
	EntraRoleAssignments = Endpoint{
		Version: V1, Path: "/roleManagement/directory/roleAssignments",
		Select: []string{"id", "principalId", "roleDefinitionId", "directoryScopeId"},
		Source: "https://learn.microsoft.com/graph/api/rbacapplication-list-roleassignments?view=graph-rest-1.0",
	}
	// Optional (PIM). assignmentType distinguishes Assigned from Activated.
	EntraRoleAssignmentInstances = Endpoint{
		Version: V1, Path: "/roleManagement/directory/roleAssignmentScheduleInstances",
		Select: []string{"id", "principalId", "roleDefinitionId", "directoryScopeId", "assignmentType", "endDateTime", "roleAssignmentOriginId"},
		Source: "https://learn.microsoft.com/graph/api/rbacapplication-list-roleassignmentscheduleinstances?view=graph-rest-1.0",
	}
	// Optional (PIM). Current eligibility.
	EntraRoleEligibilityInstances = Endpoint{
		Version: V1, Path: "/roleManagement/directory/roleEligibilityScheduleInstances",
		Select: []string{"id", "principalId", "roleDefinitionId", "directoryScopeId", "endDateTime"},
		Source: "https://learn.microsoft.com/graph/api/rbacapplication-list-roleeligibilityscheduleinstances?view=graph-rest-1.0",
	}
)

// PIM policy endpoints, v1.0.
var (
	// The rules that govern activating each Entra role: approval, MFA,
	// justification and maximum duration. The list needs a scope filter.
	// Optional; RoleManagementPolicy.Read.Directory is least privileged.
	RoleManagementPolicyAssignments = Endpoint{
		Version: V1, Path: "/policies/roleManagementPolicyAssignments",
		Filter: "scopeId eq '/' and scopeType eq 'DirectoryRole'", Expand: "policy($expand=rules)",
		Source: "https://learn.microsoft.com/graph/api/policyroot-list-rolemanagementpolicyassignments?view=graph-rest-1.0",
	}
)

// Intune endpoints. RBAC scope fields, scope tags, device scope tags and MAA
// exist only in beta (docs/research/graph-endpoints.md §7, §8, §10).
var (
	IntuneRoleDefinitions = Endpoint{
		Version: Beta, Path: "/deviceManagement/roleDefinitions",
		Source: "https://learn.microsoft.com/graph/api/intune-rbac-roledefinition-list?view=graph-rest-beta",
	}
	// Lists the assignments of one role definition. The assignment resource
	// has no roleDefinitionId property, so this is how assignments are
	// joined to their role.
	IntuneRoleDefinitionAssignments = Endpoint{
		Version: Beta, Path: "/deviceManagement/roleDefinitions/{id}/roleAssignments",
		Source: "https://learn.microsoft.com/graph/api/intune-rbac-roleassignment-list?view=graph-rest-beta",
	}
	// Every assignment with its beta scope fields (scopeType, scopeMembers,
	// roleScopeTagIds). Joined to role definitions by ID through
	// IntuneRoleDefinitionAssignments.
	// TODO(verify): whether the per-definition list already returns the scope
	// fields, which would make one of the two calls unnecessary (V-005).
	IntuneRoleAssignments = Endpoint{
		Version: Beta, Path: "/deviceManagement/roleAssignments",
		Source: "https://learn.microsoft.com/graph/api/intune-rbac-deviceandappmanagementroleassignment-list?view=graph-rest-beta",
	}
	IntuneScopeTags = Endpoint{
		Version: Beta, Path: "/deviceManagement/roleScopeTags",
		Source: "https://learn.microsoft.com/graph/api/intune-rbac-rolescopetag-list?view=graph-rest-beta",
	}
	// TODO(verify): $select support and maximum page size on managedDevices
	// are not documented (V-006). The service default page size is used.
	ManagedDevices = Endpoint{
		Version: Beta, Path: "/deviceManagement/managedDevices",
		Select: []string{"id", "deviceName", "operatingSystem", "managedDeviceOwnerType", "roleScopeTagIds", "azureADDeviceId", "deviceEnrollmentType", "userId"},
		Source: "https://learn.microsoft.com/graph/api/intune-devices-manageddevice-list?view=graph-rest-beta",
	}
	MAAPolicies = Endpoint{
		Version: Beta, Path: "/deviceManagement/operationApprovalPolicies",
		Source: "https://learn.microsoft.com/graph/api/intune-rbac-operationapprovalpolicy-list?view=graph-rest-beta",
	}
	// MAA request history (DeviceManagementRBAC.Read.All, already needed
	// for MAAPolicies). TODO(verify): how long Intune keeps requests, and
	// whether $filter on requestDateTime is supported, are not documented
	// (V-035). Every request returned is read.
	MAARequests = Endpoint{
		Version: Beta, Path: "/deviceManagement/operationApprovalRequests",
		Source: "https://learn.microsoft.com/graph/api/intune-rbac-operationapprovalrequest-list?view=graph-rest-beta",
	}
)

// AutopilotDevices lists Windows Autopilot device registrations. Optional:
// it needs DeviceManagementServiceConfig.Read.All. Used to tell which
// devices at risk could rebuild themselves after a wipe (EXM-R-015).
var AutopilotDevices = Endpoint{
	Version: V1, Path: "/deviceManagement/windowsAutopilotDeviceIdentities",
	Source: "https://learn.microsoft.com/graph/api/intune-enrollment-windowsautopilotdeviceidentity-list?view=graph-rest-1.0",
}

// UserRegistrationDetails is the authentication methods report. Optional:
// it needs AuditLog.Read.All and Entra ID P1 or P2.
var UserRegistrationDetails = Endpoint{
	Version: V1, Path: "/reports/authenticationMethods/userRegistrationDetails",
	Source: "https://learn.microsoft.com/graph/api/authenticationmethodsroot-list-userregistrationdetails?view=graph-rest-1.0",
}

// ConditionalAccessPolicies lists Conditional Access policies. Optional: it
// needs Policy.Read.All. Used only to annotate approver takeover (ADR-024).
var ConditionalAccessPolicies = Endpoint{
	Version: V1, Path: "/identity/conditionalAccess/policies",
	Source: "https://learn.microsoft.com/graph/api/conditionalaccessroot-list-policies?view=graph-rest-1.0",
}

// All lists every endpoint, for documentation and tests.
func All() []Endpoint {
	return []Endpoint{
		Users, UserSignIns, Groups, GroupTransitiveMembers, GroupMembers, GroupOwners,
		ServicePrincipals, AgentIdentities, ServicePrincipalOwners, GraphServicePrincipal, AppRoleAssignedTo,
		Applications, ApplicationOwners, ApplicationFederatedCredentials, OAuth2PermissionGrants, Devices,
		EntraRoleDefinitions, EntraRoleAssignments, EntraRoleAssignmentInstances, EntraRoleEligibilityInstances,
		IntuneRoleDefinitions, IntuneRoleDefinitionAssignments, IntuneRoleAssignments, IntuneScopeTags,
		ManagedDevices, MAAPolicies, MAARequests, AutopilotDevices, UserRegistrationDetails, ConditionalAccessPolicies, RoleManagementPolicyAssignments,
	}
}
