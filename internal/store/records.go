package store

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// Records are the normalized rows of a snapshot. Each struct maps to one table:
// the `db` tag names the column, and ",pk" marks primary-key columns. Fields
// may be string, bool, int, int64 or []string ([]string is stored as JSON).
//
// Field meanings follow Microsoft Graph; see docs/research/graph-endpoints.md
// for the source of each field.

// User is a directory user. Source: GET /v1.0/users.
type User struct {
	ID                    string `db:"id,pk"`
	UserPrincipalName     string `db:"upn"`
	DisplayName           string `db:"display_name"`
	AccountEnabled        bool   `db:"account_enabled"`
	UserType              string `db:"user_type"` // Member | Guest
	OnPremisesSyncEnabled bool   `db:"on_prem_sync"`
	ODataType             string `db:"odata_type"` // #microsoft.graph.agentUser for agent users
}

// Group is a directory group. Source: GET /v1.0/groups.
type Group struct {
	ID                 string   `db:"id,pk"`
	DisplayName        string   `db:"display_name"`
	IsAssignableToRole bool     `db:"is_assignable_to_role"`
	SecurityEnabled    bool     `db:"security_enabled"`
	MailEnabled        bool     `db:"mail_enabled"`
	GroupTypes         []string `db:"group_types"`
	MembershipRule     string   `db:"membership_rule"`
}

// IsDynamic reports whether membership is rule-based.
func (g Group) IsDynamic() bool {
	for _, t := range g.GroupTypes {
		if t == "DynamicMembership" {
			return true
		}
	}
	return false
}

// GroupMember is one membership. Transitive is true for rows collected from
// /transitiveMembers; direct rows come from /members (collected for MAA
// approver groups, where only direct membership counts).
type GroupMember struct {
	GroupID    string `db:"group_id,pk"`
	MemberID   string `db:"member_id,pk"`
	Transitive bool   `db:"transitive,pk"`
	MemberType string `db:"member_type"` // user | group | device | servicePrincipal | orgContact | other
}

// Owner is an owner of a group, application or service principal.
type Owner struct {
	ObjectID   string `db:"object_id,pk"`
	OwnerID    string `db:"owner_id,pk"`
	ObjectKind string `db:"object_kind"` // group | application | servicePrincipal
	OwnerType  string `db:"owner_type"`  // user | servicePrincipal | other
}

// ServicePrincipal is an enterprise app, managed identity or agent identity.
// Source: GET /v1.0/servicePrincipals.
type ServicePrincipal struct {
	ID                     string `db:"id,pk"`
	AppID                  string `db:"app_id"`
	DisplayName            string `db:"display_name"`
	ServicePrincipalType   string `db:"sp_type"`    // Application | ManagedIdentity | Legacy | ServiceIdentity | SocialIdp
	ODataType              string `db:"odata_type"` // e.g. #microsoft.graph.agentIdentity
	AccountEnabled         bool   `db:"account_enabled"`
	AppOwnerOrganizationID string `db:"app_owner_org_id"`
	KeyCredentials         int    `db:"key_credentials"`
	PasswordCredentials    int    `db:"password_credentials"`
}

// Application is an app registration. Source: GET /v1.0/applications.
type Application struct {
	ID                  string `db:"id,pk"`
	AppID               string `db:"app_id"`
	DisplayName         string `db:"display_name"`
	ODataType           string `db:"odata_type"`
	KeyCredentials      int    `db:"key_credentials"`
	PasswordCredentials int    `db:"password_credentials"`
}

// AppRole is an app role published by a resource service principal, used to
// resolve appRoleAssignment.appRoleId to a permission name at runtime.
type AppRole struct {
	ResourceID         string   `db:"resource_id,pk"`
	ID                 string   `db:"id,pk"`
	Value              string   `db:"value"`
	AllowedMemberTypes []string `db:"allowed_member_types"`
}

// AppRoleAssignment is an application permission (app role) granted to a
// principal. PermissionName is resolved from AppRole at collection time.
type AppRoleAssignment struct {
	ID             string `db:"id,pk"`
	PrincipalID    string `db:"principal_id"`
	PrincipalType  string `db:"principal_type"` // User | Group | ServicePrincipal
	ResourceID     string `db:"resource_id"`
	AppRoleID      string `db:"app_role_id"`
	PermissionName string `db:"permission_name"`
}

// OAuth2Grant is a delegated permission grant (informational in Session 1).
type OAuth2Grant struct {
	ID          string `db:"id,pk"`
	ClientID    string `db:"client_id"`
	ConsentType string `db:"consent_type"` // AllPrincipals | Principal
	PrincipalID string `db:"principal_id"`
	ResourceID  string `db:"resource_id"`
	Scope       string `db:"scope"`
}

// EntraRoleDefinition is a directory role definition.
type EntraRoleDefinition struct {
	ID          string `db:"id,pk"`
	TemplateID  string `db:"template_id"`
	DisplayName string `db:"display_name"`
	IsBuiltIn   bool   `db:"is_builtin"`
}

// Assignment kinds for EntraRoleAssignment.Kind.
const (
	AssignmentActive   = "active"
	AssignmentEligible = "eligible"
)

// EntraRoleAssignment is an active or PIM-eligible directory role assignment.
// For active rows, AssignmentType is "Assigned" or "Activated" when known
// from roleAssignmentScheduleInstances; empty when PIM data is unavailable.
type EntraRoleAssignment struct {
	ID               string `db:"id,pk"`
	Kind             string `db:"kind,pk"` // active | eligible
	PrincipalID      string `db:"principal_id"`
	RoleDefinitionID string `db:"role_definition_id"`
	DirectoryScopeID string `db:"directory_scope_id"`
	AssignmentType   string `db:"assignment_type"`
	EndDateTime      string `db:"end_date_time"`
}

// IntuneRoleDefinition is an Intune RBAC role. AllowedActions is the union of
// allowedResourceActions across rolePermissions/permissions.
type IntuneRoleDefinition struct {
	ID                string   `db:"id,pk"`
	DisplayName       string   `db:"display_name"`
	IsBuiltIn         bool     `db:"is_builtin"`
	AllowedActions    []string `db:"allowed_actions"`
	NotAllowedActions []string `db:"not_allowed_actions"`
}

// IntuneRoleAssignment is an Intune role assignment (beta fields).
type IntuneRoleAssignment struct {
	ID               string   `db:"id,pk"`
	RoleDefinitionID string   `db:"role_definition_id"`
	DisplayName      string   `db:"display_name"`
	Members          []string `db:"members"`         // admin security group IDs
	ScopeMembers     []string `db:"scope_members"`   // beta
	ResourceScopes   []string `db:"resource_scopes"` // scope group IDs
	ScopeType        string   `db:"scope_type"`      // resourceScope | allDevices | allLicensedUsers | allDevicesAndLicensedUsers
	ScopeTagIDs      []string `db:"scope_tag_ids"`
}

// ScopeTag is an Intune role scope tag (beta).
type ScopeTag struct {
	ID          string `db:"id,pk"`
	DisplayName string `db:"display_name"`
	IsBuiltIn   bool   `db:"is_builtin"`
}

// ManagedDevice is an Intune managed device (beta, for roleScopeTagIds).
type ManagedDevice struct {
	ID              string   `db:"id,pk"`
	DeviceName      string   `db:"device_name"`
	OperatingSystem string   `db:"operating_system"`
	OwnerType       string   `db:"owner_type"` // company | personal | unknown
	ScopeTagIDs     []string `db:"scope_tag_ids"`
	AzureADDeviceID string   `db:"azure_ad_device_id"`
	EnrollmentType  string   `db:"enrollment_type"`
	UserID          string   `db:"user_id"`
}

// EntraDevice links a directory device object (as it appears in group
// membership) to its device ID (as it appears on managedDevice).
type EntraDevice struct {
	ID       string `db:"id,pk"`
	DeviceID string `db:"device_id"`
}

// MAAPolicy is an Intune Multi Admin Approval access policy (beta).
type MAAPolicy struct {
	ID               string   `db:"id,pk"`
	DisplayName      string   `db:"display_name"`
	PolicyType       string   `db:"policy_type"`
	PolicyPlatform   string   `db:"policy_platform"`
	ApproverGroupIDs []string `db:"approver_group_ids"`
}

// MAAExclusion is an application excluded from an MAA policy. Graph does not
// document an exclusions property, so these come from a user-supplied file.
type MAAExclusion struct {
	PolicyID string `db:"policy_id,pk"`
	AppID    string `db:"app_id,pk"`
	Source   string `db:"source"`
}

// AuthMethods is a user's registered authentication methods.
type AuthMethods struct {
	UserID            string   `db:"user_id,pk"`
	IsMfaRegistered   bool     `db:"is_mfa_registered"`
	MethodsRegistered []string `db:"methods_registered"`
}

// ConditionalAccessPolicy is the part of an Entra Conditional Access policy
// that decides whether it requires MFA for a user (ADR-024). Conditions
// other than users, applications and client app types are not kept, only
// named in OtherConditions, because any of them makes the policy partial.
type ConditionalAccessPolicy struct {
	ID          string `db:"id,pk"`
	DisplayName string `db:"display_name"`
	// State is enabled, disabled or enabledForReportingButNotEnforced.
	State               string   `db:"state"`
	IncludeUsers        []string `db:"include_users"`
	ExcludeUsers        []string `db:"exclude_users"`
	IncludeGroups       []string `db:"include_groups"`
	ExcludeGroups       []string `db:"exclude_groups"`
	IncludeRoles        []string `db:"include_roles"`
	ExcludeRoles        []string `db:"exclude_roles"`
	IncludeApplications []string `db:"include_applications"`
	ExcludeApplications []string `db:"exclude_applications"`
	IncludeUserActions  []string `db:"include_user_actions"`
	ClientAppTypes      []string `db:"client_app_types"`
	// OtherConditions names the other conditions that are set, such as
	// locations or signInRiskLevels.
	OtherConditions []string `db:"other_conditions"`
	// Operator is AND or OR across BuiltInControls and AuthStrength.
	Operator        string   `db:"operator"`
	BuiltInControls []string `db:"built_in_controls"`
	// AuthStrength is the display name of the required authentication
	// strength, or empty.
	AuthStrength string `db:"auth_strength"`
}

// FederatedCredential is a federated identity credential on an application:
// an external token issuer whose tokens, for a matching subject, Entra
// exchanges for the application's own token (ADR-028).
type FederatedCredential struct {
	ApplicationID string   `db:"application_id,pk"` // application object ID
	ID            string   `db:"id,pk"`
	Name          string   `db:"name"`
	Issuer        string   `db:"issuer"`
	Subject       string   `db:"subject"`
	Audiences     []string `db:"audiences"`
	// MatchingExpression is set instead of Subject on a flexible federated
	// identity credential (preview). TODO(verify): property name and API
	// version (V-032).
	MatchingExpression string `db:"matching_expression"`
}

// PIMRolePolicy is what PIM requires to activate an eligible Entra role,
// from the role's management policy rules (ADR-029).
type PIMRolePolicy struct {
	// RoleDefinitionID is the Entra role definition the policy applies to
	// (the template ID for built-in roles).
	RoleDefinitionID string `db:"role_definition_id,pk"`
	PolicyID         string `db:"policy_id"`
	// ApprovalRequired is the activation approval rule
	// (Approval_EndUser_Assignment).
	ApprovalRequired bool `db:"approval_required"`
	// Approvers are the primary approvers of every stage: "user:<id>",
	// "group:<id>", or the @odata.type of any other subject set.
	Approvers []string `db:"approvers"`
	// ActivationRules are the enabled rules on activation
	// (Enablement_EndUser_Assignment), such as MultiFactorAuthentication.
	ActivationRules []string `db:"activation_rules"`
	// MaxDuration is the longest activation, an ISO 8601 duration.
	MaxDuration string `db:"max_duration"`
	// AuthContext is the authentication context required on activation,
	// or empty.
	AuthContext string `db:"auth_context"`
}

// SignInActivity is when a user last signed in, as of collection
// (ADR-030).
type SignInActivity struct {
	PrincipalID string `db:"principal_id,pk"`
	// LastSignIn is the latest of lastSuccessfulSignInDateTime,
	// lastSignInDateTime and lastNonInteractiveSignInDateTime, RFC 3339,
	// or empty when none is set.
	LastSignIn string `db:"last_sign_in"`
	Created    string `db:"created"` // createdDateTime, RFC 3339
	// DaysIdle is whole days from LastSignIn (or Created, when the user
	// never signed in) to collection. -1 when neither is known.
	DaysIdle int `db:"days_idle"`
}

// EntraRolePermission is one resource action a custom Entra role
// definition allows (rolePermissions.allowedResourceActions), such as
// microsoft.directory/deviceLocalCredentials/password/read. Built-in roles
// are described by the catalogs instead, so their actions are not stored.
type EntraRolePermission struct {
	RoleDefinitionID string `db:"role_definition_id,pk"`
	Action           string `db:"action,pk"`
}

// AutopilotDevice is a Windows Autopilot device registration
// (deviceManagement/windowsAutopilotDeviceIdentities, v1.0). It links to a
// managed device by ManagedDeviceID or by AzureADDeviceID.
type AutopilotDevice struct {
	ID              string `db:"id,pk"`
	ManagedDeviceID string `db:"managed_device_id"`
	AzureADDeviceID string `db:"azure_ad_device_id"`
	GroupTag        string `db:"group_tag"`
}

// MAAApprovalRequest is one Multi Admin Approval request from the tenant's
// history (deviceManagement/operationApprovalRequests, beta). Justification
// text is not stored: only its length and a short hash, so reused
// boilerplate can be spotted without keeping what people wrote.
type MAAApprovalRequest struct {
	ID          string `db:"id,pk"`
	RequestorID string `db:"requestor_id"` // user or app ID; empty when unknown
	ApproverID  string `db:"approver_id"`  // user or app ID; empty until decided
	Status      string `db:"status"`       // operationApprovalRequestStatus value
	Requested   string `db:"requested"`    // requestDateTime, RFC 3339
	// DecisionSeconds is lastModifiedDateTime minus requestDateTime, for
	// approved and rejected requests only (the time the approver took).
	// -1 otherwise.
	DecisionSeconds   int    `db:"decision_seconds"`
	JustificationLen  int    `db:"justification_len"`  // approvalJustification, trimmed
	JustificationHash string `db:"justification_hash"` // first 16 hex of SHA-256 of the normalized text; empty when blank
	PolicyTypes       string `db:"policy_types"`       // requiredOperationApprovalPolicyTypes, comma-separated
}

// JustificationDigest returns the trimmed length of an approval
// justification and a short hash of its normalized form (lower case, runs
// of space collapsed), so the same boilerplate typed twice hashes the same.
// Both are zero for a blank justification.
func JustificationDigest(s string) (int, string) {
	norm := strings.Join(strings.Fields(strings.ToLower(s)), " ")
	if norm == "" {
		return 0, ""
	}
	sum := sha256.Sum256([]byte(norm))
	return len([]rune(strings.TrimSpace(s))), hex.EncodeToString(sum[:8])
}

// AgentDeclaration marks a principal as agent-like from a user-supplied
// agents.yaml allowlist.
type AgentDeclaration struct {
	PrincipalID string `db:"principal_id,pk"`
	Source      string `db:"source"`
}

// Collector statuses.
const (
	CollectorOK      = "ok"
	CollectorFailed  = "failed"
	CollectorSkipped = "skipped"
)

// CollectorRun records the outcome of one collector.
type CollectorRun struct {
	Name       string `db:"name,pk"`
	Status     string `db:"status"`
	APIVersion string `db:"api_version"`
	Items      int    `db:"items"`
	Error      string `db:"error"`
}

// TokenAudit is the self-audit of the token used for collection (EXM-R-008).
type TokenAudit struct {
	Principal        string   `db:"principal,pk"`
	AppOnly          bool     `db:"app_only"`
	Permissions      []string `db:"permissions"`
	WritePermissions []string `db:"write_permissions"`
}
