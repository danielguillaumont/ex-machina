// Package bluebook builds the synthetic BlueBook test tenants.
//
// Each fixture is a compact, hand-written spec (fixtures/<name>/tenant.yaml).
// The generator turns it into Graph-shaped replay JSON (fixtures/<name>/graph)
// that collectors read through graphhttp's replay transport, and can also load
// it straight into a snapshot. The two paths are independent: collectors parse
// Graph JSON, the direct loader never sees JSON. Tests check they agree.
//
// BlueBook is Nathan Bateman's company in the film Ex Machina. All names, IDs
// and domains are fictional.
package bluebook

import (
	"bytes"
	"fmt"
	"os"
	"reflect"
	"regexp"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Spec describes one synthetic tenant.
type Spec struct {
	Name     string `yaml:"name"`
	Domain   string `yaml:"domain"`
	PageSize int    `yaml:"page_size"` // items per generated page; exercises paging
	// AsOf is the collection time of a replay, RFC 3339. Sign-in ages are
	// measured from it. Default 2026-12-01T00:00:00Z.
	AsOf string `yaml:"as_of"`
	// SignIns reports whether user sign-in activity answers. When false it
	// returns 403 (AuditLog.Read.All not granted).
	SignIns bool `yaml:"sign_ins"`

	Token TokenSpec `yaml:"token"`
	// PIM reports whether PIM endpoints answer. When false they return 403.
	PIM bool `yaml:"pim"`
	// AuthMethods lists registration details. When nil the report endpoint
	// returns 403 (as for a tenant without AuditLog.Read.All).
	AuthMethods []AuthMethodSpec `yaml:"auth_methods"`
	// ConditionalAccess lists Conditional Access policies. When nil the
	// endpoint returns 403 (as for a tenant without Policy.Read.All).
	ConditionalAccess []CAPolicySpec `yaml:"conditional_access"`
	// PIMPolicies sets PIM activation rules per Entra role. When nil the
	// fixture answers 403 (RoleManagementPolicy.Read.Directory not
	// granted); when set, roles not listed get the defaults.
	PIMPolicies []PIMPolicySpec `yaml:"pim_policies"`

	Users             []UserSpec             `yaml:"users"`
	Groups            []GroupSpec            `yaml:"groups"`
	Apps              []AppSpec              `yaml:"apps"`
	EntraRoles        []EntraRoleSpec        `yaml:"entra_roles"`
	EntraAssignments  []EntraAssignmentSpec  `yaml:"entra_assignments"`
	IntuneRoles       []IntuneRoleSpec       `yaml:"intune_roles"`
	IntuneAssignments []IntuneAssignmentSpec `yaml:"intune_assignments"`
	ScopeTags         []ScopeTagSpec         `yaml:"scope_tags"`
	Devices           []DeviceSpec           `yaml:"devices"`
	DeviceTags        []DeviceTagSpec        `yaml:"device_tags"`
	MAAPolicies       []MAAPolicySpec        `yaml:"maa_policies"`
	// MAARequests is the Multi Admin Approval request history. Empty when
	// not set (a tenant where nobody has asked for approval yet).
	MAARequests []MAARequestSpec `yaml:"maa_requests"`
	// Autopilot lists the devices registered in Windows Autopilot, by
	// name (supports "{0001..0060}"). When nil the endpoint returns 403
	// (DeviceManagementServiceConfig.Read.All not granted).
	Autopilot []string `yaml:"autopilot"`
	// MAAExclusions are rendered to maa-exclusions.yaml, the file a tenant
	// owner writes because Graph does not expose exclusions (V-017).
	MAAExclusions []MAAExclusionSpec `yaml:"maa_exclusions"`
	// Agents are rendered to agents.yaml, the file a tenant owner writes to
	// declare agents that Entra Agent ID does not mark (EXM-R-007).
	Agents []AgentSpec `yaml:"agents"`
}

// TokenSpec is the token Ex Machina "collected" with.
type TokenSpec struct {
	Principal   string   `yaml:"principal"`
	AppOnly     bool     `yaml:"app_only"`
	Permissions []string `yaml:"permissions"`
}

// UserSpec is one user or a range of users ("staff{001..040}").
type UserSpec struct {
	Key       string `yaml:"key"`
	Name      string `yaml:"name"` // "{}" is replaced by the range value
	Disabled  bool   `yaml:"disabled"`
	Guest     bool   `yaml:"guest"`
	Synced    bool   `yaml:"synced"`
	AgentUser bool   `yaml:"agent_user"`
	// IdleDays is days since the last sign-in at AsOf (default 1).
	// NeverSignedIn leaves every sign-in time empty. CreatedDaysAgo
	// defaults to 400.
	IdleDays       *int `yaml:"idle_days"`
	NeverSignedIn  bool `yaml:"never_signed_in"`
	CreatedDaysAgo int  `yaml:"created_days_ago"`
}

// GroupSpec is a group. Members are user, group or app keys; Devices are
// device names. Both accept ranges.
type GroupSpec struct {
	Key            string   `yaml:"key"`
	Name           string   `yaml:"name"`
	Members        []string `yaml:"members"`
	Devices        []string `yaml:"devices"`
	Owners         []string `yaml:"owners"`
	RoleAssignable bool     `yaml:"role_assignable"`
	MembershipRule string   `yaml:"membership_rule"`
	MailEnabled    bool     `yaml:"mail_enabled"`
	Unified        bool     `yaml:"unified"`
	NotSecurity    bool     `yaml:"not_security"`
}

// AppSpec is a service principal, optionally with an app registration.
type AppSpec struct {
	Key          string   `yaml:"key"`
	Name         string   `yaml:"name"`
	AppID        string   `yaml:"app_id"` // explicit appId (Microsoft Graph); derived otherwise
	Type         string   `yaml:"type"`   // Application (default) | ManagedIdentity | ServiceIdentity
	ODataType    string   `yaml:"odata_type"`
	Registration bool     `yaml:"registration"` // also create an application object
	AppOwners    []string `yaml:"app_owners"`
	SPOwners     []string `yaml:"sp_owners"`
	Permissions  []string `yaml:"permissions"` // Microsoft Graph app permissions granted
	AppRoles     []string `yaml:"app_roles"`   // app roles this SP publishes (Microsoft Graph)
	Keys         int      `yaml:"key_credentials"`
	Secrets      int      `yaml:"password_credentials"`
	Disabled     bool     `yaml:"disabled"`
	// Federated lists federated identity credentials on the app
	// registration (ADR-028).
	Federated []FederatedSpec `yaml:"federated"`
}

// FederatedSpec is a federated identity credential: Ex Machina trusts tokens
// from Issuer whose subject is Subject. Expression replaces Subject on a
// flexible credential.
type FederatedSpec struct {
	Name       string   `yaml:"name"`
	Issuer     string   `yaml:"issuer"`
	Subject    string   `yaml:"subject"`
	Expression string   `yaml:"expression"`
	Audiences  []string `yaml:"audiences"` // default [api://AzureADTokenExchange]
}

// EntraRoleSpec is a directory role definition.
type EntraRoleSpec struct {
	Key        string `yaml:"key"`
	Name       string `yaml:"name"`
	TemplateID string `yaml:"template_id"` // documented built-in template ID
	Custom     bool   `yaml:"custom"`
	// Actions are a custom role's resource actions (rolePermissions).
	Actions []string `yaml:"actions"`
}

// EntraAssignmentSpec assigns a directory role.
type EntraAssignmentSpec struct {
	Principal string `yaml:"principal"`
	Role      string `yaml:"role"`
	Eligible  bool   `yaml:"eligible"`
	Activated bool   `yaml:"activated"` // active via PIM activation
	Scope     string `yaml:"scope"`     // directoryScopeId; default "/"
}

// IntuneRoleSpec is an Intune role definition.
type IntuneRoleSpec struct {
	Key     string   `yaml:"key"`
	Name    string   `yaml:"name"`
	BuiltIn bool     `yaml:"builtin"`
	Actions []string `yaml:"actions"`
}

// IntuneAssignmentSpec is an Intune role assignment.
type IntuneAssignmentSpec struct {
	Key         string   `yaml:"key"`
	Name        string   `yaml:"name"`
	Role        string   `yaml:"role"`
	Members     []string `yaml:"members"`      // admin group keys
	ScopeGroups []string `yaml:"scope_groups"` // group keys
	ScopeType   string   `yaml:"scope_type"`   // default resourceScope
	ScopeTags   []string `yaml:"scope_tags"`   // scope tag keys
}

// ScopeTagSpec is an Intune scope tag.
type ScopeTagSpec struct {
	Key     string `yaml:"key"`
	ID      string `yaml:"id"` // explicit ID; derived otherwise
	Name    string `yaml:"name"`
	BuiltIn bool   `yaml:"builtin"`
}

// DeviceSpec creates managed devices.
type DeviceSpec struct {
	Names      string   `yaml:"names"` // e.g. "BB-{0001..0280}"
	Owner      string   `yaml:"owner"` // company | personal
	OS         string   `yaml:"os"`
	Tags       []string `yaml:"tags"` // scope tag keys
	User       string   `yaml:"user"` // primary user key (supports "{}")
	Enrollment string   `yaml:"enrollment"`
}

// DeviceTagSpec replaces the scope tags of existing devices.
type DeviceTagSpec struct {
	Names []string `yaml:"names"`
	Tags  []string `yaml:"tags"`
}

// MAAPolicySpec is an MAA access policy.
type MAAPolicySpec struct {
	Key       string   `yaml:"key"`
	Name      string   `yaml:"name"`
	Type      string   `yaml:"type"`     // operationApprovalPolicyType value
	Platform  string   `yaml:"platform"` // default notApplicable
	Approvers []string `yaml:"approvers"`
}

// MAARequestSpec is one or more MAA requests with the same shape.
type MAARequestSpec struct {
	Requestor     string `yaml:"requestor"`     // user key
	Approver      string `yaml:"approver"`      // user key; empty while pending
	Status        string `yaml:"status"`        // default approved
	DecidedAfter  int    `yaml:"decided_after"` // seconds from request to decision; default 3600
	Justification string `yaml:"justification"` // approvalJustification; "{n}" becomes 1, 2, ... within Count
	Count         int    `yaml:"count"`         // default 1
	DaysAgo       int    `yaml:"days_ago"`      // before AsOf; default 7
	PolicyType    string `yaml:"policy_type"`   // default deviceAction
}

// MAAExclusionSpec excludes an app from an MAA access policy.
type MAAExclusionSpec struct {
	Policy string `yaml:"policy"` // MAA policy key
	App    string `yaml:"app"`    // app key
}

// AgentSpec declares a user or app as an agent in agents.yaml. Apps are
// written by application (client) ID and users by UPN, the way a tenant
// owner would.
type AgentSpec struct {
	Principal string `yaml:"principal"` // user key
	Note      string `yaml:"note"`
}

// AuthMethodSpec is a user's registered methods.
type AuthMethodSpec struct {
	Users   []string `yaml:"users"`
	Methods []string `yaml:"methods"`
}

// LoadSpec reads and validates a tenant.yaml. Unknown keys are errors, so a
// typo in a fixture fails loudly.
func LoadSpec(path string) (*Spec, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("bluebook: read spec: %w", err)
	}
	return ParseSpec(raw)
}

// ParseSpec parses and validates spec YAML.
func ParseSpec(raw []byte) (*Spec, error) {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	var s Spec
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("bluebook: parse spec: %w", err)
	}
	if s.Name == "" || s.Domain == "" {
		return nil, fmt.Errorf("bluebook: spec needs name and domain")
	}
	if s.PageSize <= 0 {
		s.PageSize = 100
	}
	return &s, nil
}

var rangeRe = regexp.MustCompile(`\{(\d+)\.\.(\d+)\}`)

// MaxRange is the most values one "{a..b}" range may expand to. The
// largest synthetic tenant (the scale test) has 100,000 devices.
const MaxRange = 1_000_000

// MaxNames is the most names a whole spec may expand to, over every range
// in it. The scale test's spec expands to about 350,000.
const MaxNames = 2_000_000

// Expand expands one "{a..b}" range in pattern, keeping zero padding:
// "BB-{0001..0003}" gives BB-0001, BB-0002, BB-0003. It also returns the
// range values so templates like "Staff {}" can reuse them. A pattern without
// a range expands to itself with an empty value.
func Expand(pattern string) (names, values []string, err error) {
	m := rangeRe.FindStringSubmatchIndex(pattern)
	if m == nil {
		return []string{pattern}, []string{""}, nil
	}
	loS, hiS := pattern[m[2]:m[3]], pattern[m[4]:m[5]]
	lo, err1 := strconv.Atoi(loS)
	hi, err2 := strconv.Atoi(hiS)
	if err1 != nil || err2 != nil || hi < lo {
		return nil, nil, fmt.Errorf("bluebook: bad range in %q", pattern)
	}
	// A huge range would exhaust memory: it is not a test tenant. The
	// loop below counts values instead of comparing i with hi, so a range
	// ending at the largest int cannot overflow and never end.
	if hi-lo >= MaxRange {
		return nil, nil, fmt.Errorf("bluebook: range in %q has more than %d values", pattern, MaxRange)
	}
	if rangeRe.MatchString(pattern[m[1]:]) {
		return nil, nil, fmt.Errorf("bluebook: only one range allowed in %q", pattern)
	}
	width := len(loS)
	n := hi - lo + 1 // lo and hi are not negative, so this cannot overflow
	names, values = make([]string, 0, n), make([]string, 0, n)
	for k := range n {
		v := fmt.Sprintf("%0*d", width, lo+k)
		names = append(names, pattern[:m[0]]+v+pattern[m[1]:])
		values = append(values, v)
	}
	return names, values, nil
}

// rangeCount returns how many names pattern expands to, without expanding
// it. A malformed range counts as one: Expand reports it.
func rangeCount(pattern string) int {
	m := rangeRe.FindStringSubmatch(pattern)
	if m == nil {
		return 1
	}
	lo, err1 := strconv.Atoi(m[1])
	hi, err2 := strconv.Atoi(m[2])
	switch {
	case err1 != nil || err2 != nil || hi < lo:
		return 1
	case hi-lo >= MaxRange:
		return MaxRange
	}
	return hi - lo + 1
}

// specNames counts the names every string in s would expand to, stopping
// once the count passes MaxNames. It walks every string field by
// reflection, so a field added later cannot escape the limit. Strings that
// are never expanded count too, which only makes the limit stricter.
func specNames(s *Spec) int {
	n := 0
	var walk func(v reflect.Value)
	walk = func(v reflect.Value) {
		if n > MaxNames {
			return
		}
		switch v.Kind() {
		case reflect.String:
			n += rangeCount(v.String())
		case reflect.Pointer, reflect.Interface:
			if !v.IsNil() {
				walk(v.Elem())
			}
		case reflect.Struct:
			for i := range v.NumField() {
				if v.Type().Field(i).IsExported() {
					walk(v.Field(i))
				}
			}
		case reflect.Slice, reflect.Array:
			for i := range v.Len() {
				walk(v.Index(i))
			}
		case reflect.Map:
			for it := v.MapRange(); it.Next(); {
				walk(it.Key())
				walk(it.Value())
			}
		default:
		}
	}
	walk(reflect.ValueOf(s).Elem())
	return n
}

// expandAll expands every pattern in list.
func expandAll(list []string) ([]string, error) {
	var out []string
	for _, p := range list {
		names, _, err := Expand(p)
		if err != nil {
			return nil, err
		}
		out = append(out, names...)
	}
	return out, nil
}

func fill(template, value string) string { return strings.ReplaceAll(template, "{}", value) }
