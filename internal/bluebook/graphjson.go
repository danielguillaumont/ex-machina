package bluebook

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/danielguillaumont/ex-machina/internal/endpoints"
	"github.com/danielguillaumont/ex-machina/internal/graphhttp"
)

// OData type strings for directory objects returned in member and owner
// lists. user and group appear in the Graph docs examples; device and
// servicePrincipal follow the same pattern.
// TODO(verify): confirm the device and servicePrincipal strings in a recorded
// response (V-007).
const (
	odataUser     = "#microsoft.graph.user"
	odataGroup    = "#microsoft.graph.group"
	odataSP       = "#microsoft.graph.servicePrincipal"
	odataDevice   = "#microsoft.graph.device"
	odataAgentID  = "#microsoft.graph.agentIdentity"
	odataAgentUsr = "#microsoft.graph.agentUser"
)

// microsoftTenantID is a fake ID standing in for the tenant that owns
// Microsoft first-party apps.
var microsoftTenantID = guid("microsoft", "tenant", "microsoft")

type obj = map[string]any

// Entries returns the replay entries for every Graph call Ex Machina makes
// against this tenant.
func (t *Tenant) Entries() ([]graphhttp.Entry, error) {
	w := &writer{t: t}
	w.users()
	w.groups()
	w.servicePrincipals()
	w.applications()
	w.list(endpoints.OAuth2PermissionGrants, "", nil)
	w.devices()
	w.entraRoles()
	w.intune()
	w.maa()
	w.authMethods()
	w.conditionalAccess()
	w.pimPolicies()
	w.signIns()
	w.maaRequests()
	w.autopilot()
	return w.out, w.err
}

type writer struct {
	t   *Tenant
	out []graphhttp.Entry
	err error
}

func (w *writer) add(url string, status int, body any) {
	if w.err != nil {
		return
	}
	raw, err := json.Marshal(body)
	if err != nil {
		w.err = fmt.Errorf("bluebook: encode %s: %w", url, err)
		return
	}
	w.out = append(w.out, graphhttp.Entry{
		Request:  graphhttp.EntryRequest{Method: http.MethodGet, URL: url},
		Response: graphhttp.EntryResponse{Status: status, Body: raw},
	})
}

// list writes a paged collection. The first page uses the endpoint's own URL;
// later pages are reached by @odata.nextLink with a $skiptoken.
func (w *writer) list(ep endpoints.Endpoint, id string, items []obj) {
	size := w.t.Spec.PageSize
	first := ep.URL(id)
	base := strings.SplitN(first, "?", 2)[0]
	if items == nil {
		items = []obj{}
	}
	for page := 0; ; page++ {
		lo := page * size
		hi := min(lo+size, len(items))
		body := obj{"value": items[lo:hi]}
		if hi < len(items) {
			body["@odata.nextLink"] = fmt.Sprintf("%s%s?$skiptoken=page%d", graphhttp.BaseURL, base, page+1)
		}
		url := first
		if page > 0 {
			url = fmt.Sprintf("%s?$skiptoken=page%d", base, page)
		}
		w.add(url, http.StatusOK, body)
		if hi >= len(items) {
			return
		}
	}
}

// forbidden writes a 403 for an optional endpoint the tenant can't serve.
func (w *writer) forbidden(ep endpoints.Endpoint, why string) {
	w.add(ep.URL(""), http.StatusForbidden, obj{"error": obj{
		"code": "Authorization_RequestDenied", "message": "BlueBook fixture: " + why,
	}})
}

func (w *writer) users() {
	items := make([]obj, 0, len(w.t.Users))
	for _, u := range w.t.Users {
		userType := "Member"
		if u.Guest {
			userType = "Guest"
		}
		o := obj{"id": u.ID, "userPrincipalName": u.UPN, "displayName": u.Name,
			"accountEnabled": u.Enabled, "userType": userType, "onPremisesSyncEnabled": nil}
		if u.Synced {
			o["onPremisesSyncEnabled"] = true
		}
		if u.AgentUsr {
			o["@odata.type"] = odataAgentUsr
		}
		items = append(items, o)
	}
	w.list(endpoints.Users, "", items)
}

func refObj(r ref) obj {
	t := odataUser
	switch r.Kind {
	case refGroup:
		t = odataGroup
	case refSP:
		t = odataSP
	}
	return obj{"@odata.type": t, "id": r.ID}
}

func (w *writer) groups() {
	items := make([]obj, 0, len(w.t.Groups))
	for _, g := range w.t.Groups {
		types := []string{}
		if g.Unified {
			types = append(types, "Unified")
		}
		var rule any
		if g.MembershipRule != "" {
			types = append(types, "DynamicMembership")
			rule = g.MembershipRule
		}
		items = append(items, obj{"id": g.ID, "displayName": g.Name, "isAssignableToRole": g.RoleAssignable,
			"securityEnabled": g.Security, "mailEnabled": g.MailEnabled, "groupTypes": types, "membershipRule": rule})
	}
	w.list(endpoints.Groups, "", items)

	for _, g := range w.t.Groups {
		var trans, direct, owners []obj
		for _, r := range sortedRefs(g.transitive) {
			trans = append(trans, refObj(r))
		}
		for _, d := range g.transitiveDevices {
			trans = append(trans, obj{"@odata.type": odataDevice, "id": d.EntraObjectID})
		}
		for _, r := range sortedRefs(g.Direct) {
			direct = append(direct, refObj(r))
		}
		for _, d := range g.DirectDevices {
			direct = append(direct, obj{"@odata.type": odataDevice, "id": d.EntraObjectID})
		}
		for _, r := range sortedRefs(g.Owners) {
			owners = append(owners, refObj(r))
		}
		w.list(endpoints.GroupTransitiveMembers, g.ID, trans)
		w.list(endpoints.GroupMembers, g.ID, direct)
		w.list(endpoints.GroupOwners, g.ID, owners)
	}
}

func creds(n int, kind string) []obj {
	out := []obj{}
	for i := 0; i < n; i++ {
		c := obj{"keyId": guid("cred", kind, fmt.Sprint(i)), "displayName": fmt.Sprintf("%s %d", kind, i+1),
			"startDateTime": "2026-01-01T00:00:00Z", "endDateTime": "2027-01-01T00:00:00Z"}
		if kind == "key" {
			c["type"], c["usage"] = "AsymmetricX509Cert", "Verify"
		} else {
			c["hint"] = "abc"
		}
		out = append(out, c)
	}
	return out
}

func (w *writer) servicePrincipals() {
	items := make([]obj, 0, len(w.t.Apps))
	var agents []obj
	for _, a := range w.t.Apps {
		org := w.t.TenantID
		if a.AppID == graphAppID {
			org = microsoftTenantID
		}
		o := obj{"id": a.SPID, "appId": a.AppID, "displayName": a.Name, "servicePrincipalType": a.Type,
			"accountEnabled": a.Enabled, "appOwnerOrganizationId": org,
			"keyCredentials": creds(a.Keys, "key"), "passwordCredentials": creds(a.Secrets, "secret")}
		if a.ODataType != "" {
			o["@odata.type"] = a.ODataType
		}
		if a.ODataType == odataAgentID {
			agents = append(agents, obj{"id": a.SPID})
		}
		items = append(items, o)
	}
	w.list(endpoints.ServicePrincipals, "", items)
	w.list(endpoints.AgentIdentities, "", agents)

	for _, a := range w.t.Apps {
		var owners []obj
		for _, r := range sortedRefs(a.SPOwners) {
			owners = append(owners, refObj(r))
		}
		w.list(endpoints.ServicePrincipalOwners, a.SPID, owners)
	}

	g := w.t.graphSP
	if g == nil {
		w.err = fmt.Errorf("bluebook: spec has no Microsoft Graph service principal (app_id %s)", graphAppID)
		return
	}
	roles := []obj{}
	for _, name := range g.AppRoleOrder {
		roles = append(roles, obj{"id": g.AppRoles[name], "value": name, "displayName": name,
			"allowedMemberTypes": []string{"Application"}, "isEnabled": true})
	}
	w.add(endpoints.GraphServicePrincipal.URL(""), http.StatusOK, obj{"id": g.SPID, "appId": g.AppID, "displayName": g.Name, "appRoles": roles})

	var grants []obj
	for _, a := range w.t.Apps {
		for _, p := range a.Permissions {
			grants = append(grants, obj{
				"id": guid(w.t.Spec.Name, "approleassignment", a.Key+"/"+p), "appRoleId": g.AppRoles[p],
				"principalId": a.SPID, "principalType": "ServicePrincipal", "principalDisplayName": a.Name,
				"resourceId": g.SPID, "resourceDisplayName": g.Name, "createdDateTime": "2026-01-01T00:00:00Z",
			})
		}
	}
	w.list(endpoints.AppRoleAssignedTo, g.SPID, grants)
}

func (w *writer) applications() {
	var items []obj
	for _, a := range w.t.Apps {
		if !a.Registration {
			continue
		}
		items = append(items, obj{"id": a.AppObjectID, "appId": a.AppID, "displayName": a.Name,
			"keyCredentials": creds(a.Keys, "key"), "passwordCredentials": creds(a.Secrets, "secret")})
		var owners []obj
		for _, r := range sortedRefs(a.AppOwners) {
			owners = append(owners, refObj(r))
		}
		w.list(endpoints.ApplicationOwners, a.AppObjectID, owners)
		var fics []obj
		for _, f := range a.Federated {
			o := obj{"id": f.ID, "name": f.Name, "issuer": f.Issuer, "audiences": f.Audiences, "description": nil,
				"subject": nil, "claimsMatchingExpression": nil}
			if f.Subject != "" {
				o["subject"] = f.Subject
			} else {
				o["claimsMatchingExpression"] = obj{"value": f.MatchingExpression, "languageVersion": 1}
			}
			fics = append(fics, o)
		}
		w.list(endpoints.ApplicationFederatedCredentials, a.AppObjectID, fics)
	}
	w.list(endpoints.Applications, "", items)
}

func (w *writer) devices() {
	items := make([]obj, 0, len(w.t.Devices))
	for _, d := range w.t.Devices {
		items = append(items, obj{"id": d.EntraObjectID, "deviceId": d.DeviceID})
	}
	w.list(endpoints.Devices, "", items)

	managed := make([]obj, 0, len(w.t.Devices))
	for _, d := range w.t.Devices {
		tags := d.TagIDs
		if tags == nil {
			tags = []string{}
		}
		var user any
		if d.UserID != "" {
			user = d.UserID
		}
		managed = append(managed, obj{"@odata.type": "#microsoft.graph.managedDevice", "id": d.ManagedID, "deviceName": d.Name,
			"operatingSystem": d.OS, "managedDeviceOwnerType": d.Owner, "roleScopeTagIds": tags,
			"azureADDeviceId": d.DeviceID, "deviceEnrollmentType": orDefault(d.Enrollment, "windowsAzureADJoin"), "userId": user})
	}
	w.list(endpoints.ManagedDevices, "", managed)
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

func (w *writer) entraRoles() {
	defs := make([]obj, 0, len(w.t.EntraRoles))
	for _, r := range w.t.EntraRoles {
		perms := []obj{}
		if len(r.Actions) > 0 {
			perms = append(perms, obj{"allowedResourceActions": r.Actions, "condition": nil})
		}
		defs = append(defs, obj{"id": r.ID, "displayName": r.Name, "templateId": r.TemplateID, "isBuiltIn": r.BuiltIn, "rolePermissions": perms})
	}
	w.list(endpoints.EntraRoleDefinitions, "", defs)

	var active, instances, eligible []obj
	for _, a := range w.t.EntraAssign {
		base := obj{"id": a.ID, "principalId": a.PrincipalID, "roleDefinitionId": a.RoleID, "directoryScopeId": a.Scope}
		if a.Eligible {
			e := clone(base)
			e["endDateTime"] = nil
			eligible = append(eligible, e)
			continue
		}
		active = append(active, base)
		inst := clone(base)
		inst["assignmentType"] = "Assigned"
		if a.Activated {
			inst["assignmentType"] = "Activated"
		}
		inst["endDateTime"] = nil
		inst["roleAssignmentOriginId"] = a.ID
		instances = append(instances, inst)
	}
	w.list(endpoints.EntraRoleAssignments, "", active)
	if w.t.Spec.PIM {
		w.list(endpoints.EntraRoleAssignmentInstances, "", instances)
		w.list(endpoints.EntraRoleEligibilityInstances, "", eligible)
	} else {
		w.forbidden(endpoints.EntraRoleAssignmentInstances, "PIM is not available in this tenant")
		w.forbidden(endpoints.EntraRoleEligibilityInstances, "PIM is not available in this tenant")
	}
}

func clone(o obj) obj {
	c := obj{}
	for k, v := range o {
		c[k] = v
	}
	return c
}

func (w *writer) intune() {
	defaultTags := []string{"0"}
	defs := make([]obj, 0, len(w.t.IntuneRoles))
	for _, r := range w.t.IntuneRoles {
		defs = append(defs, obj{"@odata.type": "#microsoft.graph.deviceAndAppManagementRoleDefinition", "id": r.ID,
			"displayName": r.Name, "description": "", "isBuiltIn": r.BuiltIn, "isBuiltInRoleDefinition": r.BuiltIn,
			"roleScopeTagIds": defaultTags,
			"rolePermissions": []obj{{"resourceActions": []obj{{"allowedResourceActions": r.Actions, "notAllowedResourceActions": []string{}}}}}})
	}
	w.list(endpoints.IntuneRoleDefinitions, "", defs)

	var all []obj
	for _, r := range w.t.IntuneRoles {
		var mine []obj
		for _, a := range w.t.IntuneAsgn {
			if a.RoleID != r.ID {
				continue
			}
			mine = append(mine, obj{"@odata.type": "#microsoft.graph.deviceAndAppManagementRoleAssignment", "id": a.ID, "displayName": a.Name})
		}
		w.list(endpoints.IntuneRoleDefinitionAssignments, r.ID, mine)
	}
	for _, a := range w.t.IntuneAsgn {
		all = append(all, obj{"@odata.type": "#microsoft.graph.deviceAndAppManagementRoleAssignment", "id": a.ID,
			"displayName": a.Name, "description": "", "members": nonNil(a.Members), "scopeMembers": []string{},
			"resourceScopes": nonNil(a.ScopeGroups), "scopeType": a.ScopeType, "roleScopeTagIds": nonNil(a.ScopeTagIDs)})
	}
	w.list(endpoints.IntuneRoleAssignments, "", all)

	tags := make([]obj, 0, len(w.t.ScopeTags))
	for _, st := range w.t.ScopeTags {
		tags = append(tags, obj{"@odata.type": "#microsoft.graph.roleScopeTag", "id": st.ID, "displayName": st.Name, "description": "", "isBuiltIn": st.BuiltIn})
	}
	w.list(endpoints.IntuneScopeTags, "", tags)
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func (w *writer) maa() {
	items := make([]obj, 0, len(w.t.MAAPolicies))
	for _, p := range w.t.MAAPolicies {
		items = append(items, obj{"@odata.type": "#microsoft.graph.operationApprovalPolicy", "id": p.ID, "displayName": p.Name,
			"description": "", "lastModifiedDateTime": "2026-01-01T00:00:00Z", "policyType": p.Type, "policyPlatform": p.Platform,
			"policySet": obj{"policyType": p.Type, "policyPlatform": p.Platform}, "approverGroupIds": nonNil(p.ApproverIDs)})
	}
	w.list(endpoints.MAAPolicies, "", items)
}

func (w *writer) authMethods() {
	if w.t.Spec.AuthMethods == nil {
		w.forbidden(endpoints.UserRegistrationDetails, "AuditLog.Read.All not granted")
		return
	}
	var items []obj
	for _, am := range w.t.Spec.AuthMethods {
		keys, err := expandAll(am.Users)
		if err != nil {
			w.err = err
			return
		}
		for _, k := range keys {
			r, err := w.t.lookup(k)
			if err != nil {
				w.err = err
				return
			}
			upn, _ := w.t.Principal(k)
			items = append(items, obj{"id": r.ID, "userPrincipalName": upn, "isMfaRegistered": len(am.Methods) > 0,
				"methodsRegistered": nonNil(am.Methods), "userType": "member"})
		}
	}
	w.list(endpoints.UserRegistrationDetails, "", items)
}

// sortedRefs returns refs sorted by ID for deterministic output.
func sortedRefs(rs []ref) []ref {
	out := append([]ref(nil), rs...)
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
