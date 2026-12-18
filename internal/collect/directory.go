package collect

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/danielguillaumont/ex-machina/internal/endpoints"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

// Field names follow the Graph resource pages cited on each endpoint in
// internal/endpoints and summarized in docs/research/graph-endpoints.md.

func collectUsers(ctx context.Context, r *run) (int, error) {
	type user struct {
		ID                    string `json:"id"`
		UserPrincipalName     string `json:"userPrincipalName"`
		DisplayName           string `json:"displayName"`
		AccountEnabled        bool   `json:"accountEnabled"`
		UserType              string `json:"userType"`
		OnPremisesSyncEnabled *bool  `json:"onPremisesSyncEnabled"`
		ODataType             string `json:"@odata.type"`
	}
	b := r.buffer(ctx)
	err := list(ctx, r, endpoints.Users, func(u user) error {
		return b.add(store.User{ID: u.ID, UserPrincipalName: u.UserPrincipalName, DisplayName: u.DisplayName,
			AccountEnabled: u.AccountEnabled, UserType: u.UserType,
			OnPremisesSyncEnabled: u.OnPremisesSyncEnabled != nil && *u.OnPremisesSyncEnabled, ODataType: u.ODataType})
	})
	return b.n, finish(b, err)
}

// finish flushes the buffer unless collection already failed. A sink error
// wins over a collection error because it ends the run.
func finish(b *buffer, err error) error {
	if ferr := b.flush(); ferr != nil {
		return ferr
	}
	return err
}

func collectGroups(ctx context.Context, r *run) (int, error) {
	type group struct {
		ID                 string   `json:"id"`
		DisplayName        string   `json:"displayName"`
		IsAssignableToRole *bool    `json:"isAssignableToRole"`
		SecurityEnabled    bool     `json:"securityEnabled"`
		MailEnabled        bool     `json:"mailEnabled"`
		GroupTypes         []string `json:"groupTypes"`
		MembershipRule     *string  `json:"membershipRule"`
	}
	b := r.buffer(ctx)
	var ids, approvers []string
	err := list(ctx, r, endpoints.Groups, func(g group) error {
		ids = append(ids, g.ID)
		if r.approverGroups[g.ID] {
			approvers = append(approvers, g.ID)
		}
		rec := store.Group{ID: g.ID, DisplayName: g.DisplayName, SecurityEnabled: g.SecurityEnabled,
			MailEnabled: g.MailEnabled, GroupTypes: nonEmpty(g.GroupTypes)}
		rec.IsAssignableToRole = g.IsAssignableToRole != nil && *g.IsAssignableToRole
		if g.MembershipRule != nil {
			rec.MembershipRule = *g.MembershipRule
		}
		return b.add(rec)
	})
	if err != nil {
		return b.n, finish(b, err)
	}

	members := func(transitive bool) func(string, []directoryObject) error {
		return func(gid string, objs []directoryObject) error {
			seen := map[string]bool{}
			for _, o := range objs {
				if seen[o.ID] {
					continue
				}
				seen[o.ID] = true
				if err := b.add(store.GroupMember{GroupID: gid, MemberID: o.ID, Transitive: transitive, MemberType: objectKind(o.ODataType)}); err != nil {
					return err
				}
			}
			return nil
		}
	}
	if err := perObject(ctx, r, endpoints.GroupTransitiveMembers, ids, members(true)); err != nil {
		return b.n, finish(b, err)
	}
	// Direct members only for MAA approver groups: Four Eyes needs to know
	// whether approvers are direct members.
	if err := perObject(ctx, r, endpoints.GroupMembers, approvers, members(false)); err != nil {
		return b.n, finish(b, err)
	}
	err = perObject(ctx, r, endpoints.GroupOwners, ids, owners(b, "group"))
	return b.n, finish(b, err)
}

// owners returns a perObject callback that stores owner records.
func owners(b *buffer, objectKindName string) func(string, []directoryObject) error {
	return func(id string, objs []directoryObject) error {
		seen := map[string]bool{}
		for _, o := range objs {
			if seen[o.ID] {
				continue
			}
			seen[o.ID] = true
			if err := b.add(store.Owner{ObjectID: id, OwnerID: o.ID, ObjectKind: objectKindName, OwnerType: objectKind(o.ODataType)}); err != nil {
				return err
			}
		}
		return nil
	}
}

// collectAgentIdentities lists Entra Agent ID identities. Optional: it needs
// AgentIdentity.Read.All, and agent identities also announce themselves with
// @odata.type in the service principal list.
func collectAgentIdentities(ctx context.Context, r *run) (int, error) {
	ids := map[string]bool{}
	err := list(ctx, r, endpoints.AgentIdentities, func(o directoryObject) error {
		ids[o.ID] = true
		return nil
	})
	if err != nil {
		return 0, err
	}
	r.agentIDs = ids
	return len(ids), nil
}

const odataAgentIdentity = "#microsoft.graph.agentIdentity"

func collectApps(ctx context.Context, r *run) (int, error) {
	type credentialed struct {
		ID                     string            `json:"id"`
		AppID                  string            `json:"appId"`
		DisplayName            string            `json:"displayName"`
		ServicePrincipalType   string            `json:"servicePrincipalType"`
		AccountEnabled         bool              `json:"accountEnabled"`
		AppOwnerOrganizationID string            `json:"appOwnerOrganizationId"`
		ODataType              string            `json:"@odata.type"`
		KeyCredentials         []json.RawMessage `json:"keyCredentials"`
		PasswordCredentials    []json.RawMessage `json:"passwordCredentials"`
	}
	b := r.buffer(ctx)
	var spIDs, appIDs []string
	err := list(ctx, r, endpoints.ServicePrincipals, func(sp credentialed) error {
		spIDs = append(spIDs, sp.ID)
		if sp.ODataType == "" && r.agentIDs[sp.ID] {
			sp.ODataType = odataAgentIdentity
		}
		return b.add(store.ServicePrincipal{ID: sp.ID, AppID: sp.AppID, DisplayName: sp.DisplayName,
			ServicePrincipalType: sp.ServicePrincipalType, ODataType: sp.ODataType, AccountEnabled: sp.AccountEnabled,
			AppOwnerOrganizationID: sp.AppOwnerOrganizationID,
			KeyCredentials:         len(sp.KeyCredentials), PasswordCredentials: len(sp.PasswordCredentials)})
	})
	if err != nil {
		return b.n, finish(b, err)
	}
	if err := perObject(ctx, r, endpoints.ServicePrincipalOwners, spIDs, owners(b, "servicePrincipal")); err != nil {
		return b.n, finish(b, err)
	}

	err = list(ctx, r, endpoints.Applications, func(a credentialed) error {
		appIDs = append(appIDs, a.ID)
		return b.add(store.Application{ID: a.ID, AppID: a.AppID, DisplayName: a.DisplayName, ODataType: a.ODataType,
			KeyCredentials: len(a.KeyCredentials), PasswordCredentials: len(a.PasswordCredentials)})
	})
	if err != nil {
		return b.n, finish(b, err)
	}
	if err := perObject(ctx, r, endpoints.ApplicationOwners, appIDs, owners(b, "application")); err != nil {
		return b.n, finish(b, err)
	}
	r.appObjectIDs, r.appsListed = appIDs, true

	err = collectGraphPermissions(ctx, r, b)
	return b.n, finish(b, err)
}

// collectGraphPermissions reads the Microsoft Graph service principal's app
// roles, to resolve permission IDs to names at runtime (CLAUDE.md rule 3),
// and every app permission granted on it.
func collectGraphPermissions(ctx context.Context, r *run, b *buffer) error {
	var graphSP struct {
		ID       string `json:"id"`
		AppRoles []struct {
			ID                 string   `json:"id"`
			Value              string   `json:"value"`
			AllowedMemberTypes []string `json:"allowedMemberTypes"`
		} `json:"appRoles"`
	}
	if err := r.use(endpoints.GraphServicePrincipal); err != nil {
		return err
	}
	if err := r.opts.Client.GetJSON(ctx, endpoints.GraphServicePrincipal.URL(""), &graphSP); err != nil {
		return fmt.Errorf("read Microsoft Graph service principal: %w", err)
	}
	names := make(map[string]string, len(graphSP.AppRoles))
	for _, ar := range graphSP.AppRoles {
		names[ar.ID] = ar.Value
		if err := b.add(store.AppRole{ResourceID: graphSP.ID, ID: ar.ID, Value: ar.Value, AllowedMemberTypes: nonEmpty(ar.AllowedMemberTypes)}); err != nil {
			return err
		}
	}

	type assignment struct {
		ID            string `json:"id"`
		AppRoleID     string `json:"appRoleId"`
		PrincipalID   string `json:"principalId"`
		PrincipalType string `json:"principalType"`
		ResourceID    string `json:"resourceId"`
	}
	ep := endpoints.AppRoleAssignedTo
	if err := r.use(ep); err != nil {
		return err
	}
	return r.opts.Client.ForEach(ctx, ep.URL(graphSP.ID), func(raw json.RawMessage) error {
		var a assignment
		if err := json.Unmarshal(raw, &a); err != nil {
			return fmt.Errorf("decode appRoleAssignedTo item: %w", err)
		}
		// An unknown app role ID keeps an empty name; the model labels it
		// by ID so it is never silently dropped.
		return b.add(store.AppRoleAssignment{ID: a.ID, PrincipalID: a.PrincipalID, PrincipalType: a.PrincipalType,
			ResourceID: a.ResourceID, AppRoleID: a.AppRoleID, PermissionName: names[a.AppRoleID]})
	})
}

func collectOAuthGrants(ctx context.Context, r *run) (int, error) {
	type grant struct {
		ID          string  `json:"id"`
		ClientID    string  `json:"clientId"`
		ConsentType string  `json:"consentType"`
		PrincipalID *string `json:"principalId"`
		ResourceID  string  `json:"resourceId"`
		Scope       string  `json:"scope"`
	}
	b := r.buffer(ctx)
	err := list(ctx, r, endpoints.OAuth2PermissionGrants, func(g grant) error {
		rec := store.OAuth2Grant{ID: g.ID, ClientID: g.ClientID, ConsentType: g.ConsentType, ResourceID: g.ResourceID, Scope: g.Scope}
		if g.PrincipalID != nil {
			rec.PrincipalID = *g.PrincipalID
		}
		return b.add(rec)
	})
	return b.n, finish(b, err)
}

type pimInstance struct {
	AssignmentType string
	EndDateTime    string
}

// collectEntraPIM reads PIM schedule instances: the assignment type of every
// active assignment, and current eligibility. Optional: PIM needs Entra ID P2.
// It is all or nothing, so a partial read never mixes PIM and non-PIM data.
func collectEntraPIM(ctx context.Context, r *run) (int, error) {
	type instance struct {
		ID                     string  `json:"id"`
		PrincipalID            string  `json:"principalId"`
		RoleDefinitionID       string  `json:"roleDefinitionId"`
		DirectoryScopeID       string  `json:"directoryScopeId"`
		AssignmentType         string  `json:"assignmentType"`
		EndDateTime            *string `json:"endDateTime"`
		RoleAssignmentOriginID string  `json:"roleAssignmentOriginId"`
	}
	end := func(s *string) string {
		if s == nil {
			return ""
		}
		return *s
	}
	active := map[string]pimInstance{}
	err := list(ctx, r, endpoints.EntraRoleAssignmentInstances, func(in instance) error {
		key := in.RoleAssignmentOriginID
		if key == "" {
			key = in.ID
		}
		active[key] = pimInstance{AssignmentType: in.AssignmentType, EndDateTime: end(in.EndDateTime)}
		return nil
	})
	if err != nil {
		return 0, err
	}
	var eligible []any
	err = list(ctx, r, endpoints.EntraRoleEligibilityInstances, func(in instance) error {
		eligible = append(eligible, store.EntraRoleAssignment{ID: in.ID, Kind: store.AssignmentEligible, PrincipalID: in.PrincipalID,
			RoleDefinitionID: in.RoleDefinitionID, DirectoryScopeID: in.DirectoryScopeID, EndDateTime: end(in.EndDateTime)})
		return nil
	})
	if err != nil {
		return 0, err
	}
	if err := r.opts.Sink.Insert(ctx, eligible...); err != nil {
		return 0, fmt.Errorf("%w: %w", errSink, err)
	}
	r.pim = active
	return len(eligible), nil
}

func collectEntraRoles(ctx context.Context, r *run) (int, error) {
	type definition struct {
		ID              string               `json:"id"`
		TemplateID      string               `json:"templateId"`
		DisplayName     string               `json:"displayName"`
		IsBuiltIn       bool                 `json:"isBuiltIn"`
		RolePermissions []rolePermissionJSON `json:"rolePermissions"`
	}
	type assignment struct {
		ID               string `json:"id"`
		PrincipalID      string `json:"principalId"`
		RoleDefinitionID string `json:"roleDefinitionId"`
		DirectoryScopeID string `json:"directoryScopeId"`
	}
	b := r.buffer(ctx)
	err := list(ctx, r, endpoints.EntraRoleDefinitions, func(d definition) error {
		recs := []any{store.EntraRoleDefinition{ID: d.ID, TemplateID: d.TemplateID, DisplayName: d.DisplayName, IsBuiltIn: d.IsBuiltIn}}
		if !d.IsBuiltIn {
			recs = append(recs, customRolePermissions(d.ID, d.RolePermissions)...)
		}
		return b.add(recs...)
	})
	if err != nil {
		return b.n, finish(b, err)
	}
	err = list(ctx, r, endpoints.EntraRoleAssignments, func(a assignment) error {
		rec := store.EntraRoleAssignment{ID: a.ID, Kind: store.AssignmentActive, PrincipalID: a.PrincipalID,
			RoleDefinitionID: a.RoleDefinitionID, DirectoryScopeID: a.DirectoryScopeID}
		if in, ok := r.pim[a.ID]; ok {
			rec.AssignmentType, rec.EndDateTime = in.AssignmentType, in.EndDateTime
		}
		return b.add(rec)
	})
	return b.n, finish(b, err)
}

// rolePermissionJSON is a unifiedRolePermission.
type rolePermissionJSON struct {
	AllowedResourceActions []string `json:"allowedResourceActions"`
	Condition              *string  `json:"condition"`
}

// customRolePermissions returns one record per distinct resource action of
// a custom Entra role. Graph says conditions are not supported for custom
// roles; a permission that has one anyway is left out rather than counted
// without it.
func customRolePermissions(roleID string, perms []rolePermissionJSON) []any {
	seen := map[string]bool{}
	var out []any
	for _, p := range perms {
		if p.Condition != nil && *p.Condition != "" {
			continue
		}
		for _, a := range p.AllowedResourceActions {
			if a == "" || seen[a] {
				continue
			}
			seen[a] = true
			out = append(out, store.EntraRolePermission{RoleDefinitionID: roleID, Action: a})
		}
	}
	return out
}
