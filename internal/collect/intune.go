package collect

import (
	"context"

	"github.com/danielguillaumont/ex-machina/internal/endpoints"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

// Intune RBAC, scope tags, managed device scope tags and MAA are beta-only
// (docs/research/graph-endpoints.md §7, §8, §10).

type resourceAction struct {
	AllowedResourceActions    []string `json:"allowedResourceActions"`
	NotAllowedResourceActions []string `json:"notAllowedResourceActions"`
}

type rolePermission struct {
	Actions         []string         `json:"actions"` // deprecated
	ResourceActions []resourceAction `json:"resourceActions"`
}

// appendUnique appends the strings of add not already in seen, keeping order.
func appendUnique(dst []string, seen map[string]bool, add []string) []string {
	for _, s := range add {
		if !seen[s] {
			seen[s] = true
			dst = append(dst, s)
		}
	}
	return dst
}

func collectIntuneRBAC(ctx context.Context, r *run) (int, error) {
	type definition struct {
		ID                      string `json:"id"`
		DisplayName             string `json:"displayName"`
		IsBuiltIn               bool   `json:"isBuiltIn"`
		IsBuiltInRoleDefinition bool   `json:"isBuiltInRoleDefinition"`
		// The beta docs describe both properties identically and do not
		// say which is populated, so both are read and merged.
		// TODO(verify): which one real responses fill (research §7 item 6).
		RolePermissions []rolePermission `json:"rolePermissions"`
		Permissions     []rolePermission `json:"permissions"`
	}
	type assignment struct {
		ID              string   `json:"id"`
		DisplayName     string   `json:"displayName"`
		Members         []string `json:"members"`
		ScopeMembers    []string `json:"scopeMembers"`
		ResourceScopes  []string `json:"resourceScopes"`
		ScopeType       string   `json:"scopeType"`
		RoleScopeTagIDs []string `json:"roleScopeTagIds"`
	}
	b := r.buffer(ctx)
	var defIDs []string
	err := list(ctx, r, endpoints.IntuneRoleDefinitions, func(d definition) error {
		defIDs = append(defIDs, d.ID)
		var allowed, denied []string
		seenA, seenD := map[string]bool{}, map[string]bool{}
		for _, p := range append(d.RolePermissions, d.Permissions...) {
			for _, ra := range p.ResourceActions {
				allowed = appendUnique(allowed, seenA, ra.AllowedResourceActions)
				denied = appendUnique(denied, seenD, ra.NotAllowedResourceActions)
			}
			allowed = appendUnique(allowed, seenA, p.Actions)
		}
		return b.add(store.IntuneRoleDefinition{ID: d.ID, DisplayName: d.DisplayName, IsBuiltIn: d.IsBuiltIn || d.IsBuiltInRoleDefinition,
			AllowedActions: nonEmpty(allowed), NotAllowedActions: nonEmpty(denied)})
	})
	if err != nil {
		return b.n, finish(b, err)
	}

	// The assignment resource has no roleDefinitionId, so the join comes
	// from listing each definition's assignments.
	roleOf := map[string]string{}
	err = perObject(ctx, r, endpoints.IntuneRoleDefinitionAssignments, defIDs, func(defID string, objs []directoryObject) error {
		for _, o := range objs {
			roleOf[o.ID] = defID
		}
		return nil
	})
	if err != nil {
		return b.n, finish(b, err)
	}

	err = list(ctx, r, endpoints.IntuneRoleAssignments, func(a assignment) error {
		role, ok := roleOf[a.ID]
		if !ok {
			r.log.Warn("Intune role assignment not listed under any role definition", "assignment", a.ID)
		}
		return b.add(store.IntuneRoleAssignment{ID: a.ID, RoleDefinitionID: role, DisplayName: a.DisplayName,
			Members: nonEmpty(a.Members), ScopeMembers: nonEmpty(a.ScopeMembers), ResourceScopes: nonEmpty(a.ResourceScopes),
			ScopeType: a.ScopeType, ScopeTagIDs: nonEmpty(a.RoleScopeTagIDs)})
	})
	return b.n, finish(b, err)
}

func collectScopeTags(ctx context.Context, r *run) (int, error) {
	type tag struct {
		ID          string `json:"id"`
		DisplayName string `json:"displayName"`
		IsBuiltIn   bool   `json:"isBuiltIn"`
	}
	b := r.buffer(ctx)
	err := list(ctx, r, endpoints.IntuneScopeTags, func(t tag) error {
		return b.add(store.ScopeTag{ID: t.ID, DisplayName: t.DisplayName, IsBuiltIn: t.IsBuiltIn})
	})
	return b.n, finish(b, err)
}

// collectDevices streams managed devices page by page, with no per-device
// calls, so 100k+ devices stay cheap (BUILD_PLAN.md §1.6).
func collectDevices(ctx context.Context, r *run) (int, error) {
	type device struct {
		ID                     string   `json:"id"`
		DeviceName             string   `json:"deviceName"`
		OperatingSystem        string   `json:"operatingSystem"`
		ManagedDeviceOwnerType string   `json:"managedDeviceOwnerType"`
		RoleScopeTagIDs        []string `json:"roleScopeTagIds"`
		AzureADDeviceID        string   `json:"azureADDeviceId"`
		DeviceEnrollmentType   string   `json:"deviceEnrollmentType"`
		UserID                 *string  `json:"userId"`
	}
	b := r.buffer(ctx)
	err := list(ctx, r, endpoints.ManagedDevices, func(d device) error {
		rec := store.ManagedDevice{ID: d.ID, DeviceName: d.DeviceName, OperatingSystem: d.OperatingSystem,
			OwnerType: d.ManagedDeviceOwnerType, ScopeTagIDs: nonEmpty(d.RoleScopeTagIDs),
			AzureADDeviceID: d.AzureADDeviceID, EnrollmentType: d.DeviceEnrollmentType}
		if d.UserID != nil {
			rec.UserID = *d.UserID
		}
		return b.add(rec)
	})
	return b.n, finish(b, err)
}

// collectEntraDevices reads Entra device objects. Group membership lists
// devices by object ID; managed devices carry the Entra deviceId, so this
// table joins the two.
// TODO(verify): managedDevice.azureADDeviceId equals device.deviceId (V-010).
func collectEntraDevices(ctx context.Context, r *run) (int, error) {
	type device struct {
		ID       string `json:"id"`
		DeviceID string `json:"deviceId"`
	}
	b := r.buffer(ctx)
	err := list(ctx, r, endpoints.Devices, func(d device) error {
		return b.add(store.EntraDevice{ID: d.ID, DeviceID: d.DeviceID})
	})
	return b.n, finish(b, err)
}

// collectMAA reads Multi Admin Approval access policies. Exclusions are not
// exposed in Graph; they come from an optional user-supplied file (M5).
func collectMAA(ctx context.Context, r *run) (int, error) {
	type policy struct {
		ID             string `json:"id"`
		DisplayName    string `json:"displayName"`
		PolicyType     string `json:"policyType"`
		PolicyPlatform string `json:"policyPlatform"`
		PolicySet      *struct {
			PolicyType     string `json:"policyType"`
			PolicyPlatform string `json:"policyPlatform"`
		} `json:"policySet"`
		ApproverGroupIDs []string `json:"approverGroupIds"`
	}
	b := r.buffer(ctx)
	err := list(ctx, r, endpoints.MAAPolicies, func(p policy) error {
		rec := store.MAAPolicy{ID: p.ID, DisplayName: p.DisplayName, PolicyType: p.PolicyType,
			PolicyPlatform: p.PolicyPlatform, ApproverGroupIDs: nonEmpty(p.ApproverGroupIDs)}
		if p.PolicySet != nil {
			if rec.PolicyType == "" {
				rec.PolicyType = p.PolicySet.PolicyType
			}
			if rec.PolicyPlatform == "" {
				rec.PolicyPlatform = p.PolicySet.PolicyPlatform
			}
		}
		for _, g := range p.ApproverGroupIDs {
			r.approverGroups[g] = true
		}
		return b.add(rec)
	})
	return b.n, finish(b, err)
}

// collectAuthMethods reads MFA registration. Optional: it needs
// AuditLog.Read.All and Entra ID P1 or P2. Records are written only when the
// whole report was read, so a skipped collector leaves no partial data.
func collectAuthMethods(ctx context.Context, r *run) (int, error) {
	type detail struct {
		ID                string   `json:"id"`
		IsMfaRegistered   bool     `json:"isMfaRegistered"`
		MethodsRegistered []string `json:"methodsRegistered"`
	}
	var recs []any
	err := list(ctx, r, endpoints.UserRegistrationDetails, func(d detail) error {
		recs = append(recs, store.AuthMethods{UserID: d.ID, IsMfaRegistered: d.IsMfaRegistered, MethodsRegistered: nonEmpty(d.MethodsRegistered)})
		return nil
	})
	if err != nil {
		return 0, err
	}
	b := r.buffer(ctx)
	return len(recs), finish(b, b.add(recs...))
}
