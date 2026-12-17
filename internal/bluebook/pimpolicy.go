package bluebook

import (
	"fmt"
	"strings"

	"github.com/danielguillaumont/ex-machina/internal/endpoints"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

// PIMPolicySpec sets what PIM requires to activate one Entra role. Roles
// not listed get the defaults below.
type PIMPolicySpec struct {
	Role     string `yaml:"role"` // Entra role key
	Approval bool   `yaml:"approval"`
	// Approvers are user or group keys.
	Approvers []string `yaml:"approvers"`
	// Activation lists enabled rules; nil means the default
	// [MultiFactorAuthentication, Justification].
	Activation  []string `yaml:"activation"`
	MaxDuration string   `yaml:"max_duration"` // default PT8H
	AuthContext string   `yaml:"auth_context"`
}

// pimDefault is what a role gets when the spec does not list it.
var pimDefault = PIMPolicySpec{Activation: []string{"MultiFactorAuthentication", "Justification"}, MaxDuration: "PT8H"}

// pimPolicies resolves one policy per Entra role.
func (t *Tenant) pimPolicies() error {
	if t.Spec.PIMPolicies == nil {
		return nil
	}
	set := map[string]PIMPolicySpec{}
	for _, ps := range t.Spec.PIMPolicies {
		if _, ok := t.roles[ps.Role]; !ok {
			return fmt.Errorf("bluebook: pim policy: unknown Entra role %q", ps.Role)
		}
		set[ps.Role] = ps
	}
	for _, r := range t.EntraRoles {
		ps, ok := set[r.Key]
		if !ok {
			ps = pimDefault
		}
		if ps.Activation == nil {
			ps.Activation = pimDefault.Activation
		}
		if ps.MaxDuration == "" {
			ps.MaxDuration = pimDefault.MaxDuration
		}
		p := store.PIMRolePolicy{RoleDefinitionID: r.ID, PolicyID: "DirectoryRole_" + t.TenantID + "_" + guid(t.Spec.Name, "pimpolicy", r.Key),
			ApprovalRequired: ps.Approval, ActivationRules: nonEmptyStrings(ps.Activation), MaxDuration: ps.MaxDuration, AuthContext: ps.AuthContext}
		for _, k := range ps.Approvers {
			ref, err := t.lookup(k)
			if err != nil {
				return fmt.Errorf("bluebook: pim policy %q: %w", r.Key, err)
			}
			switch ref.Kind {
			case refUser:
				p.Approvers = append(p.Approvers, "user:"+ref.ID)
			case refGroup:
				p.Approvers = append(p.Approvers, "group:"+ref.ID)
			default:
				return fmt.Errorf("bluebook: pim policy %q: approver %q is a %s", r.Key, k, ref.Kind)
			}
		}
		t.PIMPolicies = append(t.PIMPolicies, p)
	}
	return nil
}

func nonEmptyStrings(s []string) []string {
	if len(s) == 0 {
		return nil
	}
	return s
}

func (w *writer) pimPolicies() {
	if w.t.Spec.PIMPolicies == nil {
		w.forbidden(endpoints.RoleManagementPolicyAssignments, "RoleManagementPolicy.Read.Directory not granted")
		return
	}
	items := make([]obj, 0, len(w.t.PIMPolicies))
	for _, p := range w.t.PIMPolicies {
		approvers := []obj{}
		for _, a := range p.Approvers {
			kind, id, _ := strings.Cut(a, ":")
			if kind == "user" {
				approvers = append(approvers, obj{"@odata.type": "#microsoft.graph.singleUser", "userId": id, "description": nil, "isBackup": false})
			} else {
				approvers = append(approvers, obj{"@odata.type": "#microsoft.graph.groupMembers", "groupId": id, "description": nil, "isBackup": false})
			}
		}
		mode, stages := "NoApproval", []obj{}
		if p.ApprovalRequired {
			mode = "SingleStage"
			stages = append(stages, obj{"approvalStageTimeOutInDays": 1, "isApproverJustificationRequired": true,
				"escalationTimeInMinutes": 0, "primaryApprovers": approvers, "isEscalationEnabled": false, "escalationApprovers": []obj{}})
		}
		target := func(caller string) obj {
			return obj{"caller": caller, "operations": []string{"All"}, "level": "Assignment", "inheritableSettings": []string{}, "enforcedSettings": []string{}}
		}
		rules := []obj{
			{"@odata.type": "#microsoft.graph.unifiedRoleManagementPolicyExpirationRule", "id": "Expiration_EndUser_Assignment",
				"isExpirationRequired": true, "maximumDuration": p.MaxDuration, "target": target("EndUser")},
			{"@odata.type": "#microsoft.graph.unifiedRoleManagementPolicyEnablementRule", "id": "Enablement_EndUser_Assignment",
				"enabledRules": nonNil(p.ActivationRules), "target": target("EndUser")},
			{"@odata.type": "#microsoft.graph.unifiedRoleManagementPolicyApprovalRule", "id": "Approval_EndUser_Assignment",
				"setting": obj{"@odata.type": "microsoft.graph.approvalSettings", "isApprovalRequired": p.ApprovalRequired,
					"isApprovalRequiredForExtension": false, "isRequestorJustificationRequired": true, "approvalMode": mode, "approvalStages": stages},
				"target": target("EndUser")},
			{"@odata.type": "#microsoft.graph.unifiedRoleManagementPolicyAuthenticationContextRule", "id": "AuthenticationContext_EndUser_Assignment",
				"isEnabled": p.AuthContext != "", "claimValue": p.AuthContext, "target": target("EndUser")},
			{"@odata.type": "#microsoft.graph.unifiedRoleManagementPolicyEnablementRule", "id": "Enablement_Admin_Assignment",
				"enabledRules": []string{"Justification"}, "target": target("Admin")},
		}
		items = append(items, obj{"id": p.PolicyID + "_" + p.RoleDefinitionID, "policyId": p.PolicyID, "scopeId": "/", "scopeType": "DirectoryRole",
			"roleDefinitionId": p.RoleDefinitionID, "policy": obj{"id": p.PolicyID, "rules": rules}})
	}
	w.list(endpoints.RoleManagementPolicyAssignments, "", items)
}
