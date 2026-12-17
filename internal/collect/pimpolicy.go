package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/danielguillaumont/ex-machina/internal/endpoints"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

// pimPolicyAssignment is the part of a unifiedRoleManagementPolicyAssignment
// that Ex Machina reads, with its policy and rules expanded.
// Source: https://learn.microsoft.com/graph/api/policyroot-list-rolemanagementpolicyassignments?view=graph-rest-1.0
type pimPolicyAssignment struct {
	PolicyID         string `json:"policyId"`
	RoleDefinitionID string `json:"roleDefinitionId"`
	Policy           *struct {
		Rules []json.RawMessage `json:"rules"`
	} `json:"policy"`
}

// pimRule holds the fields of the rules Ex Machina reads. Rule IDs and
// shapes come from "Update rules in PIM" on Learn:
// https://learn.microsoft.com/graph/how-to-pim-update-rules
type pimRule struct {
	ID      string `json:"id"`
	Setting *struct {
		IsApprovalRequired bool `json:"isApprovalRequired"`
		ApprovalStages     []struct {
			PrimaryApprovers []struct {
				ODataType string `json:"@odata.type"`
				UserID    string `json:"userId"`
				GroupID   string `json:"groupId"`
			} `json:"primaryApprovers"`
		} `json:"approvalStages"`
	} `json:"setting"`
	EnabledRules    []string `json:"enabledRules"`
	MaximumDuration string   `json:"maximumDuration"`
	// TODO(verify): the authentication context rule's fields (V-033).
	IsEnabled  bool   `json:"isEnabled"`
	ClaimValue string `json:"claimValue"`
}

// collectPIMPolicies reads, for every Entra role, what PIM requires to
// activate it. Optional: it needs RoleManagementPolicy.Read.Directory and,
// like the rest of PIM, Entra ID P2. Records are written only when every
// policy was read.
func collectPIMPolicies(ctx context.Context, r *run) (int, error) {
	var recs []any
	err := list(ctx, r, endpoints.RoleManagementPolicyAssignments, func(a pimPolicyAssignment) error {
		rec, err := pimRecord(a)
		if err != nil {
			return err
		}
		recs = append(recs, rec)
		return nil
	})
	if err != nil {
		return 0, err
	}
	b := r.buffer(ctx)
	return len(recs), finish(b, b.add(recs...))
}

func pimRecord(a pimPolicyAssignment) (store.PIMRolePolicy, error) {
	rec := store.PIMRolePolicy{RoleDefinitionID: a.RoleDefinitionID, PolicyID: a.PolicyID}
	if a.Policy == nil {
		return rec, fmt.Errorf("role management policy %s: rules not expanded", a.PolicyID)
	}
	for _, raw := range a.Policy.Rules {
		var r pimRule
		if err := json.Unmarshal(raw, &r); err != nil {
			return rec, fmt.Errorf("role management policy %s: %w", a.PolicyID, err)
		}
		switch r.ID {
		case "Approval_EndUser_Assignment":
			if r.Setting == nil {
				continue
			}
			rec.ApprovalRequired = r.Setting.IsApprovalRequired
			for _, st := range r.Setting.ApprovalStages {
				for _, ap := range st.PrimaryApprovers {
					switch {
					case ap.UserID != "":
						rec.Approvers = append(rec.Approvers, "user:"+ap.UserID)
					case ap.GroupID != "":
						rec.Approvers = append(rec.Approvers, "group:"+ap.GroupID)
					default:
						rec.Approvers = append(rec.Approvers, strings.TrimPrefix(ap.ODataType, "#"))
					}
				}
			}
		case "Enablement_EndUser_Assignment":
			rec.ActivationRules = nonEmpty(r.EnabledRules)
		case "Expiration_EndUser_Assignment":
			rec.MaxDuration = r.MaximumDuration
		case "AuthenticationContext_EndUser_Assignment":
			if r.IsEnabled {
				rec.AuthContext = r.ClaimValue
			}
		}
	}
	rec.Approvers = nonEmpty(rec.Approvers)
	return rec, nil
}
