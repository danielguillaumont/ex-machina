package collect

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/danielguillaumont/ex-machina/internal/endpoints"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

// identitySet is the Graph identitySet: who made or decided a request.
type identitySet struct {
	User        *identity `json:"user"`
	Application *identity `json:"application"`
}

type identity struct {
	ID string `json:"id"`
}

func (s *identitySet) id() string {
	switch {
	case s == nil:
		return ""
	case s.User != nil && s.User.ID != "":
		return s.User.ID
	case s.Application != nil:
		return s.Application.ID
	}
	return ""
}

// operationApprovalRequest is the subset of the beta resource Ex Machina
// reads (intune-rbac-operationapprovalrequest).
type operationApprovalRequest struct {
	ID                    string       `json:"id"`
	RequestDateTime       string       `json:"requestDateTime"`
	LastModifiedDateTime  string       `json:"lastModifiedDateTime"`
	Requestor             *identitySet `json:"requestor"`
	Approver              *identitySet `json:"approver"`
	Status                string       `json:"status"`
	ApprovalJustification string       `json:"approvalJustification"`
	PolicyTypes           []string     `json:"requiredOperationApprovalPolicyTypes"`
}

// collectMAARequests reads the Multi Admin Approval request history. It is
// optional: a tenant that never used MAA, or a token without the
// permission, leaves the approval analytics empty.
func collectMAARequests(ctx context.Context, r *run) (int, error) {
	var recs []any
	err := list(ctx, r, endpoints.MAARequests, func(q operationApprovalRequest) error {
		rec, err := maaRequestRecord(q)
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

func maaRequestRecord(q operationApprovalRequest) (store.MAAApprovalRequest, error) {
	rec := store.MAAApprovalRequest{ID: q.ID, RequestorID: q.Requestor.id(), ApproverID: q.Approver.id(),
		Status: q.Status, DecisionSeconds: -1, PolicyTypes: strings.Join(q.PolicyTypes, ",")}
	var requested time.Time
	if q.RequestDateTime != "" {
		t, err := time.Parse(time.RFC3339, q.RequestDateTime)
		if err != nil {
			return rec, fmt.Errorf("approval request %s requestDateTime: %w", q.ID, err)
		}
		requested = t.UTC()
		rec.Requested = requested.Format(time.RFC3339)
	}
	// lastModifiedDateTime is the decision time only while the status is
	// the decision itself; "completed" moves it to when the operation ran.
	if (q.Status == "approved" || q.Status == "rejected") && q.LastModifiedDateTime != "" && !requested.IsZero() {
		t, err := time.Parse(time.RFC3339, q.LastModifiedDateTime)
		if err != nil {
			return rec, fmt.Errorf("approval request %s lastModifiedDateTime: %w", q.ID, err)
		}
		rec.DecisionSeconds = max(0, int(t.Sub(requested).Seconds()))
	}
	rec.JustificationLen, rec.JustificationHash = store.JustificationDigest(q.ApprovalJustification)
	return rec, nil
}
