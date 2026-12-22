package bluebook

import (
	"fmt"
	"strings"
	"time"

	"github.com/danielguillaumont/ex-machina/internal/endpoints"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

// MAARequest is a resolved MAA request.
type MAARequest struct {
	ID, RequestorID, ApproverID, Status, Justification, PolicyType string
	Requested, Modified                                            time.Time
}

// maaRequests resolves Spec.MAARequests. Each request is one minute after
// the one before, so request times are distinct and ordered.
func (t *Tenant) maaRequests() error {
	n := 0
	for i, rs := range t.Spec.MAARequests {
		req, err := t.lookup(rs.Requestor)
		if err != nil {
			return fmt.Errorf("bluebook: maa_requests[%d] requestor: %w", i, err)
		}
		if req.Kind != refUser {
			return fmt.Errorf("bluebook: maa_requests[%d]: requestor %q is not a user", i, rs.Requestor)
		}
		var approver string
		if rs.Approver != "" {
			a, err := t.lookup(rs.Approver)
			if err != nil {
				return fmt.Errorf("bluebook: maa_requests[%d] approver: %w", i, err)
			}
			approver = a.ID
		}
		status, after, count, days, ptype := rs.Status, rs.DecidedAfter, rs.Count, rs.DaysAgo, rs.PolicyType
		if status == "" {
			status = "approved"
		}
		if after == 0 {
			after = 3600
		}
		if count == 0 {
			count = 1
		}
		if days == 0 {
			days = 7
		}
		if ptype == "" {
			ptype = "deviceAction"
		}
		for k := range count {
			n++
			just := strings.ReplaceAll(rs.Justification, "{n}", fmt.Sprint(k+1))
			at := t.AsOf.AddDate(0, 0, -days).Add(time.Duration(n) * time.Minute)
			mod := at.Add(time.Duration(after) * time.Second)
			if status == "completed" {
				mod = mod.Add(10 * time.Minute)
			}
			t.MAARequests = append(t.MAARequests, MAARequest{ID: guid(t.Spec.Name, "maarequest", fmt.Sprint(n)),
				RequestorID: req.ID, ApproverID: approver, Status: status,
				Justification: just, PolicyType: ptype, Requested: at, Modified: mod})
		}
	}
	return nil
}

// maaRequestRecords returns the records the collector derives.
func (t *Tenant) maaRequestRecords() []store.MAAApprovalRequest {
	out := make([]store.MAAApprovalRequest, 0, len(t.MAARequests))
	for _, q := range t.MAARequests {
		rec := store.MAAApprovalRequest{ID: q.ID, RequestorID: q.RequestorID, ApproverID: q.ApproverID, Status: q.Status,
			Requested: q.Requested.Format(time.RFC3339), DecisionSeconds: -1, PolicyTypes: q.PolicyType}
		if q.Status == "approved" || q.Status == "rejected" {
			rec.DecisionSeconds = int(q.Modified.Sub(q.Requested).Seconds())
		}
		rec.JustificationLen, rec.JustificationHash = store.JustificationDigest(q.Justification)
		out = append(out, rec)
	}
	return out
}

func (w *writer) maaRequests() {
	items := make([]obj, 0, len(w.t.MAARequests))
	for _, q := range w.t.MAARequests {
		requestor := obj{"user": obj{"id": q.RequestorID, "displayName": nil}}
		var approver any
		if q.ApproverID != "" {
			approver = obj{"user": obj{"id": q.ApproverID, "displayName": nil}}
		}
		items = append(items, obj{"@odata.type": "#microsoft.graph.operationApprovalRequest", "id": q.ID,
			"requestDateTime": q.Requested.Format(time.RFC3339), "expirationDateTime": q.Requested.AddDate(0, 0, 30).Format(time.RFC3339),
			"lastModifiedDateTime": q.Modified.Format(time.RFC3339), "requestor": requestor, "approver": approver,
			"status": q.Status, "requestJustification": "", "approvalJustification": q.Justification,
			"requiredOperationApprovalPolicyTypes": []string{q.PolicyType}})
	}
	w.list(endpoints.MAARequests, "", items)
}
