package findings

import (
	"fmt"
	"strings"
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/reach"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

// history builds n decided requests for one approver.
func history(approver, status string, n, seconds int, just func(int) string) []store.MAAApprovalRequest {
	var out []store.MAAApprovalRequest
	for i := range n {
		q := store.MAAApprovalRequest{ID: fmt.Sprintf("%s-%s-%d", approver, status, i), ApproverID: approver, Status: status,
			Requested: fmt.Sprintf("2026-12-%02dT10:00:00Z", i+1), DecisionSeconds: seconds}
		q.JustificationLen, q.JustificationHash = store.JustificationDigest(just(i))
		out = append(out, q)
	}
	return out
}

func unique(i int) string { return fmt.Sprintf("Ticket INC-%d checked with the owner", i) }
func same(int) string     { return "ok" }

func approvalFindings(t *testing.T, qs []store.MAAApprovalRequest) []Finding {
	d := &deriver{cat: mustCatalog(t), names: map[string]string{}, res: &reach.Result{}}
	d.approvals(approvalHistory(&store.Snapshot{MAARequests: qs}, d.name))
	return d.out
}

func TestApprovalHistoryThresholds(t *testing.T) {
	ids := func(fs []Finding) string {
		var s []string
		for _, f := range fs {
			s = append(s, f.ID+":"+f.Principal)
		}
		return strings.Join(s, ",")
	}
	for _, tt := range []struct {
		name string
		qs   []store.MAAApprovalRequest
		want string
	}{
		{"fast", append(history("a", "approved", 5, 119, unique), history("b", "approved", 5, 3600, unique)...), "EXM-F-018:a"},
		{"two minutes is not fast", append(history("a", "approved", 5, 120, unique), history("b", "approved", 5, 3600, unique)...), ""},
		{"boilerplate", append(history("a", "approved", 5, 3600, same), history("b", "approved", 5, 3600, unique)...), "EXM-F-018:a"},
		{"too few to judge", append(history("a", "approved", 4, 10, same), history("b", "approved", 4, 3600, unique)...), ""},
		{"rejections are not approvals", append(history("a", "rejected", 6, 10, same), history("b", "approved", 4, 3600, unique)...), ""},
		{"one approver at 80%", append(history("a", "approved", 8, 3600, unique), history("b", "approved", 2, 3600, unique)...), "EXM-F-019:a"},
		{"one approver under 80%", append(history("a", "approved", 7, 3600, unique), history("b", "approved", 3, 3600, unique)...), ""},
		{"under 10 approvals", history("a", "approved", 9, 3600, unique), ""},
		{"completed counts, untimed", history("a", "completed", 10, -1, unique), "EXM-F-019:a"},
		{"none", nil, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := ids(approvalFindings(t, tt.qs)); got != tt.want {
				t.Errorf("findings = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestApprovalHistorySummary(t *testing.T) {
	qs := append(history("a", "approved", 3, 30, same), history("a", "rejected", 1, 90, unique)...)
	qs = append(qs, store.MAAApprovalRequest{ID: "p", Status: "needsApproval", Requested: "2026-11-30T09:00:00Z", DecisionSeconds: -1},
		store.MAAApprovalRequest{ID: "x", Status: "expired", Requested: "2026-12-09T09:00:00Z", DecisionSeconds: -1})
	h := approvalHistory(&store.Snapshot{MAARequests: qs}, func(id string) string { return "name-" + id })
	if h.Requests != 6 || h.Approved != 3 || h.Rejected != 1 || h.Open != 1 || h.Other != 1 ||
		h.From != "2026-11-30T09:00:00Z" || h.To != "2026-12-09T09:00:00Z" || len(h.Approvers) != 1 {
		t.Fatalf("history = %+v", h)
	}
	a := h.Approvers[0]
	if a.Approver != "name-a" || a.Approved != 3 || a.Rejected != 1 || a.MedianSeconds != 30 || a.Boilerplate != 3 || a.Share != 1 {
		t.Errorf("approver = %+v", a)
	}
	if approvalHistory(&store.Snapshot{}, nil) != nil {
		t.Error("empty history is not nil")
	}
	if median(nil) != -1 || median([]int{5, 1, 9, 3}) != 3 {
		t.Error("median")
	}
	for s, want := range map[int]string{45: "45 seconds", 1: "1 second", 600: "10 minutes", 7200: "2 hours"} {
		if got := seconds(s); got != want {
			t.Errorf("seconds(%d) = %q, want %q", s, got, want)
		}
	}
}
