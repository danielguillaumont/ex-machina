package findings

import (
	"fmt"
	"slices"
	"sort"

	"github.com/danielguillaumont/ex-machina/internal/store"
)

// Thresholds for the approval-history findings (ADR-033). They are
// deliberately conservative: a finding needs a pattern, not one fast click.
const (
	// stampMinApprovals is how many approvals an approver needs before
	// EXM-F-018 judges them.
	stampMinApprovals = 5
	// stampMedianSeconds: a median decision time under this is a rubber
	// stamp (EXM-F-018).
	stampMedianSeconds = 120
	// stampBoilerplateShare: this share of approvals or more with a blank
	// or repeated justification is a rubber stamp (EXM-F-018).
	stampBoilerplateShare = 0.8
	// carrierMinApprovals is how many approvals the tenant needs before
	// EXM-F-019 judges concentration.
	carrierMinApprovals = 10
	// carrierShare: one approver with this share of all approvals or more
	// carries the second key alone (EXM-F-019).
	carrierShare = 0.8
	// pairMinApprovals: two approvers who each approved at least this many
	// of the other's requests trade approvals (EXM-F-020).
	pairMinApprovals = 3
)

// Four Eyes findings from the MAA request history.
const (
	FourEyesRubberStamp  = "EXM-F-018"
	FourEyesOneApprover  = "EXM-F-019"
	FourEyesApprovalPair = "EXM-F-020"
)

// ApprovalHistory summarizes the tenant's MAA request history. It is nil
// when the history was not collected or is empty.
type ApprovalHistory struct {
	Requests int `json:"requests"`
	Approved int `json:"approved"` // approved or completed
	Rejected int `json:"rejected"`
	Open     int `json:"open"`  // needsApproval
	Other    int `json:"other"` // canceled, expired or unknown status
	// From and To are the first and last request times (RFC 3339).
	From      string          `json:"from"`
	To        string          `json:"to"`
	Approvers []ApproverStats `json:"approvers"`
}

// ApproverStats is one approver's record, most approvals first.
type ApproverStats struct {
	Approver   string `json:"approver"`
	ApproverID string `json:"approverId"`
	Approved   int    `json:"approved"`
	Rejected   int    `json:"rejected"`
	// MedianSeconds is the median time from request to decision over the
	// requests whose decision time is known; -1 when none is.
	MedianSeconds int `json:"medianSeconds"`
	// Boilerplate counts approvals whose justification is blank or the
	// same text as another of this approver's approvals.
	Boilerplate int `json:"boilerplate"`
	// Share is this approver's share of all approvals, 0 to 1.
	Share float64 `json:"share"`
}

func approved(status string) bool { return status == "approved" || status == "completed" }

// approvalHistory builds the summary from the snapshot.
func approvalHistory(snap *store.Snapshot, name func(string) string) *ApprovalHistory {
	if len(snap.MAARequests) == 0 {
		return nil
	}
	h := &ApprovalHistory{Requests: len(snap.MAARequests)}
	type acc struct {
		approved, rejected int
		times              []int
		blank              int
		hashes             map[string]int
	}
	by := map[string]*acc{}
	for _, q := range snap.MAARequests {
		if h.From == "" || (q.Requested != "" && q.Requested < h.From) {
			h.From = q.Requested
		}
		if q.Requested > h.To {
			h.To = q.Requested
		}
		switch {
		case approved(q.Status):
			h.Approved++
		case q.Status == "rejected":
			h.Rejected++
		case q.Status == "needsApproval":
			h.Open++
		default:
			h.Other++
		}
		if q.ApproverID == "" || (!approved(q.Status) && q.Status != "rejected") {
			continue
		}
		a := by[q.ApproverID]
		if a == nil {
			a = &acc{hashes: map[string]int{}}
			by[q.ApproverID] = a
		}
		if q.DecisionSeconds >= 0 {
			a.times = append(a.times, q.DecisionSeconds)
		}
		if q.Status == "rejected" {
			a.rejected++
			continue
		}
		a.approved++
		if q.JustificationHash == "" {
			a.blank++
		} else {
			a.hashes[q.JustificationHash]++
		}
	}
	for id, a := range by {
		s := ApproverStats{Approver: name(id), ApproverID: id, Approved: a.approved, Rejected: a.rejected, MedianSeconds: median(a.times),
			Boilerplate: a.blank}
		for _, n := range a.hashes {
			if n > 1 {
				s.Boilerplate += n
			}
		}
		if h.Approved > 0 {
			s.Share = float64(a.approved) / float64(h.Approved)
		}
		h.Approvers = append(h.Approvers, s)
	}
	sort.Slice(h.Approvers, func(i, j int) bool {
		a, b := h.Approvers[i], h.Approvers[j]
		if a.Approved != b.Approved {
			return a.Approved > b.Approved
		}
		return a.Approver < b.Approver
	})
	return h
}

// median returns the lower median of xs, or -1 when xs is empty.
func median(xs []int) int {
	if len(xs) == 0 {
		return -1
	}
	s := slices.Clone(xs)
	slices.Sort(s)
	return s[(len(s)-1)/2]
}

// EXM-F-018 and EXM-F-019: what the approval history says about the
// second key.
func (d *deriver) approvals(h *ApprovalHistory) {
	if h == nil {
		return
	}
	for _, s := range h.Approvers {
		if s.Approved < stampMinApprovals {
			continue
		}
		fast := s.MedianSeconds >= 0 && s.MedianSeconds < stampMedianSeconds
		boiler := float64(s.Boilerplate) >= stampBoilerplateShare*float64(s.Approved)
		if !fast && !boiler {
			continue
		}
		f := d.principalFinding(s.ApproverID)
		var why string
		switch {
		case fast && boiler:
			why = fmt.Sprintf("The median time from request to decision was %s, and %d of %d approvals had no justification or reused the same text.",
				seconds(s.MedianSeconds), s.Boilerplate, s.Approved)
		case fast:
			why = fmt.Sprintf("The median time from request to decision was %s.", seconds(s.MedianSeconds))
		default:
			why = fmt.Sprintf("%d of %d approvals had no justification or reused the same text.", s.Boilerplate, s.Approved)
		}
		f.Detail = fmt.Sprintf("%s approved %d Multi Admin Approval %s and rejected %d. %s An attacker's request would likely be approved the same way.",
			f.Principal, s.Approved, plural(s.Approved, "request", "requests"), s.Rejected, why)
		d.add(FourEyesRubberStamp, f)
	}
	if h.Approved < carrierMinApprovals || len(h.Approvers) == 0 {
		return
	}
	top := h.Approvers[0]
	if top.Share < carrierShare {
		return
	}
	f := d.principalFinding(top.ApproverID)
	f.Detail = fmt.Sprintf("%s made %d of the tenant's %d Multi Admin Approval approvals (%.0f%%). Whoever takes over that one account holds the second key for almost every request.",
		f.Principal, top.Approved, h.Approved, 100*top.Share)
	d.add(FourEyesOneApprover, f)
}

// approvalPairs is EXM-F-020: two people who each approved at least
// pairMinApprovals of the other's requests. One finding per pair, on the
// one whose name sorts first, with the other as the target.
func (d *deriver) approvalPairs(snap *store.Snapshot) {
	type key struct{ requestor, approver string }
	n := map[key]int{}
	for _, q := range snap.MAARequests {
		if approved(q.Status) && q.RequestorID != "" && q.ApproverID != "" && q.RequestorID != q.ApproverID {
			n[key{q.RequestorID, q.ApproverID}]++
		}
	}
	seen := map[key]bool{}
	for k, ab := range n {
		ba := n[key{k.approver, k.requestor}]
		if ab < pairMinApprovals || ba < pairMinApprovals {
			continue
		}
		a, b := k.approver, k.requestor // a approved ab of b's requests
		if d.name(a) > d.name(b) {
			a, b, ab, ba = b, a, ba, ab
		}
		if seen[key{a, b}] {
			continue
		}
		seen[key{a, b}] = true
		f := d.principalFinding(a)
		f.Target = d.name(b)
		f.Detail = fmt.Sprintf("%s approved %d of %s's Multi Admin Approval requests, and %s approved %d of %s's. "+
			"The two hold both keys for each other: whoever controls both accounts can request and approve a destructive action with no one else involved.",
			f.Principal, ab, f.Target, f.Target, ba, f.Principal)
		d.add(FourEyesApprovalPair, f)
	}
}

// seconds prints a count of seconds as "45 seconds", "3 minutes" or "2 hours".
func seconds(s int) string {
	switch {
	case s < 120:
		return fmt.Sprintf("%d %s", s, plural(s, "second", "seconds"))
	case s < 2*3600:
		return fmt.Sprintf("%d minutes", s/60)
	default:
		return fmt.Sprintf("%d hours", s/3600)
	}
}
