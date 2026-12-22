package collect

import (
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/store"
)

func TestMAARequestRecord(t *testing.T) {
	user := func(id string) *identitySet { return &identitySet{User: &identity{ID: id}} }
	for _, tt := range []struct {
		name string
		in   operationApprovalRequest
		want store.MAAApprovalRequest
	}{
		{"approved", operationApprovalRequest{ID: "r1", RequestDateTime: "2026-12-01T10:00:00Z", LastModifiedDateTime: "2026-12-01T10:00:45Z",
			Requestor: user("u1"), Approver: user("u2"), Status: "approved", ApprovalJustification: "  OK  ", PolicyTypes: []string{"deviceWipe", "script"}},
			store.MAAApprovalRequest{ID: "r1", RequestorID: "u1", ApproverID: "u2", Status: "approved", Requested: "2026-12-01T10:00:00Z",
				DecisionSeconds: 45, JustificationLen: 2, JustificationHash: "2689367b205c16ce", PolicyTypes: "deviceWipe,script"}},
		// completed moves lastModifiedDateTime to when the operation ran.
		{"completed", operationApprovalRequest{ID: "r2", RequestDateTime: "2026-12-01T10:00:00Z", LastModifiedDateTime: "2026-12-01T12:00:00Z",
			Requestor: &identitySet{Application: &identity{ID: "app"}}, Approver: user("u2"), Status: "completed"},
			store.MAAApprovalRequest{ID: "r2", RequestorID: "app", ApproverID: "u2", Status: "completed", Requested: "2026-12-01T10:00:00Z", DecisionSeconds: -1}},
		{"pending", operationApprovalRequest{ID: "r3", Status: "needsApproval"},
			store.MAAApprovalRequest{ID: "r3", Status: "needsApproval", DecisionSeconds: -1}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := maaRequestRecord(tt.in)
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Errorf("got  %+v\nwant %+v", got, tt.want)
			}
		})
	}
	if _, err := maaRequestRecord(operationApprovalRequest{ID: "bad", RequestDateTime: "yesterday"}); err == nil {
		t.Error("bad requestDateTime: no error")
	}
}

func TestJustificationDigestNormalizes(t *testing.T) {
	n1, h1 := store.JustificationDigest("Checked  with   owner")
	n2, h2 := store.JustificationDigest("checked with owner ")
	if h1 != h2 || h1 == "" || n1 != 21 || n2 != 18 {
		t.Errorf("digests: %d %s, %d %s", n1, h1, n2, h2)
	}
	if n, h := store.JustificationDigest(" \t"); n != 0 || h != "" {
		t.Errorf("blank: %d %q", n, h)
	}
}
