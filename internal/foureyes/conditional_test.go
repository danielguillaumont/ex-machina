package foureyes

import (
	"reflect"
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/store"
)

func mfaPolicy(mod func(*store.ConditionalAccessPolicy)) store.ConditionalAccessPolicy {
	p := store.ConditionalAccessPolicy{ID: "p", DisplayName: "P", State: "enabled", IncludeUsers: []string{"All"},
		IncludeApplications: []string{"All"}, ClientAppTypes: []string{"all"}, Operator: "OR", BuiltInControls: []string{"mfa"}}
	if mod != nil {
		mod(&p)
	}
	return p
}

func TestConditionalAccessFillsTakeovers(t *testing.T) {
	snap := &store.Snapshot{
		ConditionalAccess: []store.ConditionalAccessPolicy{
			mfaPolicy(func(p *store.ConditionalAccessPolicy) { p.DisplayName, p.IncludeUsers = "B", []string{"ann", "bob"} }),
			mfaPolicy(func(p *store.ConditionalAccessPolicy) {
				p.ID, p.DisplayName, p.IncludeUsers = "q", "A", []string{"ann"}
			}),
			mfaPolicy(func(p *store.ConditionalAccessPolicy) { p.ID, p.DisplayName, p.State = "r", "Off", "disabled" }),
		},
		AuthMethods: []store.AuthMethods{{UserID: "ann", IsMfaRegistered: true}, {UserID: "bob"}},
	}
	r := &Result{Takeovers: []Takeover{{Approvers: []string{"ann", "bob", "cid"}}}}
	r.conditionalAccess(snap)
	x := r.Takeovers[0]
	if !r.ConditionalAccessCollected {
		t.Error("not collected")
	}
	if want := []string{"ann", "bob"}; !reflect.DeepEqual(x.MFACovered, want) {
		t.Errorf("covered = %v, want %v", x.MFACovered, want)
	}
	if want := []string{"ann"}; !reflect.DeepEqual(x.MFARegistered, want) {
		t.Errorf("registered = %v, want %v", x.MFARegistered, want)
	}
	if want := []string{"A", "B"}; !reflect.DeepEqual(x.MFAPolicies, want) {
		t.Errorf("policies = %v, want %v", x.MFAPolicies, want)
	}

	empty := &Result{Takeovers: []Takeover{{Approvers: []string{"ann"}}}}
	empty.conditionalAccess(&store.Snapshot{})
	if empty.ConditionalAccessCollected || empty.Takeovers[0].MFACovered != nil {
		t.Errorf("no policies read, got %+v", empty)
	}
}
