package foureyes

import (
	"slices"
	"sort"

	"github.com/danielguillaumont/ex-machina/internal/condaccess"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

// conditionalAccess fills the MFA fields of each takeover.
func (r *Result) conditionalAccess(snap *store.Snapshot) {
	r.ConditionalAccessCollected = len(snap.ConditionalAccess) > 0
	if !r.ConditionalAccessCollected {
		return
	}
	idx := condaccess.New(snap)
	registered := map[string]bool{}
	for _, m := range snap.AuthMethods {
		registered[m.UserID] = m.IsMfaRegistered
	}
	for i := range r.Takeovers {
		x := &r.Takeovers[i]
		var names []string
		for _, id := range x.Approvers {
			ps := idx.Covering(id)
			if len(ps) == 0 {
				continue
			}
			x.MFACovered = append(x.MFACovered, id)
			names = append(names, ps...)
			if registered[id] {
				x.MFARegistered = append(x.MFARegistered, id)
			}
		}
		sort.Strings(names)
		x.MFAPolicies = slices.Compact(names)
	}
}
