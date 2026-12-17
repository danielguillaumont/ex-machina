package bluebook

import (
	"time"

	"github.com/danielguillaumont/ex-machina/internal/endpoints"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

// AsOfFile holds a fixture's collection time, RFC 3339. Replay collection
// measures sign-in ages from it, so they do not change as days pass.
const AsOfFile = "as-of.txt"

// signIns returns the sign-in activity records the collector derives.
func (t *Tenant) signIns() []store.SignInActivity {
	if !t.Spec.SignIns {
		return nil
	}
	out := make([]store.SignInActivity, 0, len(t.Users))
	for _, u := range t.Users {
		rec := store.SignInActivity{PrincipalID: u.ID, Created: u.Created.Format(time.RFC3339), DaysIdle: -1}
		from := u.Created
		if !u.LastSignIn.IsZero() {
			rec.LastSignIn = u.LastSignIn.Format(time.RFC3339)
			from = u.LastSignIn
		}
		rec.DaysIdle = max(0, int(t.AsOf.Sub(from).Hours()/24))
		out = append(out, rec)
	}
	return out
}

func (w *writer) signIns() {
	if !w.t.Spec.SignIns {
		w.forbidden(endpoints.UserSignIns, "AuditLog.Read.All not granted")
		return
	}
	items := make([]obj, 0, len(w.t.Users))
	for _, u := range w.t.Users {
		var last any
		if !u.LastSignIn.IsZero() {
			last = u.LastSignIn.Format(time.RFC3339)
		}
		items = append(items, obj{"id": u.ID, "createdDateTime": u.Created.Format(time.RFC3339),
			"signInActivity": obj{"lastSignInDateTime": last, "lastSignInRequestId": nil,
				"lastNonInteractiveSignInDateTime": nil, "lastNonInteractiveSignInRequestId": nil,
				"lastSuccessfulSignInDateTime": last, "lastSuccessfulSignInRequestId": nil}})
	}
	w.list(endpoints.UserSignIns, "", items)
}
