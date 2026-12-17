package collect

import (
	"context"
	"fmt"
	"time"

	"github.com/danielguillaumont/ex-machina/internal/endpoints"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

// userSignIn is the part of a user that Ex Machina reads for sign-in age.
// Source: https://learn.microsoft.com/graph/api/resources/signinactivity?view=graph-rest-1.0
type userSignIn struct {
	ID              string `json:"id"`
	CreatedDateTime string `json:"createdDateTime"`
	SignInActivity  *struct {
		LastSuccessfulSignInDateTime     string `json:"lastSuccessfulSignInDateTime"`
		LastSignInDateTime               string `json:"lastSignInDateTime"`
		LastNonInteractiveSignInDateTime string `json:"lastNonInteractiveSignInDateTime"`
	} `json:"signInActivity"`
}

// collectSignIns reads when each user last signed in. Optional: it needs
// AuditLog.Read.All and Entra ID P1 or P2. Records are written only when
// every user was read.
func collectSignIns(ctx context.Context, r *run) (int, error) {
	now := r.opts.Now().UTC()
	var recs []any
	err := list(ctx, r, endpoints.UserSignIns, func(u userSignIn) error {
		rec, err := signInRecord(u, now)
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

func signInRecord(u userSignIn, now time.Time) (store.SignInActivity, error) {
	rec := store.SignInActivity{PrincipalID: u.ID, DaysIdle: -1}
	var latest time.Time
	if a := u.SignInActivity; a != nil {
		for _, s := range []string{a.LastSuccessfulSignInDateTime, a.LastSignInDateTime, a.LastNonInteractiveSignInDateTime} {
			if s == "" {
				continue
			}
			t, err := time.Parse(time.RFC3339, s)
			if err != nil {
				return rec, fmt.Errorf("user %s sign-in time: %w", u.ID, err)
			}
			if t.After(latest) {
				latest = t
			}
		}
	}
	from := latest
	if !latest.IsZero() {
		rec.LastSignIn = latest.UTC().Format(time.RFC3339)
	}
	if u.CreatedDateTime != "" {
		created, err := time.Parse(time.RFC3339, u.CreatedDateTime)
		if err != nil {
			return rec, fmt.Errorf("user %s createdDateTime: %w", u.ID, err)
		}
		rec.Created = created.UTC().Format(time.RFC3339)
		if from.IsZero() {
			from = created
		}
	}
	if !from.IsZero() {
		rec.DaysIdle = max(0, int(now.Sub(from).Hours()/24))
	}
	return rec, nil
}
