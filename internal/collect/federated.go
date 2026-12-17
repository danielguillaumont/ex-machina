package collect

import (
	"context"
	"errors"

	"github.com/danielguillaumont/ex-machina/internal/endpoints"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

// federatedCredential is the part of a federatedIdentityCredential that Ex
// Machina reads.
// Source: https://learn.microsoft.com/graph/api/resources/federatedidentitycredential?view=graph-rest-1.0
type federatedCredential struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Issuer    string   `json:"issuer"`
	Subject   string   `json:"subject"`
	Audiences []string `json:"audiences"`
	// Set instead of subject on a flexible credential (preview).
	// TODO(verify): whether v1.0 returns it (V-032).
	ClaimsMatchingExpression *struct {
		Value string `json:"value"`
	} `json:"claimsMatchingExpression"`
}

// collectFederatedCredentials reads the federated identity credentials of
// every application the apps collector listed. Optional: a tenant where it
// fails still has a usable snapshot, only without EXM-R-011. Records are
// written only when every application was read.
func collectFederatedCredentials(ctx context.Context, r *run) (int, error) {
	if !r.appsListed {
		return 0, errors.New("applications were not listed")
	}
	var recs []any
	err := perObject(ctx, r, endpoints.ApplicationFederatedCredentials, r.appObjectIDs, func(appID string, items []federatedCredential) error {
		for _, c := range items {
			rec := store.FederatedCredential{ApplicationID: appID, ID: c.ID, Name: c.Name, Issuer: c.Issuer,
				Subject: c.Subject, Audiences: nonEmpty(c.Audiences)}
			if e := c.ClaimsMatchingExpression; e != nil {
				rec.MatchingExpression = e.Value
			}
			recs = append(recs, rec)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	b := r.buffer(ctx)
	return len(recs), finish(b, b.add(recs...))
}
