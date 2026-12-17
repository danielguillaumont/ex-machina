package collect

import (
	"testing"
	"time"
)

func TestSignInRecord(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	type act = struct {
		LastSuccessfulSignInDateTime     string `json:"lastSuccessfulSignInDateTime"`
		LastSignInDateTime               string `json:"lastSignInDateTime"`
		LastNonInteractiveSignInDateTime string `json:"lastNonInteractiveSignInDateTime"`
	}
	cases := []struct {
		name string
		u    userSignIn
		last string
		idle int
	}{
		{"latest of three", userSignIn{ID: "u", CreatedDateTime: "2025-01-01T00:00:00Z", SignInActivity: &act{
			LastSuccessfulSignInDateTime: "2026-09-01T00:00:00Z", LastSignInDateTime: "2026-08-01T00:00:00Z",
			LastNonInteractiveSignInDateTime: "2026-11-21T12:00:00Z"}}, "2026-11-21T12:00:00Z", 9},
		{"never, from created", userSignIn{ID: "u", CreatedDateTime: "2026-08-03T00:00:00Z"}, "", 120},
		{"nothing known", userSignIn{ID: "u"}, "", -1},
	}
	for _, c := range cases {
		got, err := signInRecord(c.u, now)
		if err != nil || got.LastSignIn != c.last || got.DaysIdle != c.idle {
			t.Errorf("%s: %+v (%v), want last %q idle %d", c.name, got, err, c.last, c.idle)
		}
	}
	if _, err := signInRecord(userSignIn{ID: "u", CreatedDateTime: "yesterday"}, now); err == nil {
		t.Error("bad createdDateTime accepted")
	}
}
