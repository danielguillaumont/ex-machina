package fedcred

import (
	"slices"
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/store"
)

func TestRead(t *testing.T) {
	gh := func(sub string) store.FederatedCredential {
		return store.FederatedCredential{Name: "c", Issuer: GitHubIssuer, Subject: sub}
	}
	tests := []struct {
		name   string
		c      store.FederatedCredential
		system string
		who    string
		weak   int
	}{
		{"pull request, names", gh("repo:bluebook/deploy:pull_request"), "GitHub Actions", "any workflow that a pull request in bluebook/deploy starts", 2},
		{"environment, immutable", gh("repo:bluebook@11/deploy@22:environment:Production"), "GitHub Actions",
			`workflows in bluebook/deploy that use the environment "Production"`, 0},
		{"environment, encoded colon", gh("repo:bluebook@11/deploy@22:environment:prod%3Aeu"), "GitHub Actions",
			`workflows in bluebook/deploy that use the environment "prod:eu"`, 0},
		{"environment, names", gh("repo:bluebook/deploy:environment:Production"), "GitHub Actions",
			`workflows in bluebook/deploy that use the environment "Production"`, 1},
		{"branch, immutable", gh("repo:bluebook@11/deploy@22:ref:refs/heads/main"), "GitHub Actions",
			`workflows in bluebook/deploy on branch "main"`, 1},
		{"tag", gh("repo:bluebook@11/deploy@22:ref:refs/tags/v1"), "GitHub Actions", `workflows in bluebook/deploy on tag "v1"`, 1},
		{"custom subject", gh("repository_id:22"), "GitHub Actions", `subject "repository_id:22"`, 1},
		{"unknown context", gh("repo:bluebook/deploy:job_workflow_ref:x"), "GitHub Actions", `subject "repo:bluebook/deploy:job_workflow_ref:x"`, 1},
		{"github expression", store.FederatedCredential{Issuer: GitHubIssuer, MatchingExpression: "claims['sub'] matches 'repo:bluebook/*'"},
			"GitHub Actions", `workflows matching the expression "claims['sub'] matches 'repo:bluebook/*'"`, 1},
		{"empty subject", store.FederatedCredential{Issuer: "https://gitlab.example.test"}, "gitlab.example.test", "an empty subject", 1},
		{"other issuer", store.FederatedCredential{Issuer: "https://issuer.example.test/oidc", Subject: "system:serviceaccount:ops:wiper"},
			"issuer.example.test", `subject "system:serviceaccount:ops:wiper"`, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Read(tt.c)
			if got.System != tt.system || got.Who != tt.who || len(got.Weak) != tt.weak {
				t.Errorf("Read = %+v, want system %q who %q and %d weak reasons", got, tt.system, tt.who, tt.weak)
			}
		})
	}
}

func TestReadPullRequestReasons(t *testing.T) {
	got := Read(store.FederatedCredential{Issuer: GitHubIssuer, Subject: "repo:bluebook/deploy:pull_request"})
	if !slices.ContainsFunc(got.Weak, func(s string) bool {
		return s == "a pull request workflow gets the token before any review, and no environment approval applies"
	}) {
		t.Errorf("weak = %q", got.Weak)
	}
}
