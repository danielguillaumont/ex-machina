// Package fedcred reads a federated identity credential and says which
// outside workloads it lets in, and how strong the gate in front of it is
// (ADR-028). It only parses stored values; it never calls the issuer.
package fedcred

import (
	"net/url"
	"strconv"
	"strings"

	"github.com/danielguillaumont/ex-machina/internal/store"
)

// GitHubIssuer is the issuer of GitHub Actions OIDC tokens.
// Source: https://docs.github.com/en/actions/reference/security/oidc
const GitHubIssuer = "https://token.actions.githubusercontent.com"

// Trust is one credential, read.
type Trust struct {
	Credential string // credential name
	System     string // "GitHub Actions", or the issuer host
	// Who names the workloads the credential admits, in plain words.
	Who string
	// Weak lists why the gate is weak. Empty means the gate is as narrow as
	// the subject format allows.
	Weak []string
}

// Read classifies one credential.
func Read(c store.FederatedCredential) Trust {
	t := Trust{Credential: c.Name, System: host(c.Issuer)}
	if c.Subject == "" && c.MatchingExpression == "" {
		t.Who = "an empty subject"
		t.Weak = append(t.Weak, "the subject is empty, which may be a flexible credential Ex Machina could not read (V-032)")
		return t
	}
	if c.Issuer == GitHubIssuer {
		t.System = "GitHub Actions"
		readGitHub(&t, c)
		return t
	}
	switch {
	case c.MatchingExpression != "":
		t.Who = "tokens matching the expression " + quote(c.MatchingExpression)
		t.Weak = append(t.Weak, "a matching expression admits every subject it matches")
	default:
		t.Who = "subject " + quote(c.Subject)
	}
	return t
}

// readGitHub reads the documented GitHub subject formats:
//
//	repo:ORG/REPO:environment:NAME
//	repo:ORG/REPO:pull_request
//	repo:ORG/REPO:ref:refs/heads/BRANCH
//	repo:ORG/REPO:ref:refs/tags/TAG
//
// ORG and REPO are names, or name@ID in the immutable format.
func readGitHub(t *Trust, c store.FederatedCredential) {
	if c.MatchingExpression != "" {
		t.Who = "workflows matching the expression " + quote(c.MatchingExpression)
		t.Weak = append(t.Weak, "a matching expression admits every repository, branch or event it matches")
		return
	}
	rest, ok := strings.CutPrefix(c.Subject, "repo:")
	repo, ctx, ok2 := strings.Cut(rest, ":")
	if !ok || !ok2 {
		t.Who = "subject " + quote(c.Subject)
		t.Weak = append(t.Weak, "the subject is a customized format Ex Machina does not read; check which workflows produce it")
		return
	}
	immutable := strings.Contains(repo, "@")
	name := repoName(repo)
	switch {
	case ctx == "pull_request":
		t.Who = "any workflow that a pull request in " + name + " starts"
		t.Weak = append(t.Weak, "a pull request workflow gets the token before any review, and no environment approval applies")
	case strings.HasPrefix(ctx, "environment:"):
		env := strings.TrimPrefix(ctx, "environment:")
		if v, err := url.PathUnescape(env); err == nil { // GitHub writes ":" as %3A
			env = v
		}
		t.Who = "workflows in " + name + " that use the environment " + quote(env)
	case strings.HasPrefix(ctx, "ref:refs/heads/"):
		t.Who = "workflows in " + name + " on branch " + quote(strings.TrimPrefix(ctx, "ref:refs/heads/"))
		t.Weak = append(t.Weak, "no environment, so no required reviewer can stop the job")
	case strings.HasPrefix(ctx, "ref:refs/tags/"):
		t.Who = "workflows in " + name + " on tag " + quote(strings.TrimPrefix(ctx, "ref:refs/tags/"))
		t.Weak = append(t.Weak, "no environment, so no required reviewer can stop the job")
	default:
		t.Who = "subject " + quote(c.Subject)
		t.Weak = append(t.Weak, "the subject is a customized format Ex Machina does not read; check which workflows produce it")
		return
	}
	if !immutable {
		t.Weak = append(t.Weak, "the subject uses repository names, so a renamed or recreated repository can match it")
	}
}

// repoName drops immutable IDs: "org@1/repo@2" -> "org/repo".
func repoName(repo string) string {
	owner, name, _ := strings.Cut(repo, "/")
	owner, _, _ = strings.Cut(owner, "@")
	name, _, _ = strings.Cut(name, "@")
	return owner + "/" + name
}

func host(issuer string) string {
	u, err := url.Parse(issuer)
	if err != nil || u.Host == "" {
		return issuer
	}
	return u.Host
}

func quote(s string) string { return strconv.Quote(s) }
