package endpoints

import (
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/graphhttp"
)

func TestURL(t *testing.T) {
	got := GroupOwners.URL("a b")
	if got != "/v1.0/groups/a%20b/owners?$select=id" {
		t.Fatalf("URL = %q", got)
	}
	if got := Users.Relative(""); !strings.HasPrefix(got, "/users?$select=id,") || !strings.HasSuffix(got, "&$top=999") {
		t.Fatalf("Relative = %q", got)
	}
}

// TestEveryEndpointIsReadOnlyAndSourced checks each endpoint names its version
// and documentation, and that a GET to it passes the read-only allowlist.
func TestEveryEndpointIsReadOnlyAndSourced(t *testing.T) {
	seen := map[string]bool{}
	for _, e := range All() {
		if e.Version != V1 && e.Version != Beta {
			t.Errorf("%s: version %q", e.Path, e.Version)
		}
		if !strings.HasPrefix(e.Source, "https://learn.microsoft.com/") {
			t.Errorf("%s: source %q is not Microsoft Learn", e.Path, e.Source)
		}
		if strings.Contains(strings.ToLower(e.Path), "batch") {
			t.Errorf("%s: batch is not an endpoint", e.Path)
		}
		url := e.URL("00000000-0000-0000-0000-000000000001")
		if seen[url] {
			t.Errorf("%s listed twice", url)
		}
		seen[url] = true
		req, err := http.NewRequest(http.MethodGet, graphhttp.BaseURL+url, http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		if err := graphhttp.CheckRequest(req); err != nil {
			t.Errorf("%s refused: %v", url, err)
		}
	}
}

// TestPermissionsDocListsEveryEndpoint keeps docs/permissions.md in step with
// the calls the collectors actually make.
func TestPermissionsDocListsEveryEndpoint(t *testing.T) {
	raw, err := os.ReadFile("../../docs/permissions.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	for _, e := range All() {
		if !strings.Contains(doc, "`"+e.Path+"`") {
			t.Errorf("docs/permissions.md does not list %s", e.Path)
		}
	}
}
