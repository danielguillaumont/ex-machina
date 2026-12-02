package graphhttp

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// forbiddenHTTP lists net/http identifiers that send requests or build a
// client. Outside this package they would bypass the read-only allowlist.
var forbiddenHTTP = map[string]bool{
	"NewRequest":            true,
	"NewRequestWithContext": true,
	"Get":                   true,
	"Head":                  true,
	"Post":                  true,
	"PostForm":              true,
	"DefaultClient":         true,
	"DefaultTransport":      true,
	"Client":                true,
	"Transport":             true,
}

// httpExceptions are the only files outside this package that may send
// HTTP requests, and why. They are not Graph traffic. Each may use only
// http.MethodGet, and never the default client or transport. ADR-016.
var httpExceptions = map[string]string{
	"internal/auth/github_oidc.go": "GitHub Actions OIDC token endpoint for --auth github-oidc (GET only, not Graph)",
}

// guardExceptions may name http.Transport and http.DefaultTransport only to
// install a transport that refuses every dial. They send nothing, so every
// other forbidden name stays forbidden.
var guardExceptions = map[string]string{
	"internal/nonet/nonet.go": "unit-test guard: replaces http.DefaultTransport with one that refuses every dial",
}

// TestNoHTTPOutsideGraphhttp parses every non-test Go file in the module and
// fails if code outside internal/graphhttp uses net/http to send requests.
// All Graph traffic must go through graphhttp.Client, whose allowlist refuses
// writes. This guards hard rule 1 against future changes.
func TestNoHTTPOutsideGraphhttp(t *testing.T) {
	root := filepath.Join("..", "..")
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("module root not found: %v", err)
	}
	self, err := filepath.Abs(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	checked := 0
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case "node_modules", ".git", "site", "dist", "testdata":
				return filepath.SkipDir
			}
			abs, _ := filepath.Abs(path)
			if abs == self {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		checked++
		httpName := ""
		for _, imp := range f.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			if p == "net/http" {
				httpName = "http"
				if imp.Name != nil {
					httpName = imp.Name.Name
				}
			}
		}
		if httpName == "" {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		_, excepted := httpExceptions[filepath.ToSlash(rel)]
		_, guard := guardExceptions[filepath.ToSlash(rel)]
		ast.Inspect(f, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			id, ok := sel.X.(*ast.Ident)
			if !ok || id.Name != httpName {
				return true
			}
			name := sel.Sel.Name
			switch {
			case excepted && strings.HasPrefix(name, "Method") && name != "MethodGet":
				t.Errorf("%s: uses http.%s; %s may send GET requests only", fset.Position(sel.Pos()), name, rel)
			case excepted && (name == "DefaultClient" || name == "DefaultTransport" || name == "Post" || name == "PostForm" || name == "Head" || name == "Get"):
				t.Errorf("%s: uses http.%s; %s must build its own client and send GET with a context", fset.Position(sel.Pos()), name, rel)
			case guard && (name == "Transport" || name == "DefaultTransport"):
			case !excepted && forbiddenHTTP[name]:
				t.Errorf("%s: uses http.%s; send Graph requests through internal/graphhttp only",
					fset.Position(sel.Pos()), name)
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if checked == 0 {
		t.Fatal("guard checked no files; the walk is broken")
	}
}

// TestHTTPExceptionsExist keeps the exception list honest: every excepted
// file exists, so a renamed file cannot leave a stale hole.
func TestHTTPExceptionsExist(t *testing.T) {
	for rel := range mergeKeys(httpExceptions, guardExceptions) {
		if _, err := os.Stat(filepath.Join("..", "..", filepath.FromSlash(rel))); err != nil {
			t.Errorf("HTTP exception %s: %v", rel, err)
		}
	}
}

func mergeKeys(ms ...map[string]string) map[string]bool {
	out := map[string]bool{}
	for _, m := range ms {
		for k := range m {
			out[k] = true
		}
	}
	return out
}
