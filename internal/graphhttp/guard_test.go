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
		ast.Inspect(f, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if id, ok := sel.X.(*ast.Ident); ok && id.Name == httpName && forbiddenHTTP[sel.Sel.Name] {
				t.Errorf("%s: uses http.%s; send Graph requests through internal/graphhttp only",
					fset.Position(sel.Pos()), sel.Sel.Name)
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
