package prooftest

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

// TestListsAreUsed checks that a test uses each list of cases of this package. The compiler accepts a list that no test uses, so a merge can
// disconnect many cases without an error.
func TestListsAreUsed(t *testing.T) {
	t.Parallel()
	names, err := filepath.Glob("*_test.go")
	if err != nil {
		t.Fatal(err)
	}
	var lists []string
	used := make(map[string]bool)
	for _, name := range names {
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			switch d := decl.(type) {
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					if value, ok := spec.(*ast.ValueSpec); ok && d.Tok == token.VAR {
						for _, name := range value.Names {
							if isList(name.Name) {
								lists = append(lists, name.Name)
							}
						}
					}
				}
			case *ast.FuncDecl:
				if isList(d.Name.Name) {
					lists = append(lists, d.Name.Name)
				}
				if strings.HasPrefix(d.Name.Name, "Test") {
					ast.Inspect(d.Body, func(n ast.Node) bool {
						if id, ok := n.(*ast.Ident); ok {
							used[id.Name] = true
						}
						return true
					})
				}
			}
		}
	}
	if len(lists) == 0 {
		t.Fatal("found no list of cases")
	}
	for _, list := range lists {
		if !used[list] {
			t.Errorf("no test uses the cases of %s", list)
		}
	}
}

// isList reports whether the declaration with the name is a list of cases, such as pathCases.
func isList(name string) bool { return strings.HasSuffix(name, "Cases") }
