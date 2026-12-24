package analyzertest_test

import (
	"fmt"
	"go/ast"
	"go/types"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/tools/go/analysis"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
)

// bad is a fact for each function with "Bad" in its name.
type bad struct{ Name string }

func (*bad) AFact()           {}
func (b *bad) String() string { return "bad " + b.Name }

// badCalls reports each call of a function that has the fact bad.
var badCalls = &analysis.Analyzer{
	Name:      "badcalls",
	Doc:       "reports calls of functions with Bad in the name",
	FactTypes: []analysis.Fact{new(bad)},
	Run: func(pass *analysis.Pass) (any, error) {
		for _, obj := range pass.TypesInfo.Defs {
			if fn, ok := obj.(*types.Func); ok && strings.Contains(fn.Name(), "Bad") {
				pass.ExportObjectFact(fn, &bad{fn.Name()})
			}
		}
		for _, f := range pass.Files {
			ast.Inspect(f, func(n ast.Node) bool {
				if id, ok := n.(*ast.Ident); ok {
					if fn, ok := pass.TypesInfo.Uses[id].(*types.Func); ok && pass.ImportObjectFact(fn, new(bad)) {
						pass.Reportf(id.Pos(), "use of %s", fn.Name())
					}
				}
				return true
			})
		}
		return nil, nil
	},
}

// recorder keeps the errors that Run reports.
type recorder struct{ errs []string }

func (r *recorder) Errorf(format string, args ...any) {
	r.errs = append(r.errs, fmt.Sprintf(format, args...))
}

func run(t *testing.T, a *analysis.Analyzer, p string) []string {
	t.Helper()
	dir := t.TempDir()
	for name, src := range map[string]string{
		"p/p.go":     p,
		"dep/dep.go": "package dep\n\nfunc IsBad() {}\n",
	} {
		file := filepath.Join(dir, "src", name)
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	r := new(recorder)
	analyzertest.Run(r, dir, a, "p")
	slices.Sort(r.errs)
	return r.errs
}

func TestRun(t *testing.T) {
	for _, tc := range []struct {
		name, src string
		want      []string // a part of each error
	}{
		{name: "all match", src: `package p

import "dep"

func Bad() {} // want Bad:"^bad Bad$"

func F() {
	dep.IsBad() // want "use of IsBad"
	// want +1 "use of Bad"
	Bad()
}
`},
		{name: "a diagnostic without a comment", src: "package p\n\nimport \"dep\"\n\nfunc F() { dep.IsBad() }\n",
			want: []string{"p/p.go:5: unexpected diagnostic: use of IsBad"}},
		{name: "a comment without a diagnostic", src: "package p\n\nfunc F() {} // want \"x\"\n",
			want: []string{"p/p.go:3: no match for diagnostic"}},
		{name: "a different diagnostic", src: "package p\n\nimport \"dep\"\n\nfunc F() { dep.IsBad() } // want \"other\"\n",
			want: []string{"p/p.go:5: no match for diagnostic", "p/p.go:5: unexpected diagnostic"}},
		{name: "one comment for two diagnostics", src: "package p\n\nimport \"dep\"\n\nfunc F() { dep.IsBad(); dep.IsBad() } // want \"use\"\n",
			want: []string{"unexpected diagnostic"}},
		{name: "a fact without a comment", src: "package p\n\nfunc Bad() {}\n",
			want: []string{"p/p.go:3: unexpected fact of Bad: bad Bad"}},
		{name: "a comment that is not correct", src: "package p\n\nfunc F() {} // want x\n",
			want: []string{"in 'want' comment"}},
		{name: "a type error", src: "package p\n\nvar x int = \"\"\n",
			want: []string{"the package has errors"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := run(t, badCalls, tc.src)
			if !slices.EqualFunc(got, tc.want, strings.Contains) {
				t.Errorf("errors %q, want %q", got, tc.want)
			}
		})
	}
}

// lossy loses its field in gob, because the field is not exported.
type lossy struct{ Kept, lost int }

func (*lossy) AFact() {}

// TestImportedFactIsDecoded checks that another package sees only what the
// encoding of a fact keeps.
func TestImportedFactIsDecoded(t *testing.T) {
	var got lossy
	run(t, &analysis.Analyzer{
		Name:      "lossy",
		Doc:       "exports a fact that gob does not keep",
		FactTypes: []analysis.Fact{new(lossy)},
		Run: func(pass *analysis.Pass) (any, error) {
			switch pass.Pkg.Path() {
			case "dep":
				pass.ExportPackageFact(&lossy{Kept: 1, lost: 2})
			case "p":
				pass.ImportPackageFact(pass.Pkg.Imports()[0], &got)
			}
			return nil, nil
		},
	}, "package p\n\nimport _ \"dep\"\n")
	if want := (lossy{Kept: 1}); got != want {
		t.Errorf("imported %+v, want %+v", got, want)
	}
}

// TestNoFactTypes checks that an analyzer without fact types finds no facts in
// its dependencies.
func TestNoFactTypes(t *testing.T) {
	ran := false
	errs := run(t, &analysis.Analyzer{
		Name: "nofacts",
		Doc:  "looks for facts without fact types",
		Run: func(pass *analysis.Pass) (any, error) {
			ran = true
			dep := pass.Pkg.Imports()[0]
			if pass.ImportPackageFact(dep, new(bad)) || pass.ImportObjectFact(dep.Scope().Lookup("IsBad"), new(bad)) ||
				len(pass.AllObjectFacts())+len(pass.AllPackageFacts()) > 0 {
				t.Error("found a fact")
			}
			return nil, nil
		},
	}, "package p\n\nimport _ \"dep\"\n")
	if !ran || len(errs) > 0 {
		t.Errorf("ran = %t, errors %q", ran, errs)
	}
}

// TestStandardLibraryOnce checks that two runs share the standard library.
func TestStandardLibraryOnce(t *testing.T) {
	runs := make(map[string]int)
	a := &analysis.Analyzer{
		Name:      "count",
		Doc:       "counts the packages",
		FactTypes: []analysis.Fact{new(bad)},
		Run: func(pass *analysis.Pass) (any, error) {
			if path := pass.Pkg.Path(); path == "errors" || path == "p" {
				runs[path]++
			}
			return nil, nil
		},
	}
	for range 2 {
		if errs := run(t, a, "package p\n\nimport _ \"errors\"\n"); len(errs) > 0 {
			t.Fatal(errs)
		}
	}
	if runs["errors"] != 1 || runs["p"] != 2 {
		t.Errorf("runs %v, want errors one time and p two times", runs)
	}
}
