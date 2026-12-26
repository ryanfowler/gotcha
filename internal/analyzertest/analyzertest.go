// Package analyzertest runs an analyzer on test packages and compares the
// diagnostics and facts with the "// want" comments of the source.
//
// It replaces analysistest.Run, which loads and analyzes the standard library
// again for each call, and which encodes each fact again for each import. Here,
// all the calls in one process share the standard library: its syntax, its
// types, and the results and facts of each analyzer. A test then pays only for
// its own packages.
//
// As in package driver, an analyzer gets the syntax of a package only if it
// requires engine.Syntax.
package analyzertest

import (
	"path/filepath"
	"testing"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/analysistest"
)

// Result is the result of an analyzer on one package.
type Result struct {
	Pass        *analysis.Pass
	Diagnostics []analysis.Diagnostic
	Result      any

	unit *unit
}

// WriteFiles writes the files of a GOPATH into a temporary directory and
// returns its path. It fails t on an error and removes the directory when t
// finishes.
func WriteFiles(t testing.TB, files map[string]string) string {
	t.Helper()
	dir, cleanup, err := analysistest.WriteFiles(files)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cleanup)
	return dir
}

// Run applies an analyzer to the packages that the patterns name, and reports
// each difference from the "// want" comments to t. The directory and the
// comments have the format of analysistest.Run. The result has one element for
// each package, and one for each of its test variants.
//
// Run extends that format. Options in braces can come after the regular
// expression of a diagnostic:
//
//	x++ // want "x is written" {category:"data-race" related-2:"goroutine" related:"read"}
//
// The category option is the exact category of the diagnostic. Each related
// option is a regular expression for the message of an element of the related
// information. The related options must match different elements in sequence, and
// the diagnostic can have more elements. An offset such as related-2 also gives
// the line of the element. It counts from the line of the diagnostic, in the same
// file.
//
// Run also checks that each fact survives gob encoding, and that the encoding
// is deterministic. A package that imports a fact gets the decoded copy.
//
// If the result has findings, Run checks that they do not need the names that the author of the code selected; see
// checkNames.
func Run(t analysistest.Testing, dir string, a *analysis.Analyzer, patterns ...string) []*Result {
	if h, ok := t.(interface{ Helper() }); ok {
		h.Helper()
	}
	if err := analysis.Validate([]*analysis.Analyzer{a}); err != nil {
		t.Errorf("%v", err)
		return nil
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		t.Errorf("resolving %s: %v", dir, err)
		return nil
	}
	dir = abs
	roots, err := load(dir, patterns)
	if err != nil {
		t.Errorf("loading %s: %v", patterns, err)
		return nil
	}

	failed := &failures{Testing: t}
	var results []*Result
	for _, u := range roots {
		act := u.analyze(a)
		if act.err != nil {
			if tb, ok := t.(testing.TB); ok {
				for _, err := range u.allErrors() {
					tb.Log(err)
				}
			}
			failed.Errorf("error analyzing %s@%s: %v", a, u.meta.ID, act.err)
			continue
		}
		check(failed, dir, u, act)
		results = append(results, &Result{Pass: act.pass, Diagnostics: act.diagnostics, Result: act.result, unit: u})
	}
	if !failed.any {
		checkNames(t, dir, a, results, patterns)
	}
	return results
}

// failures reports the errors to Testing, and tells whether there are any.
type failures struct {
	analysistest.Testing
	any bool
}

func (f *failures) Errorf(format string, args ...any) {
	f.any = true
	f.Testing.Errorf(format, args...)
}
