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
	"cmp"
	"fmt"
	"go/token"
	"slices"
	"testing"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/analysistest"
)

// Result is the result of an analyzer on one package.
type Result struct {
	Pass        *analysis.Pass
	Diagnostics []analysis.Diagnostic
	Result      any
}

// Run applies an analyzer to the packages that the patterns name, and reports
// each difference from the "// want" comments to t. The directory and the
// comments have the format of analysistest.Run. The result has one element for
// each package, and one for each of its test variants.
//
// Run also checks that each fact survives gob encoding, and that the encoding
// is deterministic. A package that imports a fact gets the decoded copy.
func Run(t analysistest.Testing, dir string, a *analysis.Analyzer, patterns ...string) []*Result {
	if err := analysis.Validate([]*analysis.Analyzer{a}); err != nil {
		t.Errorf("%v", err)
		return nil
	}
	roots, err := load(dir, patterns)
	if err != nil {
		t.Errorf("loading %s: %v", patterns, err)
		return nil
	}

	var results []*Result
	for _, u := range roots {
		act := u.analyze(a)
		if act.err != nil {
			if tb, ok := t.(testing.TB); ok {
				for _, err := range u.allErrors() {
					tb.Log(err)
				}
			}
			t.Errorf("error analyzing %s@%s: %v", a, u.meta.ID, act.err)
			continue
		}
		check(t, dir, u, act)
		results = append(results, &Result{Pass: act.pass, Diagnostics: act.diagnostics, Result: act.result})
	}
	return results
}

// validateFixes checks that each edit of a fix is in one file, and that the edits
// do not overlap.
func validateFixes(fset *token.FileSet, d analysis.Diagnostic) error {
	for _, fix := range d.SuggestedFixes {
		edits := slices.Clone(fix.TextEdits)
		for i := range edits {
			if !edits[i].End.IsValid() {
				edits[i].End = edits[i].Pos
			}
			file := fset.File(edits[i].Pos)
			if file == nil || edits[i].End < edits[i].Pos || int(edits[i].End) > file.Base()+file.Size() {
				return fmt.Errorf("fix %q: the edit has no valid position", fix.Message)
			}
		}
		// An insertion can be at the start of a replacement.
		slices.SortStableFunc(edits, func(a, b analysis.TextEdit) int {
			return cmp.Or(cmp.Compare(a.Pos, b.Pos), cmp.Compare(a.End, b.End))
		})
		for i := 1; i < len(edits); i++ {
			if editsOverlap(edits[i-1], edits[i]) {
				return fmt.Errorf("fix %q: two edits overlap", fix.Message)
			}
		}
	}
	return nil
}

func editsOverlap(a, b analysis.TextEdit) bool {
	if a.Pos == a.End && b.Pos == b.End {
		return a.Pos == b.Pos
	}
	return a.Pos < b.End && b.Pos < a.End
}
