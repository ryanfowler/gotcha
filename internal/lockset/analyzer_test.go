package lockset_test

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/tools/go/analysis"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/lockset"
)

// dump reports the lockset result as diagnostics, so that fixtures can
// state the expected lock set of every field access with "// want".
//
//	<read|write> <Type.field> held<locks>[ maybe<locks>][ ambiguous][ once][ private][ atomic]
//	summary <func>: <LockSummary>      (only if the summary is not empty)
//	outlier: <callee> requires <lock> (<holders>/<total>)
var dump = &analysis.Analyzer{
	Name:     "locksetdump",
	Doc:      "reports lockset results for tests",
	Requires: []*analysis.Analyzer{lockset.Analyzer},
	Run: func(pass *analysis.Pass) (any, error) {
		res := pass.ResultOf[lockset.Analyzer].(*lockset.Result)
		for _, fi := range res.Funcs {
			if fi.Fn.Parent() == nil {
				var parts []string
				if s := fi.Summary.String(); s != "none" {
					parts = append(parts, s)
				}
				if len(fi.Entry.Locks) > 0 {
					parts = append(parts, fmt.Sprintf("requires[%s]", fi.Entry.Locks))
				}
				if len(parts) > 0 {
					pass.Reportf(fi.Fn.Pos(), "summary %s: %s", fi.Fn.Name(), strings.Join(parts, " "))
				}
			}
			for _, t := range fi.Touches {
				var flags strings.Builder
				for _, f := range []struct {
					on   bool
					name string
				}{{t.Ambiguous, "ambiguous"}, {t.Once, "once"}, {t.Private, "private"}, {t.Atomic, "atomic"}} {
					if f.on {
						flags.WriteString(" " + f.name)
					}
				}
				maybe := ""
				if len(t.Maybe) > 0 {
					maybe = fmt.Sprintf(" maybe<%s>", t.Maybe)
				}
				pass.Reportf(t.Pos, "%s %s held<%s>%s%s", t.Kind, t.Field, t.Locks, maybe, flags.String())
			}
		}
		for _, o := range res.Outliers {
			pass.Reportf(o.Site.Instr.Pos(), "outlier: %s requires %s (%d/%d)",
				o.Callee.Name(), o.Lock, o.Holders, o.Total)
		}
		for key := range res.DynamicLockTypes {
			if obj := pass.Pkg.Scope().Lookup(key.TypeName); obj != nil && key.PkgPath == pass.Pkg.Path() {
				pass.Reportf(obj.Pos(), "dynamic locks in %s", key.TypeName)
			}
		}
		return nil, nil
	},
}

func testdata(t *testing.T) string {
	t.Helper()
	dir, err := filepath.Abs(filepath.Join("..", "..", "testdata"))
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestLockSets(t *testing.T) {
	t.Parallel()
	analyzertest.Run(t, testdata(t), dump, "lockset/basic")
}

// TestCrossPackage checks that lock effects and wrapper locks of another
// package arrive through LockSummary facts.
func TestCrossPackage(t *testing.T) {
	analyzertest.Run(t, testdata(t), dump, "lockset/cross")
}

// TestFacts checks the exported facts themselves.
func TestFacts(t *testing.T) {
	analyzertest.Run(t, testdata(t), lockset.Analyzer, "lockset/dep")
}

func Example_dumpFormat() {
	fmt.Println("write Store.n held<p0.mu:X>")
	// Output: write Store.n held<p0.mu:X>
}

// TestPatterns checks the idioms that need possibly-held locks, per-lock
// effects, and explicit unknown contexts.
func TestPatterns(t *testing.T) {
	analyzertest.Run(t, testdata(t), dump, "lockset/patterns")
}
