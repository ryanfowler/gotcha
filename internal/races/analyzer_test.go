package races_test

import (
	"path/filepath"
	"testing"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/races"
	"github.com/ryanfowler/gotcha/internal/report"
)

// diagOnly wraps a races analyzer so analysistest checks its diagnostics
// without requiring "// want" annotations for every exported RaceSummary fact.
func diagOnly(a *analysis.Analyzer) *analysis.Analyzer {
	return &analysis.Analyzer{
		Name:     a.Name + "_test",
		Doc:      a.Doc,
		Requires: []*analysis.Analyzer{a},
		Run: func(pass *analysis.Pass) (any, error) {
			for _, f := range pass.ResultOf[a].(*races.Result).Findings {
				pass.Report(analysis.Diagnostic{Pos: f.Pos, Message: f.Message})
			}
			return nil, nil
		},
	}
}

func testdata(t *testing.T) string {
	t.Helper()
	dir, err := filepath.Abs(filepath.Join("..", "..", "testdata"))
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

// TestPositives checks the races that must be reported.
func TestPositives(t *testing.T) {
	analysistest.Run(t, testdata(t), diagOnly(races.Analyzer), "races/positives")
}

// TestTraps checks code that looks like a race and is not: no
// diagnostics.
func TestTraps(t *testing.T) {
	analysistest.Run(t, testdata(t), diagOnly(races.Analyzer), "races/traps", "races/idle")
}

func TestMixedAtomic(t *testing.T) {
	analysistest.Run(t, testdata(t), diagOnly(races.Analyzer), "races/atomics")
}

func TestCrossPkg(t *testing.T) {
	analysistest.Run(t, testdata(t), diagOnly(races.Analyzer), "races/crosspkg/caller")
}

// TestIncludeTests checks that test files are skipped by default.
func TestIncludeTests(t *testing.T) {
	analysistest.Run(t, testdata(t), diagOnly(races.NewAnalyzer(races.Config{IncludeTests: true})), "races/tests")

	for _, r := range analysistest.Run(discard{t}, testdata(t), diagOnly(races.Analyzer), "races/tests") {
		if n := len(r.Diagnostics); n != 0 {
			t.Errorf("%s: %d diagnostics without IncludeTests, want 0", r.Pass.Pkg.Path(), n)
		}
	}
}

// TestRuleFilter checks that disabled rules emit no diagnostics.
func TestRuleFilter(t *testing.T) {
	noAtomics := races.NewAnalyzer(races.Config{Rules: map[string]bool{report.RuleGoroutineRace: true}})
	for _, r := range analysistest.Run(discard{t}, testdata(t), diagOnly(noAtomics), "races/atomics") {
		if n := len(r.Diagnostics); n != 0 {
			t.Errorf("%s: %d diagnostics with mixed-atomic-access disabled, want 0", r.Pass.Pkg.Path(), n)
		}
	}
}

// discard hides the "no diagnostic was reported" errors of a run whose
// diagnostics the test checks itself.
type discard struct{ *testing.T }

func (discard) Errorf(string, ...any) {}
