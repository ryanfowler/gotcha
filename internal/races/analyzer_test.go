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

// TestRuleFilter checks that disabled rules emit no diagnostics and that
// enabling only mixed-atomic-access still works on races/atomics.
func TestRuleFilter(t *testing.T) {
	noAtomics := races.NewAnalyzer(races.Config{Rules: map[string]bool{report.RuleGoroutineRace: true}})
	for _, r := range analysistest.Run(discard{t}, testdata(t), diagOnly(noAtomics), "races/atomics") {
		if n := len(r.Diagnostics); n != 0 {
			t.Errorf("%s: %d diagnostics with mixed-atomic-access disabled, want 0", r.Pass.Pkg.Path(), n)
		}
	}

	onlyAtomics := races.NewAnalyzer(races.Config{Rules: map[string]bool{report.RuleMixedAtomic: true}})
	analysistest.Run(t, testdata(t), diagOnly(onlyAtomics), "races/atomics")

	// A reassigned mutex pointer field must still be detected by findReassigned
	// when only mixed-atomic-access is enabled.
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"p/p.go": `package p

import (
	"sync"
	"sync/atomic"
)

type S struct {
	mu *sync.Mutex
	n  int64
}

func (s *S) Swap() { s.mu = new(sync.Mutex) }

func (s *S) Add() {
	s.mu.Lock()
	atomic.AddInt64(&s.n, 1)
	s.mu.Unlock()
}

func (s *S) Set() {
	s.mu.Lock()
	s.mu.Unlock()
	s.n = 1
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analysistest.Run(t, dir, diagOnly(onlyAtomics), "p")
}

// discard hides the "no diagnostic was reported" errors of a run whose
// diagnostics the test checks itself.
type discard struct{ *testing.T }

func (discard) Errorf(string, ...any) {}
