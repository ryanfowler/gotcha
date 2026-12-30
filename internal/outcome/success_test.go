package outcome

import (
	"testing"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/facts"
)

// TestSuccessWithoutFunction checks the answers for a call about which the first question comes from a view without a function. The search for
// the ways of Remove asks this question: only the knowledge about the way shows that the variable x holds the error of check. The search had a
// panic for the parameter name. The answer must also not be the one for a view that knows the arguments of Remove.
func TestSuccessWithoutFunction(t *testing.T) {
	t.Parallel()
	dir := analyzertest.WriteFiles(t, map[string]string{"p/p.go": `package p

import (
	"errors"
	"os"
)

var errEmpty = errors.New("empty")

func check(name string) error {
	if name == "" { return errEmpty }
	return nil
}

func Remove(name string) error {
	var x any = check(name)
	if x != nil { return errEmpty }
	if name == "x" { return nil }
	if name == "x" { return nil }
	return os.Remove(name)
}
`})
	asked := false
	analyzertest.Run(t, dir, &analysis.Analyzer{
		Name:     "testsuccess",
		Doc:      "asks if a call can succeed",
		Requires: []*analysis.Analyzer{Analyzer},
		Run: func(pass *analysis.Pass) (any, error) {
			f := &pass.ResultOf[Analyzer].(*Results).failures
			fn := f.r.prog.SSA.Pkg.Func("Remove")
			var call *ssa.CallCommon
			for _, instr := range fn.Blocks[0].Instrs {
				if c, ok := instr.(*ssa.Call); ok {
					call = &c.Call
				}
			}
			if _, asked = f.called[successOfCall{call: call}]; !asked {
				t.Error("the analysis did not ask without a function: the test does not examine the case")
			}
			if !f.ask().canSucceed(call) {
				t.Error("the call cannot succeed with an unknown argument")
			}
			for _, fulfils := range []bool{false, true} {
				w := &view{f: f, fn: fn, allows: func(facts.FailureNeed) bool { return fulfils }}
				if got := w.canSucceed(call); got != fulfils {
					t.Errorf("the call can succeed: got %t, want %t", got, fulfils)
				}
			}
			return nil, nil
		},
	}, "p")
}

// TestFindSuccessCache checks that findSuccess keeps its earlier answers, ignores them when refused is not empty, and stores nothing if a
// search panics, as when the work limit stops it.
func TestFindSuccessCache(t *testing.T) {
	t.Parallel()
	dir := analyzertest.WriteFiles(t, map[string]string{"p/p.go": `package p

import "errors"

var errBad = errors.New("bad")

func Check(a, b bool) error {
	if a { return errBad }
	if b { return errBad }
	return nil
}
`})
	analyzertest.Run(t, dir, &analysis.Analyzer{
		Name:     "testfindsuccesscache",
		Doc:      "checks the cache of findSuccess",
		Requires: []*analysis.Analyzer{Analyzer},
		Run: func(pass *analysis.Pass) (any, error) {
			f := &pass.ResultOf[Analyzer].(*Results).failures
			fn := f.r.prog.SSA.Pkg.Func("Check")
			key := successKey{fn: fn, exact: true}
			w := f.ask()
			panicked := false
			func() {
				defer func() { panicked = recover() != nil }()
				w.findSuccess(fn, func(facts.FailureNeed) bool { panic("the analysis needs too much work") })
			}()
			if !panicked {
				t.Fatal("the search did not panic")
			}
			if len(f.found[key]) != 0 {
				t.Fatalf("a panic stored %d entries, want 0", len(f.found[key]))
			}
			if w.findSuccess(fn, func(facts.FailureNeed) bool { return false }) {
				t.Error("Check succeeded when no condition was allowed")
			}
			if !w.findSuccess(fn, func(facts.FailureNeed) bool { return true }) {
				t.Error("Check did not succeed when all conditions were allowed")
			}
			if len(f.found[key]) != 2 {
				t.Fatalf("got %d stored entries, want 2", len(f.found[key]))
			}
			// A call with the same answers hits the cache and keeps the entry count.
			if !w.findSuccess(fn, func(facts.FailureNeed) bool { return true }) {
				t.Error("cached Check did not succeed")
			}
			if len(f.found[key]) != 2 {
				t.Fatalf("cache hit added an entry: got %d, want 2", len(f.found[key]))
			}
			// A view with refused calls does not store an entry.
			wRefused := f.ask()
			wRefused.refused = map[*ssa.CallCommon]bool{nil: true}
			wRefused.findSuccess(fn, func(facts.FailureNeed) bool { return false })
			if len(f.found[key]) != 2 {
				t.Fatalf("refused view stored an entry: got %d, want 2", len(f.found[key]))
			}
			return nil, nil
		},
	}, "p")
}
