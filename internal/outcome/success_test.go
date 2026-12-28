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
