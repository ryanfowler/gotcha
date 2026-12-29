package outcome

import (
	"go/token"
	"slices"
	"testing"

	"golang.org/x/tools/go/analysis"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/facts"
)

// TestStopConditions checks the conditions of functions that call themselves or each other with exchanged arguments. Each round of the search
// finds the same conditions in a different order. The search had no end.
func TestStopConditions(t *testing.T) {
	t.Parallel()
	dir := analyzertest.WriteFiles(t, map[string]string{"p/p.go": `package p

func Walk(first, second bool, n int) {
	if n > 0 { Walk(second, first, n-1) }
	if first { panic("first") }
	if second { panic("second") }
}

func Left(first, second bool, n int) {
	if n > 0 { Right(second, first, n-1) }
	if first { panic("first") }
}

func Right(first, second bool, n int) {
	if n > 0 { Left(first, second, n-1) }
	if second { panic("second") }
}

func Once(first, second bool) {
	if first { panic("first") }
}
`})
	isTrue := func(param int) facts.StopCondition { return facts.StopCondition{Param: param, Op: token.EQL, Value: 1} }
	both := []facts.StopCondition{isTrue(0), isTrue(1)}
	analyzertest.Run(t, dir, &analysis.Analyzer{
		Name:     "teststops",
		Doc:      "asks for the conditions under which a function possibly does not return",
		Requires: []*analysis.Analyzer{Analyzer},
		Run: func(pass *analysis.Pass) (any, error) {
			r := pass.ResultOf[Analyzer].(*Results)
			for name, want := range map[string][]facts.StopCondition{"Walk": both, "Left": both, "Right": both, "Once": both[:1]} {
				stop := r.stops[r.prog.SSA.Pkg.Func(name)]
				if stop == nil {
					t.Errorf("%s: no conditions, want %v", name, want)
					continue
				}
				got := slices.SortedFunc(slices.Values(stop.Only), func(a, b facts.StopCondition) int { return a.Param - b.Param })
				if !slices.Equal(got, want) {
					t.Errorf("%s: got %v, want %v", name, got, want)
				}
			}
			return nil, nil
		},
	}, "p")
}
