package outcome

import (
	"fmt"
	"strings"
	"testing"

	"golang.org/x/tools/go/analysis"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
)

// TestBoolsOf also has functions that call each other in many places. A search that examines each call again does not end.
func TestBoolsOf(t *testing.T) {
	t.Parallel()
	calls := strings.Repeat("	case next(n): return other(n - 1)\n	case other(n): return next(n - 1)\n", 60)
	src := fmt.Sprintf(`package p

func next(n int) (ok bool) {
	defer func() { recover() }()
	switch {
%s	}
	return true
}

func other(n int) (ok bool) {
	defer func() { recover() }()
	switch {
%s	}
	return true
}

func yes() bool   { return true }
func alsoYes() bool { return yes() }
func again(n int) bool { if n > 0 { return again(n - 1) }; return true }
func both(n int) bool { if n > 0 { return yes() }; return false }
func unknown(n int) bool { return n > 0 }
`, calls, calls)
	want := map[string][2]bool{"next": {true, true}, "yes": {true, false}, "alsoYes": {true, false}, "again": {true, false}, "both": {true, true}, "unknown": {true, true}}
	asked := 0
	dir := analyzertest.WriteFiles(t, map[string]string{"p/p.go": src})
	analyzertest.Run(t, dir, &analysis.Analyzer{
		Name:     "testbools",
		Doc:      "asks for the results of a function",
		Requires: []*analysis.Analyzer{Analyzer},
		Run: func(pass *analysis.Pass) (any, error) {
			for _, fn := range pass.ResultOf[Analyzer].(*Results).prog.Funcs {
				if results, ok := want[fn.Name()]; ok {
					asked++
					if canBeTrue, canBeFalse := boolsOf(fn); canBeTrue != results[0] || canBeFalse != results[1] {
						t.Errorf("%s: got %t, %t, want %t", fn.Name(), canBeTrue, canBeFalse, results)
					}
				}
			}
			return nil, nil
		},
	}, "p")
	if asked != len(want) {
		t.Errorf("%d questions, want %d", asked, len(want))
	}
}
