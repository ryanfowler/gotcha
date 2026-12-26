package inspect_test

import (
	"slices"
	"testing"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
)

func TestIndexedSSAQueries(t *testing.T) {
	dir := analyzertest.WriteFiles(t, map[string]string{
		"p/p.go": `package p

import (
	"fmt"
	"strings"
)

func f(s string) {
	defer fmt.Println("done")
	go func() { _ = strings.TrimSpace(s) }()
	_ = strings.ToLower(s)
	_ = fmt.Sprintf("%s", s)
	_ = strings.ToUpper(s)
	_ = strings.TrimPrefix(s, "a")
}
`,
	})
	var gotSingle, gotTo, gotSet, gotWild, gotMixed, gotMap []string
	var goCount, deferCount, emptyCount int
	a := &analysis.Analyzer{
		Name:     "testindex",
		Doc:      "tests indexed SSA queries on inspect.Checker",
		Requires: []*analysis.Analyzer{engine.Syntax, engine.Analyzer},
		Run: func(pass *analysis.Pass) (any, error) {
			c := inspect.NewChecker(pass, inspect.Config{})
			c.EachCallTo(func(_ *ssa.Function, _ *ssa.Call, name string) {
				gotSingle = append(gotSingle, name)
			}, "fmt.Sprintf")
			c.EachCallTo(func(_ *ssa.Function, _ *ssa.Call, name string) {
				gotTo = append(gotTo, name)
			}, "strings.ToUpper", "strings.ToLower", "strings.ToLower")

			s1 := engine.NewFuncSet(map[string]string{"strings": "ToLower ToUpper"})
			s2 := engine.NewFuncSet(map[string]string{"fmt": "Sprintf", "strings": "ToLower"})
			c.EachCallIn(func(_ *ssa.Function, _ *ssa.Call, name string) {
				gotSet = append(gotSet, name)
			}, s1, s2)

			wild := engine.NewFuncSet(map[string]string{"strings": "Trim*"})
			c.EachCallIn(func(_ *ssa.Function, _ *ssa.Call, name string) {
				gotWild = append(gotWild, name)
			}, wild)

			mixed := engine.NewFuncSet(map[string]string{"strings": "ToLower Trim*"})
			c.EachCallIn(func(_ *ssa.Function, _ *ssa.Call, name string) {
				gotMixed = append(gotMixed, name)
			}, mixed)

			table := map[string]int{"fmt.Sprintf": 1, "strings.ToLower": 2}
			inspect.EachCallInMap(c, table, func(_ *ssa.Function, _ *ssa.Call, name string, val int) {
				if table[name] != val {
					t.Errorf("unexpected table value for %s: %d", name, val)
				}
				gotMap = append(gotMap, name)
			})

			// Empty inputs should invoke nothing.
			c.EachCallTo(func(_ *ssa.Function, _ *ssa.Call, _ string) { emptyCount++ })
			c.EachCallIn(func(_ *ssa.Function, _ *ssa.Call, _ string) { emptyCount++ }, engine.FuncSet{})
			inspect.EachCallInMap(c, map[string]int(nil), func(_ *ssa.Function, _ *ssa.Call, _ string, _ int) { emptyCount++ })

			c.EachGo(func(_ *ssa.Function, _ *ssa.Go) { goCount++ })
			c.EachDefer(func(_ *ssa.Function, _ *ssa.Defer) { deferCount++ })
			return nil, nil
		},
	}
	analyzertest.Run(t, dir, a, "p")

	if want := []string{"fmt.Sprintf"}; !slices.Equal(gotSingle, want) {
		t.Errorf("EachCallTo(single) = %v, want %v", gotSingle, want)
	}
	if want := []string{"strings.ToLower", "strings.ToUpper"}; !slices.Equal(gotTo, want) {
		t.Errorf("EachCallTo = %v, want %v", gotTo, want)
	}
	if want := []string{"strings.ToLower", "fmt.Sprintf", "strings.ToUpper"}; !slices.Equal(gotSet, want) {
		t.Errorf("EachCallIn = %v, want %v", gotSet, want)
	}
	if want := []string{"strings.TrimPrefix", "strings.TrimSpace"}; !slices.Equal(gotWild, want) {
		t.Errorf("EachCallIn(wildcard) = %v, want %v", gotWild, want)
	}
	if want := []string{"strings.ToLower", "strings.TrimPrefix", "strings.TrimSpace"}; !slices.Equal(gotMixed, want) {
		t.Errorf("EachCallIn(mixed) = %v, want %v", gotMixed, want)
	}
	if want := []string{"strings.ToLower", "fmt.Sprintf"}; !slices.Equal(gotMap, want) {
		t.Errorf("EachCallInMap = %v, want %v", gotMap, want)
	}
	if emptyCount != 0 {
		t.Errorf("empty queries invoked callback %d times, want 0", emptyCount)
	}
	if goCount != 1 {
		t.Errorf("EachGo count = %d, want 1", goCount)
	}
	if deferCount != 1 {
		t.Errorf("EachDefer count = %d, want 1", deferCount)
	}
}
