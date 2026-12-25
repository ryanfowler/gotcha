package inspect

import (
	"slices"
	"testing"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/analysistest"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/engine"
)

// newTestChecker returns a Checker for the package p with the source code src. src has no package clause.
func newTestChecker(t *testing.T, src string) *Checker {
	t.Helper()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{"p/p.go": "package p\n" + src})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cleanup)
	var c *Checker
	analyzertest.Run(t, dir, &analysis.Analyzer{
		Name:     "testchecker",
		Doc:      "makes a Checker",
		Requires: []*analysis.Analyzer{engine.Syntax, engine.Analyzer},
		Run: func(pass *analysis.Pass) (any, error) {
			c = NewChecker(pass, Config{})
			return nil, nil
		},
	}, "p")
	if c == nil {
		t.Fatal("the analyzer did not run")
	}
	return c
}

// function returns the function of the package with the given name.
func (c *Checker) function(t *testing.T, name string) *ssa.Function {
	t.Helper()
	i := slices.IndexFunc(c.Prog.Funcs, func(fn *ssa.Function) bool { return fn.Name() == name })
	if i < 0 {
		t.Fatalf("no function %s", name)
	}
	return c.Prog.Funcs[i]
}

// instrs returns the instructions of fn that have the type T.
func instrs[T ssa.Instruction](fn *ssa.Function) (found []T) {
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if x, ok := instr.(T); ok {
				found = append(found, x)
			}
		}
	}
	return found
}

// callOf returns the call in fn of the function with the given name.
func callOf(t *testing.T, fn *ssa.Function, name string) *ssa.Call {
	t.Helper()
	for _, call := range instrs[*ssa.Call](fn) {
		if callee := CalleeOf(&call.Call); callee != nil && callee.Name() == name {
			return call
		}
	}
	t.Fatalf("%s has no call of %s", fn.Name(), name)
	return nil
}
