package engine_test

import (
	"sync"
	"testing"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/checker"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// TestCalleesConcurrent calls Callees and the other methods with a cache from
// several goroutines, as the analyzers of the gotcha modules do for one package.
// The race detector finds an unprotected call graph or cache.
func TestCalleesConcurrent(t *testing.T) {
	pkgs, err := packages.Load(&packages.Config{Mode: packages.LoadAllSyntax}, "sort")
	if err != nil {
		t.Fatal(err)
	}
	graph, err := checker.Analyze([]*analysis.Analyzer{engine.Analyzer}, pkgs, nil)
	if err != nil {
		t.Fatal(err)
	}
	prog := graph.Roots[0].Result.(*engine.Program)
	// resolve calls Callees for the static or for the dynamic calls of
	// the package.
	resolve := func(static bool) {
		for _, fn := range prog.Funcs {
			for _, b := range fn.Blocks {
				for _, instr := range b.Instrs {
					prog.InLoop(instr)
					prog.AfterNoReturn(instr)
					call, ok := instr.(ssa.CallInstruction)
					if ok && (call.Common().StaticCallee() != nil) == static {
						prog.Callees(call)
					}
				}
			}
		}
	}
	// One goroutine builds the call graph. The other one must not
	// touch it.
	var wg sync.WaitGroup
	wg.Go(func() { resolve(false) })
	wg.Go(func() { resolve(true) })
	wg.Wait()
}
