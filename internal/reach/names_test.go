package reach

import (
	"fmt"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/engine"
)

// TestNamesOfManyLiterals checks the cost of the names for a function that makes many function literals, each one after a condition. A
// name has the blocks that exclude its place, so two times the literals need four times the memory. A new comparison of all conditions for
// each name needs much more. The test measures memory, because time is not reliable.
func TestNamesOfManyLiterals(t *testing.T) {
	small, large := memoryOfNames(t, 100), memoryOfNames(t, 200)
	if ratio := float64(large) / float64(small); ratio > 5 {
		t.Errorf("200 literals need %.1f times the memory of 100 literals (%d and %d bytes)", ratio, large, small)
	}
}

// memoryOfNames returns the bytes that the names of a function with n literals allocate.
func memoryOfNames(t *testing.T, n int) uint64 {
	var code strings.Builder
	code.WriteString("package p\n\ntype call struct{ run func() }\n\nfunc make(a, b, c *call, kind int) {\n")
	for i := range n {
		fmt.Fprintf(&code, "\tif kind == %d {\n\t\ta.run = func() { b.run(); c.run() }\n\t\treturn\n\t}\n", i)
	}
	code.WriteString("}\n")
	dir := analyzertest.WriteFiles(t, map[string]string{"p/p.go": code.String()})
	prog := analyzertest.Run(t, dir, engine.Analyzer, "p")[0].Result.(*engine.Program)
	var literals []*ssa.MakeClosure
	for _, fn := range prog.Funcs {
		if literal := makerOf(fn); literal != nil {
			literals = append(literals, literal)
		}
	}
	if len(literals) != n {
		t.Fatalf("%d literals, want %d", len(literals), n)
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	names := newNames()
	for _, literal := range literals {
		names.frame(literal.Parent(), literal.Fn.(*ssa.Function), nil, literal)
	}
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}
