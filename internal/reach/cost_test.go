package reach

import (
	"fmt"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/tools/go/analysis"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
)

// The tests of this file measure memory, because time is not reliable.

// memoryOfSummary returns the bytes that summarize allocates for a package with the given code.
func memoryOfSummary(t *testing.T, code string) uint64 {
	t.Helper()
	measured := &analysis.Analyzer{
		Name: "memory", Doc: "measures the memory of Analyzer", Requires: Analyzer.Requires, ResultType: reflect.TypeFor[uint64](),
		Run: func(pass *analysis.Pass) (any, error) {
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			_, err := Analyzer.Run(pass)
			runtime.ReadMemStats(&after)
			return after.TotalAlloc - before.TotalAlloc, err
		},
	}
	dir := analyzertest.WriteFiles(t, map[string]string{"p/p.go": code})
	return analyzertest.Run(t, dir, measured, "p")[0].Result.(uint64)
}

// repeated returns text for each number below n.
func repeated(n int, text func(i int) string) string {
	var out strings.Builder
	for i := range n {
		out.WriteString(text(i))
	}
	return out.String()
}

// TestCostOfLocalUses checks that the uses of local data in a long switch statement are cheap: no code reads the tests before them.
func TestCostOfLocalUses(t *testing.T) {
	memory := memoryOfSummary(t, "package p\n\ntype v struct{ op int }\n\nfunc f(x *v, list []int) {\n\tswitch x.op {\n"+repeated(200, func(i int) string {
		return fmt.Sprintf("\tcase %d:\n", i) + strings.Repeat("\t\tlist[1] = list[2]\n", 5)
	})+"\t}\n}\n")
	if limit := uint64(20 << 20); memory > limit {
		t.Errorf("the summary needs %d bytes, want less than %d", memory, limit)
	}
}
