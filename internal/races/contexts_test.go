package races_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/races"
)

// TestManyContexts analyzes functions that call each other with new callbacks. The number of combinations
// of callbacks is 12*12*12 for each function, so the test is very slow without a limit.
func TestManyContexts(t *testing.T) {
	t.Parallel()
	const count = 12
	var src strings.Builder
	src.WriteString("package p\n\nvar n int\n\nfunc start() { go visit0(func() {}, func() {}, func() {}) }\n")
	for i := range count {
		fmt.Fprintf(&src, "\nfunc visit%d(a, b, c func()) {\n\tgo a()\n", i)
		for j := range count {
			fmt.Fprintf(&src, "\tvisit%d(func() { n = %d }, a, b)\n", j, i)
		}
		src.WriteString("}\n")
	}
	dir := analyzertest.WriteFiles(t, map[string]string{"p/p.go": src.String()})
	analyzertest.Run(discardErrors{t}, dir, races.NewAnalyzer(races.Config{}), "p")
}

// discardErrors ignores the differences between the findings and the comments of the source.
type discardErrors struct{ *testing.T }

func (discardErrors) Errorf(string, ...any) {}
