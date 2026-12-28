package races_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/races"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestLongFunctions checks functions with very many calls of themselves, or with very many goroutines. If the checks examine all blocks
// again for each call, the test needs more than one minute.
func TestLongFunctions(t *testing.T) {
	var visit, start, wait strings.Builder
	for i := range 1500 {
		fmt.Fprintf(&visit, "\tcase [%d]any:\n\t\tvisit(x[0])\n", i+1)
	}
	for i := range 300 {
		fmt.Fprintf(&start, "\tc%d := make(chan int)\n\tgo func() { c%d <- n }()\n", i, i)
		fmt.Fprintf(&wait, "\tx += <-c%d\n", i)
	}
	runConfig(t, map[string]string{"p/p.go": `package p

func visit(v any) {
	switch x := v.(type) {
` + visit.String() + `	}
}

func end(v any, done chan int) {
	visit(v)
	close(done)
}

func twice(v any) {
	done := make(chan int)
	end(v, done)
	close(done) // want "closed"
}

func wait(n int) int {
	x := 0
` + start.String() + wait.String() + `	go func() { x++ }()
	return x // want "x is read here"
}
`}, races.Config{Rules: map[string]bool{report.RuleDoubleClose: true, report.RuleGoroutineRace: true}}, "p")
}
