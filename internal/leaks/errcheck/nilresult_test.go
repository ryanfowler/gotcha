package errcheck

import (
	"fmt"
	"strings"
	"testing"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/outcome"
)

// countedWays counts the searches for a way.
type countedWays struct {
	*outcome.Results
	searches int
}

func (c *countedWays) WayTo(from, to ssa.Instruction, stop func(ssa.Instruction) bool, free func(branch *ssa.If, holds bool) bool) (open *outcome.Open, found bool) {
	c.searches++
	return c.Results.WayTo(from, to, stop, free)
}

func (c *countedWays) WayPast(from, to ssa.Instruction, stop func(ssa.Instruction) bool, blocked func(from, to *ssa.BasicBlock) bool) (open *outcome.Open, found bool) {
	c.searches++
	return c.Results.WayPast(from, to, stop, blocked)
}

// TestReasonNeedsFewSearches has many functions that give the nil result of each other. A search for a way can be very long in such code: it
// did not end for the encoder of github.com/goccy/go-yaml. Thus gotcha must not search if no function has a reason for the nil result.
func TestReasonNeedsFewSearches(t *testing.T) {
	t.Parallel()
	const functions = 30
	program := func(name, last string) string {
		var code strings.Builder
		fmt.Fprintf(&code, `package %s

import "net/http"

type node struct{ next *node }

var nodes []*node

func parse0(address string, n int) (*node, error) {
	resp, err := http.Get(address)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	%s
}
`, name, last)
		for i := 1; i < functions; i++ {
			fmt.Fprintf(&code, `
func parse%[1]d(address string, n int) (*node, error) {
	if n > %[1]d {
		return parse%[2]d(address, n-1)
	}
	return parse%[3]d(address, n)
}
`, i, i*7%functions, i-1)
		}
		return code.String()
	}
	searches := make(map[string]int)
	analyzer := &analysis.Analyzer{
		Name: "countways", Doc: "counts the searches for a way", Requires: []*analysis.Analyzer{NilResultAnalyzer, outcome.Analyzer},
		Run: func(pass *analysis.Pass) (any, error) {
			results := pass.ResultOf[NilResultAnalyzer].(nilResults)
			if len(results.known) != functions {
				t.Errorf("%s: %d functions give nil, want %d", pass.Pkg.Name(), len(results.known), functions)
			}
			counted := &countedWays{Results: pass.ResultOf[outcome.Analyzer].(*outcome.Results)}
			for fn := range results.known {
				results.reasonOf(counted, fn, nil)
			}
			searches[pass.Pkg.Name()] = counted.searches
			return nil, nil
		},
	}
	dir := analyzertest.WriteFiles(t, map[string]string{
		"without/without.go": program("without", "for _, n := range nodes {\n\t\tif n != nil {\n\t\t\treturn n, nil\n\t\t}\n\t}\n\treturn nil, nil"),
		"with/with.go":       program("with", "if resp.StatusCode == http.StatusNotFound {\n\t\treturn nil, nil\n\t}\n\treturn &node{}, nil"),
	})
	analyzertest.Run(t, dir, analyzer, "without")
	analyzertest.Run(t, dir, analyzer, "with")
	if searches["without"] != 0 {
		t.Errorf("%d searches for functions without a reason, want 0", searches["without"])
	}
	if searches["with"] == 0 {
		t.Error("no search for functions with a reason")
	}
	t.Logf("searches: %v", searches)
}
