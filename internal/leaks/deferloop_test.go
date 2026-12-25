package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestDeferInLoopNestedPhiCycle(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleDeferInLoop, `package p

import "io"

func NestedPhiCycle(cond func() bool, open func() (io.Closer, error)) error {
	n := 0
	for {
		c, err := open()
		if err != nil {
			return err
		}
		defer c.Close() // want "defer at .* is inside an unbounded loop"
		next := n + 1
		n = next
		for cond() {
			if cond() {
				continue
			}
			n = next
		}
	}
}
`)
}
