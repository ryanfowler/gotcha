package races_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/races"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestMixedAtomicRange has a range loop that copies structs. The load of an element
// has no position of its own.
func TestMixedAtomicRange(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"p/a.go": `package p

import "sync/atomic"

type Elem struct{ total int64 }

func (e *Elem) Add(n int64) { atomic.AddInt64(&e.total, n) }

func (e Elem) get() int64 { return e.total }

type Histogram [4]Elem

func (h *Histogram) Sum() (n int64) {
	for _, e := range h[:] { // want "is read without sync/atomic"
		n += e.get()
	}
	return n
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	cfg := races.Config{Rules: map[string]bool{report.RuleMixedAtomic: true}}
	analyzertest.Run(t, dir, diagOnly(races.NewAnalyzer(cfg)), "p")
}
