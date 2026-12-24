package races_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/races"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestMixedAtomicStart checks a plain write before the only calls that use the field with
// the functions of sync/atomic.
func TestMixedAtomicStart(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{"p/p.go": `package p

import "sync/atomic"

type parser struct {
	offset uint64
	count  uint64
	size   uint64
}

func (p *parser) Parse() {
	p.offset = 0
	p.scan()
}

func (p *parser) scan() uint64 { return atomic.AddUint64(&p.offset, 1) }

func (p *parser) Count() {
	p.count = 0 // want "field parser.count is written without sync/atomic"
	go p.add()
	p.add()
}

func (p *parser) add() uint64 { return atomic.AddUint64(&p.count, 1) }

type sizer interface{ grow() uint64 }

func run(s sizer) { go s.grow() }

func (p *parser) Size() {
	p.size = 0 // want "field parser.size is written without sync/atomic"
	p.grow()
	run(p)
}

func (p *parser) grow() uint64 { return atomic.AddUint64(&p.size, 1) }
`})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, races.NewAnalyzer(races.Config{Rules: map[string]bool{report.RuleMixedAtomic: true}}), "p")
}
