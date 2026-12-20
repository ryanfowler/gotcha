package locks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/locks"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestLockOrderConcurrencyAndInstances tests Phase 8 lock-order-inversion
// precision refinements: concurrent same-instance vs distinct instances,
// sequential main(), and outer-lock serialization across callers.
func TestLockOrderConcurrencyAndInstances(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		// Positive: concurrent goroutines acquire a->b and b->a on the SAME instance.
		"same_inst/main.go": `package main

import "sync"

type pair struct {
	a sync.Mutex
	b sync.Mutex
}

func (p *pair) ab() {
	p.a.Lock()
	defer p.a.Unlock()
	p.b.Lock()
	defer p.b.Unlock()
}

func (p *pair) ba() {
	p.b.Lock()
	defer p.b.Unlock()
	p.a.Lock() // want "lock pair.a is acquired while holding pair.b"
	defer p.a.Unlock()
}

func main() {
	p := &pair{}
	go p.ab()
	go p.ba()
}
`,
		// Negative: goroutines operate on DISTINCT instances p1 != p2.
		"distinct_inst/main.go": `package main

import "sync"

type pair struct {
	a sync.Mutex
	b sync.Mutex
}

func (p *pair) ab() {
	p.a.Lock()
	defer p.a.Unlock()
	p.b.Lock()
	defer p.b.Unlock()
}

func (p *pair) ba() {
	p.b.Lock()
	defer p.b.Unlock()
	p.a.Lock()
	defer p.a.Unlock()
}

func main() {
	p1 := &pair{}
	p2 := &pair{}
	go p1.ab()
	go p2.ba()
}
`,
		// Negative: sequential calls in main() with no goroutines cannot deadlock.
		"seq_main/main.go": `package main

import "sync"

type pair struct {
	a sync.Mutex
	b sync.Mutex
}

func (p *pair) ab() {
	p.a.Lock()
	defer p.a.Unlock()
	p.b.Lock()
	defer p.b.Unlock()
}

func (p *pair) ba() {
	p.b.Lock()
	defer p.b.Unlock()
	p.a.Lock()
	defer p.a.Unlock()
}

func main() {
	p := &pair{}
	p.ab()
	p.ba()
}
`,
		// Positive counterexample: distinct allocations sharing *sync.Mutex pointers CAN deadlock.
		"shared_ptr_mu/main.go": `package main

import "sync"

type pair struct {
	a *sync.Mutex
	b *sync.Mutex
}

func (p *pair) ab() {
	p.a.Lock()
	defer p.a.Unlock()
	p.b.Lock()
	defer p.b.Unlock()
}

func (p *pair) ba() {
	p.b.Lock()
	defer p.b.Unlock()
	p.a.Lock() // want "lock pair.a is acquired while holding pair.b"
	defer p.a.Unlock()
}

func main() {
	var m1, m2 sync.Mutex
	p1 := &pair{a: &m1, b: &m2}
	p2 := &pair{a: &m1, b: &m2}
	go p1.ab()
	go p2.ba()
}
`,
		// Positive counterexample: closure capturing p with unrelated dummy *pair param.
		"closure_capture/main.go": `package main

import "sync"

type pair struct {
	a sync.Mutex
	b sync.Mutex
}

func Run(p *pair) {
	dummy1 := &pair{}
	dummy2 := &pair{}
	go func(_ *pair) {
		p.a.Lock()
		defer p.a.Unlock()
		p.b.Lock()
		defer p.b.Unlock()
	}(dummy1)
	go func(_ *pair) {
		p.b.Lock()
		defer p.b.Unlock()
		p.a.Lock() // want "lock pair.a is acquired while holding pair.b"
		defer p.a.Unlock()
	}(dummy2)
}

func main() {
	Run(&pair{})
}
`,
		// Positive counterexample: outerMu held by one caller of ab(), not all callers -> MUST report.
		"partial_gate/gate.go": `package partial_gate

import "sync"

var outerMu sync.Mutex

type Pair struct {
	a sync.Mutex
	b sync.Mutex
}

func (p *Pair) ab() {
	p.a.Lock()
	defer p.a.Unlock()
	p.b.Lock()
	defer p.b.Unlock()
}

func (p *Pair) ba() {
	p.b.Lock()
	defer p.b.Unlock()
	p.a.Lock() // want "lock Pair.a is acquired while holding Pair.b"
	defer p.a.Unlock()
}

func RunABGuarded(p *Pair) {
	outerMu.Lock()
	defer outerMu.Unlock()
	p.ab()
}

func RunABUnguarded(p *Pair) {
	p.ab()
}

func RunBA(p *Pair) {
	outerMu.Lock()
	defer outerMu.Unlock()
	p.ba()
}
`,
		// Negative: unexported helpers serialized by a common global outer mutex held by all callers.
		"outer_gate/gate.go": `package outer_gate

import "sync"

var outerMu sync.Mutex

type Pair struct {
	a sync.Mutex
	b sync.Mutex
}

func (p *Pair) ab() {
	p.a.Lock()
	defer p.a.Unlock()
	p.b.Lock()
	defer p.b.Unlock()
}

func (p *Pair) ba() {
	p.b.Lock()
	defer p.b.Unlock()
	p.a.Lock()
	defer p.a.Unlock()
}

func RunAB(p *Pair) {
	outerMu.Lock()
	defer outerMu.Unlock()
	p.ab()
}

func RunBA(p *Pair) {
	outerMu.Lock()
	defer outerMu.Unlock()
	p.ba()
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	cfg := locks.DefaultConfig()
	cfg.Rules = map[string]bool{report.RuleLockOrder: true}
	analysistest.Run(t, dir, locks.NewAnalyzer(cfg),
		"same_inst",
		"distinct_inst",
		"seq_main",
		"shared_ptr_mu",
		"closure_capture",
		"partial_gate",
		"outer_gate",
	)
}
