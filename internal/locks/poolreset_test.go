package locks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/locks"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestPoolResetInterfaceCaller checks that an unexported reset helper is not
// suppressed as a sync.Pool.Put reset when an interface call can also invoke
// it without calling Put.
func TestPoolResetInterfaceCaller(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"p/p.go": `package p

import "sync"

var pool sync.Pool

type resetter interface {
	reset()
}

type writer struct {
	mu  sync.Mutex
	err error
}

func (w *writer) reset() {
	w.err = nil // want "field writer\\.err is written without holding writer\\.mu"
}

func (w *writer) Write1(e error) { w.mu.Lock(); defer w.mu.Unlock(); w.err = e }
func (w *writer) Write2(e error) { w.mu.Lock(); defer w.mu.Unlock(); w.err = e }
func (w *writer) Write3(e error) { w.mu.Lock(); defer w.mu.Unlock(); w.err = e }
func (w *writer) Write4(e error) { w.mu.Lock(); defer w.mu.Unlock(); w.err = e }
func (w *writer) Write5(e error) { w.mu.Lock(); defer w.mu.Unlock(); w.err = e }
func (w *writer) Write6(e error) { w.mu.Lock(); defer w.mu.Unlock(); w.err = e }

func Put(w *writer) {
	w.reset()
	pool.Put(w)
}

func Other(r resetter) {
	r.reset()
}

func Use(w *writer) {
	Other(w)
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	cfg := locks.DefaultConfig()
	cfg.Rules = map[string]bool{
		report.RuleUnlockedOutlier: true,
	}
	analyzertest.Run(t, dir, locks.NewAnalyzer(cfg), "p")
}

// TestLockOrderDeepOrigin checks that lock-order-inversion follows a boolean
// lock-flag parameter through more than 6 captured copies via engine.Origin.
func TestLockOrderDeepOrigin(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"p/p.go": `package p

import "sync"

type S struct {
	a sync.Mutex
	b sync.Mutex
}

func (s *S) First() {
	s.a.Lock()
	s.b.Lock()
	s.b.Unlock()
	s.a.Unlock()
}

func (s *S) Second() {
	s.b.Lock()
	defer s.b.Unlock()
	s.helper(false)
}

func (s *S) helper(lockA bool) {
	c1 := lockA
	c2 := c1
	c3 := c2
	c4 := c3
	c5 := c4
	c6 := c5
	c7 := c6
	c8 := c7
	_ = func() bool { return c1 || c2 || c3 || c4 || c5 || c6 || c7 || c8 }
	if c8 {
		s.a.Lock()
		s.a.Unlock()
	}
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	cfg := locks.DefaultConfig()
	cfg.Rules = map[string]bool{
		report.RuleLockOrder: true,
	}
	analyzertest.Run(t, dir, locks.NewAnalyzer(cfg), "p")
}
