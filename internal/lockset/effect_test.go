package lockset

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
)

// TestEffectAfterCall checks which locks a function possibly holds when it returns. A function without a comment has no effect.
func TestEffectAfterCall(t *testing.T) {
	dir := analyzertest.WriteFiles(t, map[string]string{"p/p.go": `package p

import (
	"math/big"
	"os/exec"
	"sync"
)

type optional struct {
	mu  sync.Mutex
	off bool
}

func (o *optional) Lock()   { if !o.off { o.mu.Lock() } }   // want Lock:"uncertain\\[p0.mu\\]"
func (o *optional) Unlock() { if !o.off { o.mu.Unlock() } } // want Unlock:"releases\\[p0.mu:-\\]"
func (o *optional) finish() { if !o.off { o.mu.Unlock() } } // want finish:"uncertain\\[p0.mu\\]"

type shared struct {
	mu    sync.Mutex
	users int
}

func (s *shared) Unlock() { s.users--; if s.users == 0 { s.mu.Unlock() } } // want Unlock:"uncertain\\[p0.mu\\]"

type counted struct {
	mu   sync.Mutex
	last chan bool
}

func (c *counted) Unlock() { if <-c.last { c.mu.Unlock() } } // want Unlock:"uncertain\\[p0.mu\\]"

type list struct {
	lock *optional
	n    int
}

func (l *list) add()    { l.lock.Lock(); l.n++; l.lock.Unlock() } // want add:"releases\\[p0.lock.mu:-\\]"
func (l *list) keep()   { l.lock.Lock(); l.n++ }                  // want keep:"uncertain\\[p0.lock.mu\\]"
func (l *list) finish() { l.lock.Lock(); l.n++; l.lock.finish() } // want finish:"uncertain\\[p0.lock.mu\\]"

func start(c *exec.Cmd) error    { return c.Start() }
func text(n *big.Int) string     { return n.String() }
`})
	analyzertest.Run(t, dir, Analyzer, "p")
}
