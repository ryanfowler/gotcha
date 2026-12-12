// The child shares the mutex of its parent through a *sync.Mutex.
package p

import "sync"

type Parent struct {
	mu  sync.Mutex
	kid *Child
}
type Child struct {
	mu *sync.Mutex
	n  int
}

func New() *Parent         { p := &Parent{}; p.kid = &Child{mu: &p.mu}; return p }
func (c *Child) Inc()      { c.mu.Lock(); c.n++; c.mu.Unlock() }
func (c *Child) Dec()      { c.mu.Lock(); c.n--; c.mu.Unlock() }
func (c *Child) Get() int  { c.mu.Lock(); defer c.mu.Unlock(); return c.n }
func (p *Parent) Kid() int { p.mu.Lock(); defer p.mu.Unlock(); return p.kid.n }
