// A caller of the helper holds another mutex, which may be the real guard.
package p

import "sync"

// n is confined to one goroutine; F callers hold mu for m only.
type S struct {
	mu  sync.Mutex
	m   int
	buf []byte
}

func (s *S) grow()           { s.buf = append(s.buf, 1) }
func (s *S) A()              { s.mu.Lock(); s.m++; s.grow(); s.mu.Unlock() }
func (s *S) B()              { s.mu.Lock(); s.m++; s.grow(); s.mu.Unlock() }
func (s *S) C()              { s.mu.Lock(); s.m++; s.grow(); s.mu.Unlock() }
func (s *S) D()              { s.mu.Lock(); s.m++; s.grow(); s.mu.Unlock() }
func (s *S) E(o *sync.Mutex) { o.Lock(); s.grow(); o.Unlock() }
