// The caller of the writer also holds an exclusive lock.
package p

import "sync"

// Write under RLock plus a mutex that the helper's caller holds in another object.
type P struct {
	mu   sync.Mutex
	kids []*S
}
type S struct {
	rw sync.RWMutex
	n  int
}

func (s *S) bump()   { s.rw.RLock(); s.n++; s.rw.RUnlock() }
func (p *P) X(i int) { p.mu.Lock(); p.kids[i].bump(); p.mu.Unlock() }
func (s *S) W()      { s.rw.Lock(); s.n++; s.rw.Unlock() }
