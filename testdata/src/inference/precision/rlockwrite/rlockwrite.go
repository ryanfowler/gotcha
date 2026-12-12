// A helper runs under the write lock, or under the read lock plus a mutex.
package p

import "sync"

// rw RLock + per-entry mutex
type S struct {
	rw sync.RWMutex
	m  map[string]*E
}
type E struct {
	mu sync.Mutex
	n  int
}

func (s *S) Touch(k string) {
	s.rw.RLock()
	defer s.rw.RUnlock()
	e := s.m[k]
	e.mu.Lock()
	e.n++
	e.mu.Unlock()
}

type T struct {
	rw sync.RWMutex
	mu sync.Mutex
	n  int
}

func (t *T) A()    { t.rw.RLock(); t.mu.Lock(); t.n++; t.mu.Unlock(); t.rw.RUnlock() }
func (t *T) B()    { t.rw.Lock(); t.n++; t.rw.Unlock() }
func (t *T) C()    { t.rw.Lock(); t.n++; t.rw.Unlock() }
func (t *T) D()    { t.rw.Lock(); t.n++; t.rw.Unlock() }
func (t *T) bump() { t.n++ }
func (t *T) E()    { t.rw.RLock(); t.mu.Lock(); t.bump(); t.mu.Unlock(); t.rw.RUnlock() }
func (t *T) F()    { t.rw.Lock(); t.bump(); t.rw.Unlock() }
