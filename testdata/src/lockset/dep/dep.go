// Package dep exports locking helpers. Other fixtures use it to check
// that lock summaries cross package boundaries.
package dep

import "sync"

type Store struct {
	Mu sync.Mutex
	N  int
}

func Lock(s *Store) { // want Lock:`^acquires\[p0.Mu:X\]$`
	s.Mu.Lock()
}

func Unlock(s *Store) { // want Unlock:`^releases\[p0.Mu:-\]$`
	s.Mu.Unlock()
}

func WithLock(s *Store, f func()) { // want WithLock:`^wrapper\(p1\)\[p0.Mu:X\]$`
	s.Mu.Lock()
	defer s.Mu.Unlock()
	f()
}

func New() *Store { // want New:`^fresh$`
	s := &Store{}
	s.N = 1
	return s
}

// Balanced acquires and releases its own lock with no net effect: it exports no fact.
func (s *Store) Balanced() int {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	return s.N
}

// NoFact has no field access and no lock effect: it exports no fact.
func NoFact() int { return 1 }
