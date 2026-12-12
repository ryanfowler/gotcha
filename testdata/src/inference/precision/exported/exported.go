// An exported method that documents "caller must hold mu".
package p

import "sync"

type S struct {
	mu sync.Mutex
	n  int
}

// SizeLocked: the caller must hold mu.
func (s *S) SizeLocked() int { return s.n }
func (s *S) Lock()           { s.mu.Lock() }
func (s *S) Unlock()         { s.mu.Unlock() }
func (s *S) A() int          { s.mu.Lock(); defer s.mu.Unlock(); s.n++; return s.SizeLocked() }
func (s *S) B() int          { s.mu.Lock(); defer s.mu.Unlock(); s.n--; return s.SizeLocked() }
func (s *S) C() int          { s.mu.Lock(); defer s.mu.Unlock(); s.n = 0; return s.SizeLocked() }
