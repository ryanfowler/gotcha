// One condition selects the lock mode and guards the write.
package p

import "sync"

type S struct {
	rw sync.RWMutex
	n  int
}

func (s *S) A() { s.rw.Lock(); s.n++; s.rw.Unlock() }
func (s *S) Do(w bool) int {
	if w {
		s.rw.Lock()
		defer s.rw.Unlock()
	} else {
		s.rw.RLock()
		defer s.rw.RUnlock()
	}
	if w {
		s.n++
	}
	return s.n
}
