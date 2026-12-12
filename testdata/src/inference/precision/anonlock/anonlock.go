// The write holds a lock that is selected by index.
package p

import "sync"

var locks [4]sync.Mutex

type S struct {
	rw sync.RWMutex
	n  int
}

func (s *S) A()      { s.rw.Lock(); s.n++; s.rw.Unlock() }
func (s *S) B(i int) { s.rw.RLock(); locks[i].Lock(); s.n++; locks[i].Unlock(); s.rw.RUnlock() }
