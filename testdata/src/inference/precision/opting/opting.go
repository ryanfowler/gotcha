// Workers write their own slice elements under a read lock.
package p

import "sync"

// slots: each worker writes only its own element, protected by RLock against resize
type S struct {
	rw    sync.RWMutex
	slots []int
}

func (s *S) Grow()     { s.rw.Lock(); s.slots = append(s.slots, 0); s.rw.Unlock() }
func (s *S) Set(i int) { s.rw.RLock(); s.slots[i] = 1; s.rw.RUnlock() }
