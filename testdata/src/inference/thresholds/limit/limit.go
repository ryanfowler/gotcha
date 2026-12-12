// Package limit holds a field exactly at the default thresholds: four
// accesses, three of them under the lock.
package limit

import "sync"

type T struct {
	mu sync.Mutex
	n  int
}

func (t *T) A() { t.mu.Lock(); t.n++; t.mu.Unlock() }
func (t *T) B() { t.mu.Lock(); t.n++; t.mu.Unlock() }
func (t *T) C() { t.mu.Lock(); t.n++; t.mu.Unlock() }

func (t *T) D() int {
	return t.n // want `field T.n is read without holding T.mu \(guarded in 3/4 accesses`
}
