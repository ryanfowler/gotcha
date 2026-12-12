// An object from sync.Pool is private until it is shared.
package p

import "sync"

type T struct {
	mu sync.Mutex
	n  int
}

var pool = sync.Pool{New: func() any { return new(T) }}

func Get() *T   { t := pool.Get().(*T); t.n = 0; return t }
func (t *T) A() { t.mu.Lock(); t.n++; t.mu.Unlock() }
func (t *T) B() { t.mu.Lock(); t.n++; t.mu.Unlock() }
func (t *T) C() { t.mu.Lock(); t.n++; t.mu.Unlock() }
func (t *T) D() { t.mu.Lock(); t.n++; t.mu.Unlock() }
