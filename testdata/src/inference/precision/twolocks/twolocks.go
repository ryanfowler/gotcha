// Writers hold both locks, so a reader is safe with either one.
package p

import "sync"

// writes hold a and b; readers hold either.
type T struct {
	a, b sync.Mutex
	n    int
}

func (t *T) Set(v int) { t.a.Lock(); t.b.Lock(); t.n = v; t.b.Unlock(); t.a.Unlock() }
func (t *T) Add(v int) { t.a.Lock(); t.b.Lock(); t.n += v; t.b.Unlock(); t.a.Unlock() }
func (t *T) R1() int   { t.a.Lock(); defer t.a.Unlock(); return t.n }
func (t *T) R2() int   { t.a.Lock(); defer t.a.Unlock(); return t.n }
func (t *T) R3() int   { t.b.Lock(); defer t.b.Unlock(); return t.n }
