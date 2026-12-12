// Package silent holds fields that are just below a threshold.
package silent

import "sync"

// Two locks tie: neither is the unique top lock.
type Tie struct {
	a, b sync.Mutex
	n    int
}

func (t *Tie) A1()      { t.a.Lock(); t.n++; t.a.Unlock() }
func (t *Tie) A2()      { t.a.Lock(); t.n++; t.a.Unlock() }
func (t *Tie) A3()      { t.a.Lock(); t.n++; t.a.Unlock() }
func (t *Tie) B1()      { t.b.Lock(); t.n++; t.b.Unlock() }
func (t *Tie) B2()      { t.b.Lock(); t.n++; t.b.Unlock() }
func (t *Tie) B3()      { t.b.Lock(); t.n++; t.b.Unlock() }
func (t *Tie) Get() int { return t.n }

// Only one function holds the lock, however often it selects the field.
type One struct {
	mu sync.Mutex
	n  int
}

func (o *One) Work() {
	o.mu.Lock()
	o.n++
	o.n++
	o.n++
	o.n++
	o.mu.Unlock()
}

func (o *One) Get() int { return o.n }

// Two accesses under the lock are not enough.
type Few struct {
	mu sync.Mutex
	n  int
}

func (f *Few) A()     { f.mu.Lock(); f.n++; f.mu.Unlock() }
func (f *Few) B()     { f.mu.Lock(); f.n++; f.mu.Unlock() }
func (f *Few) C() int { return f.n }
func (f *Few) D() int { return f.n }
