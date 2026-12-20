package protected

import "sync"

type reading struct{ count int }

type Meter struct {
	mu             sync.RWMutex
	live, snapshot reading
	remote         *reading
}

func (m *Meter) SetCount(n int) {
	m.mu.Lock()
	m.live.count = n
	m.mu.Unlock()
}

func (m *Meter) Count() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.live.count
}

func (m *Meter) UnsafeCount() int {
	return m.live.count // want `protected.reading.count is read without a lock; every known write holds protected.Meter.mu`
}

func (m *Meter) Snapshot() int { return m.snapshot.count }
func (m *Meter) Remote() int   { return m.remote.count }

type Archive struct {
	mu   sync.RWMutex
	live reading
}

func (a *Archive) Count() int { return a.live.count }

// The write and the getter each lock a different instance from the one
// they access. Neither establishes a locking convention for the pair.
type slot struct {
	mu   sync.Mutex
	n, v int
}
type Pair struct{ left, right slot }

func (p *Pair) Set(n, v int) {
	p.left.mu.Lock()
	p.right.n = n
	p.left.v = v
	p.left.mu.Unlock()
}

func (p *Pair) N() int {
	p.right.mu.Lock()
	defer p.right.mu.Unlock()
	return p.right.n
}

func (p *Pair) V() int {
	p.right.mu.Lock()
	defer p.right.mu.Unlock()
	return p.left.v
}

func (p *Pair) Values() (int, int) { return p.right.n, p.left.v }

// Sum reads two sibling inline fields of the same type under the lock to keep
// them consistent. It must not count as locking only to read a.v.
type counter struct{ v int }
type Counters struct {
	mu   sync.RWMutex
	a, b counter
}

func (c *Counters) SetA(v int) {
	c.mu.Lock()
	c.a.v = v
	c.mu.Unlock()
}

func (c *Counters) Sum() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.a.v + c.b.v
}

func (c *Counters) A() int { return c.a.v }
