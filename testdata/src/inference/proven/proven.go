// Package proven holds fixtures for the difference between a proven defect
// and a statistical outlier. The message of a proven defect tells where the
// function held the lock.
package proven

import (
	"context"
	"fmt"
	"sync"
)

type S struct {
	mu     sync.Mutex
	n      int
	max    int
	conn   *int
	ready  bool
	closed bool
	Public int
}

func (s *S) Set(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.n, s.max, s.conn, s.ready, s.Public = n, n, &n, true, n
}

func (s *S) Reset() {
	s.mu.Lock()
	s.n, s.max, s.conn, s.ready, s.Public = 0, 0, nil, false, 0
	s.mu.Unlock()
}

func (s *S) Sum() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.n + s.max + *s.conn + s.Public
}

func (s *S) Add(n int) {
	s.mu.Lock()
	s.n += n
	s.n += 2 * n
	s.n += 3 * n
	s.n += 4 * n
	s.n += 5 * n
	s.n += 6 * n
	s.n += 7 * n
	s.mu.Unlock()
}

func (s *S) Sum2() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.n + s.max + *s.conn + s.Public
}

func (s *S) Sum3() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.n + s.max + *s.conn + s.Public
}

func (s *S) Sum4() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.n + s.max + *s.conn + s.Public
}

// ---- Proven.

func (s *S) ReadTwice() int {
	s.mu.Lock()
	n := s.n
	s.mu.Unlock()
	return n + s.n // want `field S.n is read without holding S.mu, which the function held for the same field at line 74 and then released`
}

func (s *S) LostUpdate() {
	s.mu.Lock()
	n := s.n
	s.mu.Unlock()
	s.n = n + 1 // want `field S.n is written without holding S.mu, which the function held`
}

func (s *S) Limit(id int) error {
	s.mu.Lock()
	if id > s.max {
		s.mu.Unlock()
		return fmt.Errorf("%d is more than %d", id, s.max) // want `field S.max is read without holding S.mu, which the function held`
	}
	s.ready = true // on another path
	s.mu.Unlock()
	return nil
}

// Reset can assign nil after the check.
func (s *S) WhenSet() *int {
	s.mu.Lock()
	if s.conn == nil {
		s.mu.Unlock()
		return nil
	}
	s.mu.Unlock()
	return s.conn // want `field S.conn is read after the function released S.mu, which it held for the same field`
}

// ---- Outliers: the code can be correct.

// No statement takes the lock: the caller can know that it is not necessary.
func (s *S) Peek() int {
	return s.n // want `field S.n is read without holding S.mu \(guarded`
}

// After a wait, the writers can be gone.
func (s *S) AfterWait(ctx context.Context) int {
	s.mu.Lock()
	n := s.n
	s.mu.Unlock()
	<-ctx.Done()
	return n + s.n // want `field S.n is read without holding S.mu \(guarded`
}

// No other goroutine uses a closed object.
func (s *S) Close() *int {
	s.mu.Lock()
	s.closed = true
	_ = s.conn
	s.mu.Unlock()
	return s.conn // want `field S.conn is read without holding S.mu \(guarded`
}

// The field does not change after the object is ready.
func (s *S) WhenReady() *int {
	s.mu.Lock()
	_ = s.conn
	if !s.ready {
		s.mu.Unlock()
		return nil
	}
	s.mu.Unlock()
	return s.conn // want `field S.conn is read without holding S.mu \(guarded`
}

// The documentation of an exported field can give other rules.
func (s *S) Exported() int {
	s.mu.Lock()
	n := s.Public
	s.mu.Unlock()
	return n + s.Public // want `field S.Public is read without holding S.mu \(guarded`
}

// Only one goroutine writes the field, and it can read without the lock.
type owned struct {
	mu sync.Mutex
	n  int
}

func (o *owned) Run() int {
	o.mu.Lock()
	o.n++
	o.mu.Unlock()
	return o.n // want `field owned.n is read without holding owned.mu \(guarded`
}

func (o *owned) A() int { o.mu.Lock(); defer o.mu.Unlock(); return o.n }
func (o *owned) B() int { o.mu.Lock(); defer o.mu.Unlock(); return o.n }
func (o *owned) C() int { o.mu.Lock(); defer o.mu.Unlock(); return o.n }
func (o *owned) D() int { o.mu.Lock(); defer o.mu.Unlock(); return o.n }

// The field has too few accesses for a guard by statistics.
type Cache struct {
	mu     sync.RWMutex
	client *int
	once   *int
	state  *int
	frozen bool
	hook   func()
	last   int
}

func (c *Cache) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.client = nil
}

func (c *Cache) Client() *int {
	c.mu.RLock()
	if c.client != nil {
		c.mu.RUnlock()
		return c.client // want `field Cache.client is read after the function released Cache.mu`
	}
	c.mu.RUnlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.client == nil {
		c.client = new(int)
	}
	return c.client
}

// The field gets its value one time.
func (c *Cache) Once() *int {
	c.mu.RLock()
	if c.once != nil {
		c.mu.RUnlock()
		return c.once // want `field Cache.once is read without holding Cache.mu \(guarded`
	}
	c.mu.RUnlock()
	return nil
}

func (c *Cache) initOnce() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.once == nil {
		c.once = new(int)
	}
}

// The writer stops when the cache is frozen.
func (c *Cache) SetState(p *int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.frozen {
		c.state = p
	}
}

func (c *Cache) Freeze() *int {
	c.mu.Lock()
	_ = c.state
	c.frozen = true
	c.mu.Unlock()
	return c.state // want `field Cache.state is read after the function released Cache.mu, which every write`
}

// Only this function writes the field.
func (c *Cache) Next() int {
	c.mu.Lock()
	c.last++
	c.mu.Unlock()
	return c.last // want `field Cache.last is read after the function released Cache.mu, which every write`
}

// An error stays after the first one.
type Closer struct {
	mu      sync.Mutex
	err     error
	servers [2]*int
}

func (c *Closer) Fail(err error) {
	c.mu.Lock()
	c.err = err
	c.mu.Unlock()
}

func (c *Closer) Next() error {
	c.mu.Lock()
	if c.err != nil {
		c.mu.Unlock()
		return c.err // want `field Closer.err is read after the function released Closer.mu, which every write`
	}
	c.mu.Unlock()
	return nil
}

// The functions use different elements.
func (c *Closer) First() *int {
	c.mu.Lock()
	c.servers[0] = new(int)
	c.mu.Unlock()
	return c.servers[0] // want `field Closer.servers is read after the function released Closer.mu, which every write`
}

func (c *Closer) Second() {
	c.mu.Lock()
	c.servers[1] = new(int)
	c.mu.Unlock()
}

// ring gets its slice in the constructor, and the lock protects the elements. The
// length does not change.
type ring struct {
	mu      sync.Mutex
	entries []int
	next    int
}

func newRing(n int) *ring { return &ring{entries: make([]int, n)} }

func (r *ring) Record(v int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.entries[r.next] = v
	r.next = (r.next + 1) % len(r.entries)
}

func (r *ring) Last() int {
	if len(r.entries) == 0 {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.entries[r.next]
}

// Peek loads the slice without the lock, and uses the elements with the lock.
func (r *ring) Peek() int {
	entries := r.entries
	r.mu.Lock()
	defer r.mu.Unlock()
	return entries[r.next] + r.entries[0]
}

func (r *ring) Room() int {
	free := cap(r.entries)
	r.mu.Lock()
	defer r.mu.Unlock()
	return free - len(r.entries)
}

func (r *ring) Clear() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range r.entries {
		r.entries[i] = 0
	}
	r.entries[0], r.entries[1], r.entries[2] = 1, 2, 3
}

// growing gets a new slice when it adds an entry. The length changes too.
type growing struct {
	mu      sync.Mutex
	entries []int
}

func newGrowing() *growing { return &growing{entries: make([]int, 0, 8)} }

func (g *growing) Add(v int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.entries = append(g.entries, v)
}

func (g *growing) Last() int {
	if len(g.entries) == 0 { // want `field growing.entries is read without holding growing.mu`
		return 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.entries[len(g.entries)-1]
}

// counts has a map. Its length is a part of its contents.
type counts struct {
	mu sync.Mutex
	m  map[string]int
}

func newCounts() *counts { return &counts{m: map[string]int{}} }

func (c *counts) Add(k string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.m[k]++
}

func (c *counts) Remove(k string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.m, k)
}

func (c *counts) Size() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.m)
}

func (c *counts) Get(k string) int {
	if len(c.m) == 0 { // want `field counts.m is read without holding counts.mu`
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.m[k]
}
