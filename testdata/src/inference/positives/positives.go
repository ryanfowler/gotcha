// Package positives holds code that the locks module must report.
package positives

import "sync"

// ---- Five protected accesses and one unprotected access.

type Store struct {
	mu    sync.Mutex
	items map[string]int
	count int
}

func NewStore() *Store {
	return &Store{items: make(map[string]int)}
}

func (s *Store) Get(k string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.items[k]
}

func (s *Store) Put(k string, v int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.items[k] = v
	s.count++
}

func (s *Store) Delete(k string) {
	s.mu.Lock()
	delete(s.items, k)
	s.count--
	s.mu.Unlock()
}

func (s *Store) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.items)
}

func (s *Store) Has(k string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.items[k]
	return ok
}

func (s *Store) Count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.count
}

func (s *Store) Peek(k string) int {
	return s.items[k] // want `field Store.items is read without holding Store.mu \(guarded in 5/6 accesses; e.g. Get at positives.go:21, Put at positives.go:27\)`
}

func (s *Store) Bump() {
	s.mu.Lock()
	s.count++
	s.mu.Unlock()
	s.count++ // want `field Store.count is written without holding Store.mu \(guarded in 4/5 accesses`
}

// ---- A write under a read lock.

type Cache struct {
	rw   sync.RWMutex
	data map[string]string
	hits int
}

func (c *Cache) Load(k string) string {
	c.rw.RLock()
	defer c.rw.RUnlock()
	return c.data[k]
}

func (c *Cache) Size() int {
	c.rw.RLock()
	defer c.rw.RUnlock()
	return len(c.data)
}

func (c *Cache) Set(k, v string) {
	c.rw.Lock()
	defer c.rw.Unlock()
	c.data[k] = v
}

func (c *Cache) Clear() {
	c.rw.Lock()
	c.data = map[string]string{}
	c.rw.Unlock()
}

func (c *Cache) Touch(k string) {
	c.rw.RLock()
	defer c.rw.RUnlock()
	c.data[k] = "" // want `field Cache.data is written while holding only a read lock on Cache.rw \(written under the write lock in 2 other place\(s\); e.g. Set at positives.go:\d+, Clear at positives.go:\d+\)`
}

// The lower threshold: one exclusive write and one shared write.
func (c *Cache) Hit() {
	c.rw.Lock()
	c.hits++
	c.rw.Unlock()
}

func (c *Cache) HitShared() {
	c.rw.RLock()
	c.hits++ // want `field Cache.hits is written while holding only a read lock on Cache.rw`
	c.rw.RUnlock()
}

// ---- A helper that four callers call with the lock and one without.

type Pool struct {
	mu   sync.Mutex
	free []int
}

func (p *Pool) evict() {
	if len(p.free) > 0 {
		p.free = p.free[1:]
	}
}

func (p *Pool) A() { p.mu.Lock(); p.evict(); p.mu.Unlock() }
func (p *Pool) B() { p.mu.Lock(); p.evict(); p.mu.Unlock() }
func (p *Pool) C() { p.mu.Lock(); defer p.mu.Unlock(); p.evict() }
func (p *Pool) D() { p.mu.Lock(); defer p.mu.Unlock(); p.evict() }

func (p *Pool) E() {
	p.evict() // want `call to evict without holding Pool.mu, which 4 of 5 call sites hold; evict accesses field Pool.free`
}

// ---- A package-level lock that guards the fields of a global.

var (
	regMu    sync.Mutex
	registry = &Registry{}
)

type Registry struct {
	names []string
}

func Register(n string) {
	regMu.Lock()
	registry.names = append(registry.names, n)
	regMu.Unlock()
}

func Names() []string {
	regMu.Lock()
	defer regMu.Unlock()
	return registry.names
}

func NameCount() int {
	regMu.Lock()
	defer regMu.Unlock()
	return len(registry.names)
}

func First() string {
	regMu.Lock()
	defer regMu.Unlock()
	return registry.names[0]
}

func HasNames() bool {
	return len(registry.names) > 0 // want `field Registry.names is read without holding regMu`
}

// ---- A goroutine does not inherit the lock of its creator.

type Worker struct {
	mu   sync.Mutex
	done int
}

func (w *Worker) Inc()     { w.mu.Lock(); w.done++; w.mu.Unlock() }
func (w *Worker) Dec()     { w.mu.Lock(); w.done--; w.mu.Unlock() }
func (w *Worker) Get() int { w.mu.Lock(); defer w.mu.Unlock(); return w.done }
func (w *Worker) Set(v int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.done = v
}

func (w *Worker) Spawn() {
	w.mu.Lock()
	defer w.mu.Unlock()
	go func() {
		w.done++ // want `field Worker.done is written without holding Worker.mu`
	}()
}
