// Package traps holds code that the locks module must not report.
package traps

import (
	"sync"
	"sync/atomic"
)

// Each trap below has six accesses that hold the lock and one access that
// does not. Only the suppression filter that the trap names keeps the
// analyzer silent: without the filter, the ratio is 6/7.

// ---- Filter: constructor. NewStore writes fields without the lock.

type Store struct {
	mu    sync.Mutex
	items map[string]int
}

func NewStore() *Store {
	s := &Store{}
	s.items = make(map[string]int)
	return s
}

func (s *Store) Get(k string) int { s.mu.Lock(); defer s.mu.Unlock(); return s.items[k] }
func (s *Store) Put(k string)     { s.mu.Lock(); defer s.mu.Unlock(); s.items[k] = 1 }
func (s *Store) Del(k string)     { s.mu.Lock(); defer s.mu.Unlock(); delete(s.items, k) }
func (s *Store) Len() int         { s.mu.Lock(); defer s.mu.Unlock(); return len(s.items) }
func (s *Store) Has(k string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.items[k]
	return ok
}
func (s *Store) Reset() { s.mu.Lock(); defer s.mu.Unlock(); s.items = map[string]int{} }

// ---- Filter: constructor helper. fill runs only on a private object.

type Filled struct {
	mu sync.Mutex
	n  int
}

func NewFilled() *Filled {
	f := &Filled{}
	f.fill()
	return f
}

func (f *Filled) fill() { f.n = 1 }

func (f *Filled) A() { f.mu.Lock(); f.n++; f.mu.Unlock() }
func (f *Filled) B() { f.mu.Lock(); f.n++; f.mu.Unlock() }
func (f *Filled) C() { f.mu.Lock(); f.n++; f.mu.Unlock() }
func (f *Filled) D() { f.mu.Lock(); f.n++; f.mu.Unlock() }
func (f *Filled) E() { f.mu.Lock(); f.n++; f.mu.Unlock() }
func (f *Filled) F() { f.mu.Lock(); f.n++; f.mu.Unlock() }

// ---- Filter: immutable after init. limit is written only in the
// constructor. One reader holds no lock; six hold it for another reason.

type Config struct {
	mu      sync.Mutex
	name    string
	limit   int
	current int
}

func NewConfig(name string, limit int) *Config {
	c := &Config{}
	c.name = name
	c.limit = limit
	return c
}

func (c *Config) Limit() int { return c.limit }

func (c *Config) Use1() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.current++
	return c.current < c.limit
}
func (c *Config) Use2() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.current--
	return c.current < c.limit
}
func (c *Config) Use3() bool { c.mu.Lock(); defer c.mu.Unlock(); return c.current < c.limit }
func (c *Config) Use4() bool { c.mu.Lock(); defer c.mu.Unlock(); return c.current == c.limit }
func (c *Config) Use5() bool { c.mu.Lock(); defer c.mu.Unlock(); return c.current > c.limit }
func (c *Config) Use6() bool { c.mu.Lock(); defer c.mu.Unlock(); return c.current != c.limit }

// The case of the specification: ten readers without the lock.
func (c *Config) R1() string  { return c.name }
func (c *Config) R2() string  { return c.name }
func (c *Config) R3() string  { return c.name }
func (c *Config) R4() string  { return c.name }
func (c *Config) R5() string  { return c.name }
func (c *Config) R6() string  { return c.name }
func (c *Config) R7() string  { return c.name }
func (c *Config) R8() string  { return c.name }
func (c *Config) R9() string  { return c.name }
func (c *Config) R10() string { return c.name }

// ---- Filter: sync.Once. The write inside Do holds no lock.

type Lazy struct {
	mu   sync.Mutex
	once sync.Once
	conn map[string]int
}

func (l *Lazy) start() {
	l.once.Do(func() {
		l.conn = make(map[string]int)
	})
}

func (l *Lazy) Get(k string) int { l.start(); l.mu.Lock(); defer l.mu.Unlock(); return l.conn[k] }
func (l *Lazy) Put(k string)     { l.start(); l.mu.Lock(); defer l.mu.Unlock(); l.conn[k] = 1 }
func (l *Lazy) Del(k string)     { l.start(); l.mu.Lock(); defer l.mu.Unlock(); delete(l.conn, k) }
func (l *Lazy) Len() int         { l.start(); l.mu.Lock(); defer l.mu.Unlock(); return len(l.conn) }
func (l *Lazy) Inc(k string)     { l.start(); l.mu.Lock(); defer l.mu.Unlock(); l.conn[k]++ }
func (l *Lazy) Dec(k string)     { l.start(); l.mu.Lock(); defer l.mu.Unlock(); l.conn[k]-- }

// ---- Filter: sync/atomic function. One atomic read holds no lock.

type Stats struct {
	mu  sync.Mutex
	raw int64
}

func (s *Stats) Raw() int64 { return atomic.LoadInt64(&s.raw) }

func (s *Stats) A() { s.mu.Lock(); atomic.AddInt64(&s.raw, 1); s.mu.Unlock() }
func (s *Stats) B() { s.mu.Lock(); atomic.AddInt64(&s.raw, 1); s.mu.Unlock() }
func (s *Stats) C() { s.mu.Lock(); atomic.AddInt64(&s.raw, 1); s.mu.Unlock() }
func (s *Stats) D() { s.mu.Lock(); atomic.AddInt64(&s.raw, 1); s.mu.Unlock() }
func (s *Stats) E() { s.mu.Lock(); atomic.StoreInt64(&s.raw, 0); s.mu.Unlock() }
func (s *Stats) F() { s.mu.Lock(); atomic.StoreInt64(&s.raw, 0); s.mu.Unlock() }

// ---- Filter: synchronization-primitive type. A WaitGroup next to fields
// that the mutex guards, and a channel that the field always keeps.

type Meter struct {
	mu   sync.Mutex
	wg   sync.WaitGroup
	done chan struct{}
}

func (m *Meter) Wait()                 { m.wg.Wait() }
func (m *Meter) Done() <-chan struct{} { return m.done }

func (m *Meter) A() { m.mu.Lock(); m.wg.Add(1); _ = m.done; m.mu.Unlock() }
func (m *Meter) B() { m.mu.Lock(); m.wg.Add(1); _ = m.done; m.mu.Unlock() }
func (m *Meter) C() { m.mu.Lock(); m.wg.Add(1); _ = m.done; m.mu.Unlock() }
func (m *Meter) D() { m.mu.Lock(); m.wg.Done(); _ = m.done; m.mu.Unlock() }
func (m *Meter) E() { m.mu.Lock(); m.wg.Done(); _ = m.done; m.mu.Unlock() }
func (m *Meter) F() {
	m.mu.Lock()
	m.wg = sync.WaitGroup{}
	m.mu.Unlock()
}

func NewMeter() *Meter { return &Meter{done: make(chan struct{})} }

// ---- Filter: type with its own mutex. The inner counter locks itself.

type counter struct {
	mu sync.Mutex
	n  int
}

func (c *counter) inc() { c.mu.Lock(); c.n++; c.mu.Unlock() }

type Holder struct {
	mu    sync.Mutex
	inner counter
}

func (h *Holder) Inc() { h.inner.inc() }

func (h *Holder) A() { h.mu.Lock(); h.inner.inc(); h.mu.Unlock() }
func (h *Holder) B() { h.mu.Lock(); h.inner.inc(); h.mu.Unlock() }
func (h *Holder) C() { h.mu.Lock(); h.inner.inc(); h.mu.Unlock() }
func (h *Holder) D() { h.mu.Lock(); h.inner.inc(); h.mu.Unlock() }
func (h *Holder) E() { h.mu.Lock(); h.inner.inc(); h.mu.Unlock() }
func (h *Holder) F() { h.mu.Lock(); h.inner = counter{}; h.mu.Unlock() }

// ---- Filter: dynamic locks. The struct selects a lock by index, so
// the analysis cannot tell which lock guards total.

type Sharded struct {
	mu    sync.Mutex
	locks []sync.Mutex
	data  []map[string]int
	total int
}

func (s *Sharded) Put(i int, k string) {
	s.locks[i].Lock()
	s.data[i][k] = 1
	s.locks[i].Unlock()
}

func (s *Sharded) Total() int { return s.total }

func (s *Sharded) A() { s.mu.Lock(); s.total++; s.mu.Unlock() }
func (s *Sharded) B() { s.mu.Lock(); s.total++; s.mu.Unlock() }
func (s *Sharded) C() { s.mu.Lock(); s.total++; s.mu.Unlock() }
func (s *Sharded) D() { s.mu.Lock(); s.total++; s.mu.Unlock() }
func (s *Sharded) E() { s.mu.Lock(); s.total--; s.mu.Unlock() }
func (s *Sharded) F() { s.mu.Lock(); s.total--; s.mu.Unlock() }

// ---- A struct without a mutex that never leaves its function.

type scratch struct {
	sum   int
	count int
}

func Average(xs []int) int {
	sc := &scratch{}
	for _, x := range xs {
		sc.sum += x
		sc.count++
	}
	if sc.count == 0 {
		return 0
	}
	return sc.sum / sc.count
}

// ---- A conditional lock is not an unlocked access.

type Cond struct {
	mu sync.Mutex
	n  int
}

func (c *Cond) A() { c.mu.Lock(); c.n++; c.mu.Unlock() }
func (c *Cond) B() { c.mu.Lock(); c.n++; c.mu.Unlock() }
func (c *Cond) C() { c.mu.Lock(); c.n++; c.mu.Unlock() }
func (c *Cond) D() { c.mu.Lock(); c.n++; c.mu.Unlock() }

func (c *Cond) Maybe(lock bool) {
	if lock {
		c.mu.Lock()
		defer c.mu.Unlock()
	}
	c.n++
}

func (c *Cond) Try() {
	if !c.mu.TryLock() {
		return
	}
	c.n++
	c.mu.Unlock()
}

// ---- A callback with unknown callers.

func (c *Cond) onEvent() {
	c.n++
}

func (c *Cond) Subscribe(register func(func())) {
	register(c.onEvent)
}

// ---- Swap and process: the batch is private after the swap.

type Queue struct {
	mu    sync.Mutex
	batch *batch
}

type batch struct {
	items []int
	sum   int
}

func (q *Queue) Add(v int) {
	q.mu.Lock()
	q.batch.items = append(q.batch.items, v)
	q.batch.sum += v
	q.mu.Unlock()
}

func (q *Queue) Sum() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.batch.sum
}

func (q *Queue) Len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.batch.items)
}

func (q *Queue) Reset() {
	q.mu.Lock()
	q.batch.sum = 0
	q.batch.items = nil
	q.mu.Unlock()
}

func (q *Queue) Flush() int {
	q.mu.Lock()
	b := q.batch
	q.batch = &batch{}
	q.mu.Unlock()
	b.items = nil
	return b.sum
}

// ---- Too few accesses to infer anything.

type Small struct {
	mu sync.Mutex
	v  int
}

func (s *Small) Set(v int) { s.mu.Lock(); s.v = v; s.mu.Unlock() }
func (s *Small) Get() int  { return s.v }

// ---- A helper that only init calls runs before any goroutine starts.

var table = &Table{}

type Table struct {
	mu   sync.Mutex
	rows map[string]int
}

func init() {
	fillTable()
}

func fillTable() {
	table.rows = map[string]int{"a": 1}
}

func (t *Table) Get(k string) int { t.mu.Lock(); defer t.mu.Unlock(); return t.rows[k] }
func (t *Table) Put(k string)     { t.mu.Lock(); defer t.mu.Unlock(); t.rows[k] = 1 }
func (t *Table) Del(k string)     { t.mu.Lock(); defer t.mu.Unlock(); delete(t.rows, k) }
func (t *Table) Len() int         { t.mu.Lock(); defer t.mu.Unlock(); return len(t.rows) }

// ---- A new object in each loop iteration.

type Job struct {
	mu   sync.Mutex
	done func()
	n    int
}

func (j *Job) Run()       { j.mu.Lock(); j.done(); j.n++; j.mu.Unlock() }
func (j *Job) Again()     { j.mu.Lock(); j.done(); j.n++; j.mu.Unlock() }
func (j *Job) Cancel()    { j.mu.Lock(); j.done = nil; j.n = 0; j.mu.Unlock() }
func (j *Job) Replace()   { j.mu.Lock(); j.done = func() {}; j.mu.Unlock() }
func (j *Job) Count() int { j.mu.Lock(); defer j.mu.Unlock(); return j.n }

func Produce(out chan<- *Job, k int) {
	for i := 0; i < k; i++ {
		j := &Job{}
		j.done = func() {}
		j.n = i
		out <- j
	}
}

// ---- One function that selects a field many times under another lock.

type Owner struct {
	mu sync.Mutex
}

type Item struct {
	mu    sync.Mutex
	owner *Owner
	list  []int
}

func (it *Item) compact() {
	it.owner.mu.Lock()
	for i := 0; i < len(it.list); i++ {
		if it.list[i] == 0 {
			it.list[i] = it.list[len(it.list)-1]
			it.list = it.list[:len(it.list)-1]
		}
	}
	it.owner.mu.Unlock()
}

func (it *Item) Compact() { it.mu.Lock(); it.compact(); it.mu.Unlock() }

func (it *Item) First() int {
	it.mu.Lock()
	defer it.mu.Unlock()
	return it.list[0]
}
