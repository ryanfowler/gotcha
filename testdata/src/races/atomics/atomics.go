// Package atomics mixes atomic and plain accesses to struct fields.
package atomics

import (
	"sync"
	"sync/atomic"
)

type Stats struct {
	hits   int64
	misses int64
	state  uint32
	typed  atomic.Int64
	both   int64
	lockW  int64
	mu     sync.Mutex
}

func (s *Stats) Hit()        { atomic.AddInt64(&s.hits, 1) }
func (s *Stats) Hits() int64 { return s.hits } // want `field Stats.hits is read without sync/atomic, but it is written atomically at atomics.go:\d+; .* atomic.Int64`
func (s *Stats) Reset()      { s.hits = 0 }    // want `field Stats.hits is written without sync/atomic`

// Every access is atomic.
func (s *Stats) Miss()         { atomic.AddInt64(&s.misses, 1) }
func (s *Stats) Misses() int64 { return atomic.LoadInt64(&s.misses) }

// The object is new.
func New() *Stats {
	s := &Stats{}
	s.hits = 5
	s.state = 1
	return s
}

// A helper gets the address and uses it atomically.
func (s *Stats) Set()  { atomic.StoreUint32(&s.state, 1) }
func (s *Stats) Bump() { bump(&s.state) }
func bump(p *uint32)   { atomic.AddUint32(p, 1) }

func (s *Stats) Typed() int64 { return s.typed.Load() }

// Writes hold the mutex. Only readers without the mutex are atomic.
func (s *Stats) WriteBoth()      { s.mu.Lock(); atomic.StoreInt64(&s.both, s.both+1); s.mu.Unlock() }
func (s *Stats) ReadBoth() int64 { return atomic.LoadInt64(&s.both) }

// The mutex does not protect a plain write from an atomic reader.
func (s *Stats) WriteLock()      { s.mu.Lock(); s.lockW++; s.mu.Unlock() } // want `field Stats.lockW is written without sync/atomic, but it is read atomically`
func (s *Stats) ReadLock() int64 { return atomic.LoadInt64(&s.lockW) }

// The goroutines have ended at the plain read.
func count() int64 {
	s := &Stats{}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() { atomic.AddInt64(&s.hits, 1) })
	}
	wg.Wait()
	return s.hits
}

// The type is used as an interface; the plain read still counts.
type getter interface{ Hits() int64 }

var _ getter = (*Stats)(nil)

type Counters struct {
	Writes uint64
}

type Cache struct {
	stats Counters
}

func (c *Cache) Inc()               { atomic.AddUint64(&c.stats.Writes, 1) }
func (c *Cache) Snapshot() Counters { return c.stats } // want `field Cache.stats \(containing Counters.Writes\) is read without sync/atomic, but Counters.Writes is written atomically`

type Snapshotter interface {
	Inc()
	Snapshot() Counters
}

type hiddenCache struct {
	stats Counters
}

func (c *hiddenCache) Inc()               { atomic.AddUint64(&c.stats.Writes, 1) }
func (c *hiddenCache) Snapshot() Counters { return c.stats } // want `field hiddenCache.stats \(containing Counters.Writes\) is read without sync/atomic, but Counters.Writes is written atomically`

func useHidden(s Snapshotter) Counters {
	s.Inc()
	return s.Snapshot()
}

var _ Snapshotter = (*hiddenCache)(nil)

// Safe: the interface methods are only called while holding a mutex.
type guardedCounters struct {
	n int64
}

type guardedCache struct {
	stats guardedCounters
}

func (c *guardedCache) Inc()                      { atomic.AddInt64(&c.stats.n, 1) }
func (c *guardedCache) Snapshot() guardedCounters { return c.stats }

type guardedInterface interface {
	Inc()
	Snapshot() guardedCounters
}

type guardedWrapper struct {
	mu sync.Mutex
	c  guardedInterface
}

func (w *guardedWrapper) run() guardedCounters {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.c.Inc()
	return w.c.Snapshot()
}

var _ guardedInterface = (*guardedCache)(nil)

var globalCounter int64

func init() {
	globalCounter = 1
}

func IncGlobal()       { atomic.AddInt64(&globalCounter, 1) }
func GetGlobal() int64 { return globalCounter } // want `variable globalCounter is read without sync/atomic, but it is written atomically`

type DirectAtomic struct {
	n int64
}

func (d *DirectAtomic) Add() { atomic.AddInt64(&d.n, 1) }
func (d *DirectAtomic) Copy() DirectAtomic {
	return *d // want `struct DirectAtomic \(containing DirectAtomic.n\) is read without sync/atomic, but DirectAtomic.n is written atomically`
}

func freshDirectAtomic() DirectAtomic {
	d := &DirectAtomic{}
	return *d
}

type publishedItem struct {
	pending int32
}

type itemQueue struct {
	mu    sync.Mutex
	items []*publishedItem
}

func (q *itemQueue) Add(it *publishedItem) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.items = append(q.items, it)
}

func (q *itemQueue) Publish() {
	it := &publishedItem{}
	q.Add(it)
	it.pending++ // want `field publishedItem.pending is written without sync/atomic, but it is written atomically`
}

func decPublished(it *publishedItem) {
	atomic.AddInt32(&it.pending, -1)
}

type TypedCounters struct {
	Writes atomic.Int64
}

type TypedCache struct {
	stats TypedCounters
}

func (c *TypedCache) Inc()                    { c.stats.Writes.Add(1) }
func (c *TypedCache) Snapshot() TypedCounters { return c.stats } // want `field TypedCache\.stats \(containing TypedCounters\.Writes\) is read without sync/atomic, but TypedCounters\.Writes is written atomically`

type DirectTypedAtomic struct {
	n atomic.Int64
}

func (d *DirectTypedAtomic) Add() { d.n.Add(1) }
func (d *DirectTypedAtomic) Copy() DirectTypedAtomic {
	return *d // want `struct DirectTypedAtomic \(containing DirectTypedAtomic\.n\) is read without sync/atomic, but DirectTypedAtomic\.n is written atomically`
}

func freshDirectTypedAtomic() DirectTypedAtomic {
	d := &DirectTypedAtomic{}
	return *d
}

type ReadOnlyTypedAtomic struct {
	n atomic.Int64
}

func (r *ReadOnlyTypedAtomic) Load() int64               { return r.n.Load() }
func (r *ReadOnlyTypedAtomic) Copy() ReadOnlyTypedAtomic { return *r }

// The result of the addition is not used: it tells nothing about the
// other goroutines. Thus it is not a wait.
type RoundRobin struct {
	next  uint32
	refs  int32
	total int64
}

func (r *RoundRobin) Pick(pool []func() bool) int {
	for range pool {
		atomic.AddUint32(&r.next, 1)
		i := int(r.next) % len(pool) // want `field RoundRobin.next is read without sync/atomic, but it is written atomically`
		if pool[i]() {
			return i
		}
	}
	return -1
}

// The result tells that no other goroutine uses the object.
func (r *RoundRobin) Release() {
	if atomic.AddInt32(&r.refs, -1) == 0 {
		r.refs = 1
	}
}

// The function waits between the addition and the read.
func (r *RoundRobin) Sum(wg *sync.WaitGroup) int64 {
	atomic.AddInt64(&r.total, 1)
	wg.Wait()
	return r.total
}

// The addition is to another object.
func (r *RoundRobin) Other(o *RoundRobin, wg *sync.WaitGroup) int64 {
	wg.Wait()
	atomic.AddInt64(&o.total, 1)
	return r.total
}
