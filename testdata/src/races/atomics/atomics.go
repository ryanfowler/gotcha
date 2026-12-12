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
