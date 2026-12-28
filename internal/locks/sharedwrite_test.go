package locks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/locks"
	"github.com/ryanfowler/gotcha/internal/report"
)

func TestPossibleWriteUnderRLock(t *testing.T) {
	dir := analyzertest.WriteFiles(t, map[string]string{
		"p/p.go": `package p

import (
	"sync"
	"sync/atomic"
)

type Queue struct {
	mu    sync.RWMutex
	items []int
	last  int
	size  atomic.Int64
	count int
	other sync.Mutex
}

func (q *Queue) Pop() int { return q.pop() }

// The callers of these functions hold a lock without a name.
func (q *Queue) PopWith(l sync.Locker) int {
	l.Lock()
	defer l.Unlock()
	return q.pop() + q.popAtomic() + q.popLocked() + q.popOther() + q.popLast()
}

func (q *Queue) pop() int {
	q.mu.RLock()
	defer q.mu.RUnlock()
	if len(q.items) == 0 {
		return 0
	}
	item := q.items[0]
	q.items = q.items[1:] // want "field Queue.items is written while holding only a read lock"
	return item
}

func (q *Queue) Push(item int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.items = append(q.items, item)
	q.count++
}

func (q *Queue) popAtomic() int {
	q.mu.RLock()
	defer q.mu.RUnlock()
	if q.size.Load() == 0 {
		return 0
	}
	return int(q.size.Add(-1))
}

// The write has the write lock.
func (q *Queue) popLocked() int {
	q.mu.RLock()
	empty := len(q.items) == 0
	q.mu.RUnlock()
	if empty {
		return 0
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.items) > 0 {
		q.items = q.items[1:]
	}
	return len(q.items)
}

// A second lock is around the write.
func (q *Queue) popOther() int {
	q.other.Lock()
	defer q.other.Unlock()
	q.mu.RLock()
	defer q.mu.RUnlock()
	if q.count > 0 {
		q.count--
	}
	return q.count
}

// No other code writes the field with the write lock, so the lock possibly does not protect it.
func (q *Queue) popLast() int {
	q.mu.RLock()
	defer q.mu.RUnlock()
	if q.last == 0 {
		q.last = len(q.items)
	}
	return q.last
}
`,
		"q/q.go": `package q

import (
	"sync"
	"sync/atomic"
)

type Track struct {
	mu    sync.Mutex
	id    int
	count int
	hits  atomic.Int64
	total int64
}

type Value struct{ count int }

type Sender struct {
	mu     sync.RWMutex
	tracks []*Track
	byName map[string]*Track
	values map[string]Value
	main   *Track
}

func (s *Sender) Add(name string, t *Track) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tracks = append(s.tracks, t)
	s.byName[name] = t
	t.count = 1
}

func (s *Sender) Reset() {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, t := range s.tracks {
		t.count = 0 // want "field Track.count is written while holding only a read lock on Sender.mu"
	}
}

func (s *Sender) Hit(name string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if t := s.byName[name]; t != nil {
		t.count++ // want "field Track.count is written while holding only a read lock on Sender.mu"
	}
}

func (s *Sender) ResetLocked() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range s.tracks {
		t.count = 0
	}
}

// Each element has its own lock.
func (s *Sender) ResetEach() {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, t := range s.tracks {
		t.mu.Lock()
		t.count = 0
		t.mu.Unlock()
	}
}

func (s *Sender) ResetAtomic() {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, t := range s.tracks {
		t.hits.Store(0)
		atomic.StoreInt64(&t.total, 0)
	}
}

// Only this call has the object that it changes.
func (s *Sender) Copy(name string) (Value, *Track) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v := s.values[name]
	v.count++
	t := &Track{id: len(s.tracks)}
	t.count = v.count
	return v, t
}

func (s *Sender) CopyAll() []Track {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Track, len(s.tracks))
	for i, t := range s.tracks {
		out[i].id = t.id
		out[i].count = t.count + 1
	}
	return out
}

// The lock does not belong to the object that holds the elements.
func Clear(s *Sender, tracks []*Track) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, t := range tracks {
		t.count = 0
	}
}

// The function selects the element with the write lock.
func (s *Sender) Take(name string) {
	s.mu.Lock()
	t := s.byName[name]
	delete(s.byName, name)
	s.mu.Unlock()
	s.mu.RLock()
	defer s.mu.RUnlock()
	t.count = len(s.tracks)
}
`,
	})
	analyzertest.Run(t, dir, locks.NewAnalyzer(locks.Config{MinAccesses: 4, DominanceRatio: 0.75, Rules: map[string]bool{report.RulePossibleRLockWrite: true}}), "p", "q")
}
