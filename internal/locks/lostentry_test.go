package locks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/locks"
	"github.com/ryanfowler/gotcha/internal/report"
)

func TestLostMapEntry(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{"p/p.go": `package p

import (
	"sync"
	"sync/atomic"
)

type entry struct {
	files map[string]int
	n     int
}

func (e *entry) add(name string) { e.files[name]++ }
func (e *entry) len() int        { return len(e.files) }

func newEntry() *entry { return &entry{files: make(map[string]int)} }

type store struct {
	mu      sync.RWMutex
	entries map[string]*entry
	locks   map[string]*sync.Mutex
	counts  sync.Map
	closed  bool
}

func (s *store) Update(key, name string) {
	s.mu.RLock()
	e, ok := s.entries[key]
	s.mu.RUnlock()
	if !ok {
		e = &entry{files: make(map[string]int)}
		s.mu.Lock()
		s.entries[key] = e // want "this store to s.entries can replace the entry that another goroutine made after the lookup at line 28"
		s.mu.Unlock()
	}
	e.add(name)
}

func (s *store) UpdateNil(key string) {
	s.mu.Lock()
	e := s.entries[key]
	s.mu.Unlock()
	if e == nil {
		e = newEntry()
		s.mu.Lock()
		s.entries[key] = e // want "this store to s.entries can replace the entry"
		s.mu.Unlock()
	}
	e.n++
}

// Two callers get two mutexes for one key.
func (s *store) MutexOf(key string) *sync.Mutex {
	s.mu.RLock()
	l, ok := s.locks[key]
	s.mu.RUnlock()
	if ok {
		return l
	}
	l = &sync.Mutex{}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.locks[key] = l // want "this store to s.locks can replace the entry"
	return l
}

func (s *store) Count(key string) {
	v, ok := s.counts.Load(key)
	if !ok {
		v = new(atomic.Int64)
		s.counts.Store(key, v) // want "this store to s.counts can replace the entry"
	}
	v.(*atomic.Int64).Add(1)
}

func (s *store) Add(key string, by uint64) {
	var sum *uint64
	if v, ok := s.counts.Load(key); ok {
		sum = v.(*uint64)
	} else {
		sum = new(uint64)
		s.counts.Store(key, sum) // want "this store to s.counts can replace the entry"
	}
	atomic.AddUint64(sum, by)
}

// Correct: the function looks again under the lock.
func (s *store) Again(key string) {
	s.mu.RLock()
	e, ok := s.entries[key]
	s.mu.RUnlock()
	if !ok {
		s.mu.Lock()
		if e, ok = s.entries[key]; !ok {
			e = newEntry()
			s.entries[key] = e
		}
		s.mu.Unlock()
	}
	e.n++
}

// Correct: a helper looks again under the lock.
func (s *store) AgainInHelper(key string) {
	s.mu.RLock()
	e, ok := s.entries[key]
	s.mu.RUnlock()
	if !ok {
		s.mu.Lock()
		if s.has(key) {
			s.mu.Unlock()
			return
		}
		e = newEntry()
		s.entries[key] = e
		s.mu.Unlock()
	}
	e.n++
}

func (s *store) has(key string) bool { return s.entries[key] != nil }

// Correct: one lock for the lookup and the store.
func (s *store) OneLock(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.entries[key]
	if !ok {
		e = newEntry()
		s.entries[key] = e
	}
	e.n++
}

// Correct: the callers hold the lock.
func (s *store) add(key string) {
	v, ok := s.counts.Load(key)
	var e *entry
	if ok {
		e = v.(*entry)
	} else {
		e = newEntry()
		s.counts.Store(key, e)
	}
	e.n++
}

func (s *store) AddLocked(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.add(key)
}

// Correct: no code changes the entry after the store.
func (s *store) Cached(key string) int {
	s.mu.RLock()
	e, ok := s.entries[key]
	s.mu.RUnlock()
	if !ok {
		e = newEntry()
		e.add(key)
		s.mu.Lock()
		s.entries[key] = e
		s.mu.Unlock()
	}
	return e.len()
}

// Correct: the key is another one.
func (s *store) Copy(from, to string) {
	s.mu.RLock()
	_, ok := s.entries[from]
	s.mu.RUnlock()
	if !ok {
		e := newEntry()
		s.mu.Lock()
		s.entries[to] = e
		s.mu.Unlock()
		e.n++
	}
}

// Correct: only one goroutine makes entries.
// Correct: one goroutine makes the entry, and the others wait for it.
type pool struct {
	mu      sync.Mutex
	entries map[string]*entry
	making  map[string]chan struct{}
}

func (p *pool) Get(key string) *entry {
	p.mu.Lock()
	if e := p.entries[key]; e != nil {
		p.mu.Unlock()
		return e
	}
	wait, ok := p.making[key]
	if !ok {
		wait = make(chan struct{})
		p.making[key] = wait
	}
	p.mu.Unlock()
	if ok {
		<-wait
		return nil
	}
	e := newEntry()
	p.mu.Lock()
	delete(p.making, key)
	close(wait)
	p.entries[key] = e
	p.mu.Unlock()
	e.n++
	return e
}

type loop struct {
	mu      sync.RWMutex
	entries map[string]*entry
	in      chan string
}

func start() *loop {
	l := &loop{entries: make(map[string]*entry), in: make(chan string)}
	go l.run()
	return l
}

func (l *loop) run() {
	for key := range l.in {
		l.mu.RLock()
		e, ok := l.entries[key]
		l.mu.RUnlock()
		if !ok {
			e = newEntry()
			l.mu.Lock()
			l.entries[key] = e
			l.mu.Unlock()
		}
		e.n++
	}
}

func (l *loop) Len() int {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return len(l.entries)
}

var _ = start
`})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	cfg := locks.DefaultConfig()
	cfg.Rules = map[string]bool{report.RuleLostMapEntry: true}
	analysistest.Run(t, dir, locks.NewAnalyzer(cfg), "p")
}
