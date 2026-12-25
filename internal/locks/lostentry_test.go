package locks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/locks"
	"github.com/ryanfowler/gotcha/internal/report"
)

func TestLostMapEntry(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{"p/p.go": `package p

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	mrand "math/rand"
	"strconv"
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
	claimed map[string]bool
	misses  map[string]int
}

func (s *store) Update(key, name string) {
	s.mu.RLock()
	e, ok := s.entries[key]
	s.mu.RUnlock()
	if !ok {
		e = &entry{files: make(map[string]int)}
		s.mu.Lock()
		s.entries[key] = e // want "this store to s.entries can replace the entry that another goroutine made after the lookup at line 36"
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

// Correct: the function looks again under the lock.
func (s *store) CountAgain(key string) {
	v, ok := s.counts.Load(key)
	if !ok {
		s.mu.Lock()
		if v, ok = s.counts.Load(key); !ok {
			v = new(atomic.Int64)
			s.counts.Store(key, v)
		}
		s.mu.Unlock()
	}
	v.(*atomic.Int64).Add(1)
}

// One path releases the lock after the second lookup.
func (s *store) CountSlowly(key string, slow bool) {
	v, ok := s.counts.Load(key)
	if !ok {
		s.mu.Lock()
		if v, ok = s.counts.Load(key); !ok {
			if slow {
				s.mu.Unlock()
				s.mu.Lock()
			}
			v = new(atomic.Int64)
			s.counts.Store(key, v) // want "this store to s.counts can replace the entry"
		}
		s.mu.Unlock()
	}
	v.(*atomic.Int64).Add(1)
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

// Correct: a flag tells the other goroutines to leave the entry alone.
func (s *store) Claim(key string) {
	s.mu.Lock()
	_, ok := s.entries[key]
	claimed := s.claimed[key]
	s.claimed[key] = true
	s.mu.Unlock()
	if ok || claimed {
		return
	}
	e := newEntry()
	s.mu.Lock()
	s.entries[key] = e
	s.mu.Unlock()
	e.n++
}

func (s *store) CountMisses(key string) {
	s.mu.Lock()
	e, ok := s.entries[key]
	if !ok {
		s.misses[key]++
		s.closed = false
	}
	s.mu.Unlock()
	if !ok {
		e = newEntry()
		s.mu.Lock()
		s.entries[key] = e // want "this store to s.entries can replace the entry"
		s.mu.Unlock()
	}
	e.n++
}

type request struct{ key string }

func (s *store) FieldKey(r *request) {
	s.mu.RLock()
	e, ok := s.entries[r.key]
	s.mu.RUnlock()
	if !ok {
		e = newEntry()
		s.mu.Lock()
		s.entries[r.key] = e // want "this store to s.entries can replace the entry"
		s.mu.Unlock()
	}
	e.n++
}

// Correct: the function changes the key.
func (s *store) OtherFieldKey(r *request) {
	s.mu.RLock()
	e, ok := s.entries[r.key]
	s.mu.RUnlock()
	if !ok {
		r.key = "default"
		e = newEntry()
		s.mu.Lock()
		s.entries[r.key] = e
		s.mu.Unlock()
	}
	e.n++
}

// Correct: an int and an int64 are different keys.
func (s *store) TypedKeys() {
	v, ok := s.counts.Load(int(1))
	if !ok {
		v = new(atomic.Int64)
		s.counts.Store(int64(1), v)
	}
	v.(*atomic.Int64).Add(1)
}

func (s *store) OtherLookups(key string, o *other) {
	s.mu.RLock()
	e, ok := s.entries[key]
	s.mu.RUnlock()
	if !ok && o.has(key) {
		s.mu.RLock()
		_ = s.entries[key]
		s.mu.RUnlock()
		s.mu.Lock()
		_ = s.entries["first"]
		e = newEntry()
		s.entries[key] = e // want "this store to s.entries can replace the entry"
		s.mu.Unlock()
	}
	e.n++
}

type other struct{ entries map[string]int }

func (o *other) has(key string) bool { return o.entries[key] > 0 }

func StartWorkers(n int) {
	s := &store{entries: make(map[string]*entry)}
	for range n {
		go s.work("key")
	}
}

func (s *store) work(key string) {
	s.mu.RLock()
	e, ok := s.entries[key]
	s.mu.RUnlock()
	if !ok {
		e = newEntry()
		s.mu.Lock()
		s.entries[key] = e // want "this store to s.entries can replace the entry"
		s.mu.Unlock()
	}
	e.n++
}

// Correct: each goroutine has its own object.
type single struct {
	mu      sync.RWMutex
	entries map[string]*entry
}

func StartSingles(n int) {
	for range n {
		s := &single{entries: make(map[string]*entry)}
		go s.work("key")
	}
}

func (s *single) work(key string) {
	s.mu.RLock()
	e, ok := s.entries[key]
	s.mu.RUnlock()
	if !ok {
		e = newEntry()
		s.mu.Lock()
		s.entries[key] = e
		s.mu.Unlock()
	}
	e.n++
}

// Correct: only one goroutine makes entries.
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

func newID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Correct: two goroutines do not get the same random name.
func (c *store) Create() *entry {
	id := newID()
	c.mu.RLock()
	_, ok := c.entries[id]
	c.mu.RUnlock()
	if ok {
		return nil
	}
	e := newEntry()
	c.mu.Lock()
	c.entries[id] = e
	c.mu.Unlock()
	e.n++
	return e
}

func (c *store) Shard() *entry {
	id := strconv.Itoa(len(c.name()))
	c.mu.RLock()
	_, ok := c.entries[id]
	c.mu.RUnlock()
	if ok {
		return nil
	}
	e := newEntry()
	c.mu.Lock()
	c.entries[id] = e // want "can replace the entry"
	c.mu.Unlock()
	e.n++
	return e
}

func (c *store) name() string { return "x" }

func letters(n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = "abcdef"[mrand.Intn(6)]
	}
	return "id-" + string(b)
}

func sampled() string {
	if mrand.Intn(100) == 0 {
		println("sampled")
	}
	return "main"
}

func half(b []byte) string {
	if b[0] > 100 {
		return "high"
	}
	return "low"
}

func random() []byte {
	b := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		panic(err)
	}
	return b
}

func (c *store) Letters() *entry {
	id := letters(10)
	c.mu.RLock()
	_, ok := c.entries[id]
	c.mu.RUnlock()
	if ok {
		return nil
	}
	e := newEntry()
	c.mu.Lock()
	c.entries[id] = e
	c.mu.Unlock()
	e.n++
	return e
}

func (c *store) Formatted() *entry {
	id := fmt.Sprintf("%x", random())
	c.mu.RLock()
	_, ok := c.entries[id]
	c.mu.RUnlock()
	if ok {
		return nil
	}
	e := newEntry()
	c.mu.Lock()
	c.entries[id] = e
	c.mu.Unlock()
	e.n++
	return e
}

func (c *store) SmallRange() *entry {
	id := strconv.Itoa(mrand.Intn(2))
	c.mu.RLock()
	_, ok := c.entries[id]
	c.mu.RUnlock()
	if ok {
		return nil
	}
	e := newEntry()
	c.mu.Lock()
	c.entries[id] = e // want "can replace the entry"
	c.mu.Unlock()
	e.n++
	return e
}

func (c *store) Sampled() *entry {
	id := sampled()
	c.mu.RLock()
	_, ok := c.entries[id]
	c.mu.RUnlock()
	if ok {
		return nil
	}
	e := newEntry()
	c.mu.Lock()
	c.entries[id] = e // want "can replace the entry"
	c.mu.Unlock()
	e.n++
	return e
}

func (c *store) ShortPrefix() *entry {
	id := fmt.Sprintf("%x", random()[:1])
	c.mu.RLock()
	_, ok := c.entries[id]
	c.mu.RUnlock()
	if ok {
		return nil
	}
	e := newEntry()
	c.mu.Lock()
	c.entries[id] = e // want "can replace the entry"
	c.mu.Unlock()
	e.n++
	return e
}

func (c *store) Half() *entry {
	id := half(random())
	c.mu.RLock()
	_, ok := c.entries[id]
	c.mu.RUnlock()
	if ok {
		return nil
	}
	e := newEntry()
	c.mu.Lock()
	c.entries[id] = e // want "can replace the entry"
	c.mu.Unlock()
	e.n++
	return e
}
`})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	cfg := locks.DefaultConfig()
	cfg.Rules = map[string]bool{report.RuleLostMapEntry: true}
	analyzertest.Run(t, dir, locks.NewAnalyzer(cfg), "p")
}

// TestLostMapEntryVersions examines packages that make random names, with any major version.
func TestLostMapEntryVersions(t *testing.T) {
	uuid := `package uuid

type UUID [16]byte

func (UUID) String() string { return "" }

func NewV4() (UUID, error)          { return UUID{}, nil }
func FromString(string) (UUID, error) { return UUID{}, nil }
`
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"github.com/gofrs/uuid/uuid.go":    uuid,
		"github.com/gofrs/uuid/v5/uuid.go": uuid,
		"p/p.go": `package p

import (
	"sync"

	"github.com/gofrs/uuid"
	uuid5 "github.com/gofrs/uuid/v5"
)

type entry struct{ n int }

type store struct {
	mu      sync.RWMutex
	entries map[string]*entry
}

func (s *store) New() {
	id, _ := uuid.NewV4()
	key := id.String()
	s.mu.RLock()
	e, ok := s.entries[key]
	s.mu.RUnlock()
	if !ok {
		e = &entry{}
		s.mu.Lock()
		s.entries[key] = e
		s.mu.Unlock()
	}
	e.n++
}

func (s *store) New5() {
	id, _ := uuid5.NewV4()
	key := id.String()
	s.mu.RLock()
	e, ok := s.entries[key]
	s.mu.RUnlock()
	if !ok {
		e = &entry{}
		s.mu.Lock()
		s.entries[key] = e
		s.mu.Unlock()
	}
	e.n++
}

func (s *store) Parsed5(text string) {
	id, _ := uuid5.FromString(text)
	key := id.String()
	s.mu.RLock()
	e, ok := s.entries[key]
	s.mu.RUnlock()
	if !ok {
		e = &entry{}
		s.mu.Lock()
		s.entries[key] = e // want "can replace the entry"
		s.mu.Unlock()
	}
	e.n++
}
`})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	cfg := locks.DefaultConfig()
	cfg.Rules = map[string]bool{report.RuleLostMapEntry: true}
	analyzertest.Run(t, dir, locks.NewAnalyzer(cfg), "p")
}
