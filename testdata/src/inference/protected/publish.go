package protected

import "sync"

// Counter has an encoder in generated code.
type Counter struct {
	mu    sync.Mutex
	count int
}

func (c *Counter) Set(n int) {
	c.mu.Lock()
	c.count = n
	c.mu.Unlock()
}

func (c *Counter) Count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.count
}

// Table changes a stream only before it puts the stream in the map.
type Table struct {
	mu      sync.Mutex
	next    int
	streams map[int]*stream
	limits  map[string]int
}

type stream struct {
	header
	size int
}

type header struct{ id int }

func (t *Table) Open(s *stream) {
	t.mu.Lock()
	defer t.mu.Unlock()
	s.id = t.next
	t.next++
	t.streams[s.id] = s
	s.size = 1 // the stream is in the map now
}

func (t *Table) lookup(id int) *stream {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.streams[id]
}

func (t *Table) ID(id int) int { return t.lookup(id).id }

func (t *Table) Size(id int) int {
	return t.lookup(id).size // want `protected.stream.size is read after the release of protected.Table.mu`
}

// SetLimits fills a new map. A reader keeps the old one.
func (t *Table) SetLimits(names []string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.limits = make(map[string]int)
	for i, name := range names {
		t.limits[name] = i
	}
}

func (t *Table) Limits() (n int) {
	t.mu.Lock()
	limits := t.limits
	t.mu.Unlock()
	for _, l := range limits {
		n += l
	}
	return n
}

// The callers of skip hold the mutex of the store. It has no name in skip.

type Store struct {
	mu   sync.Mutex
	last int
}

type Block struct {
	mu    sync.Mutex
	store *Store
}

func (s *Store) SetLast(n int) {
	s.mu.Lock()
	s.last = n
	s.mu.Unlock()
}

func (s *Store) Skip(b *Block) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return b.skip()
}

func (b *Block) skip() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.store.last == 0
}
