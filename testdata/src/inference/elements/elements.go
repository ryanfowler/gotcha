package elements

import (
	"errors"
	"sync"
)

// Index changes its map and its slice only with the mutex held.
type Index struct {
	mu    sync.RWMutex
	byKey map[string]int
	list  []int
	fixed map[string]int
}

func NewIndex() *Index {
	return &Index{byKey: map[string]int{}, list: make([]int, 8), fixed: map[string]int{"a": 1}}
}

func (x *Index) Put(k string, v int) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.byKey[k] = v
	x.list[v] = v
}

func (x *Index) Get(k string) int {
	x.mu.RLock()
	defer x.mu.RUnlock()
	return x.byKey[k]
}

func (x *Index) At(i int) int {
	x.mu.RLock()
	defer x.mu.RUnlock()
	return x.list[i]
}

func (x *Index) UnsafeGet(k string) int {
	return x.byKey[k] // want `elements.Index.byKey\[\*\] is read without a lock; every known write holds elements.Index.mu`
}

func (x *Index) UnsafeAt(i int) int {
	return x.list[i] // want `elements.Index.list\[\*\] is read without a lock; every known write holds elements.Index.mu`
}

// No code changes this map after construction.
func (x *Index) Fixed(k string) int { return x.fixed[k] }

// The caller holds the mutex.
func (x *Index) get(k string) int { return x.byKey[k] }

func (x *Index) Sum(a, b string) int {
	x.mu.RLock()
	defer x.mu.RUnlock()
	return x.get(a) + x.get(b)
}

// Snapshot replaces its map, and never changes a map that a reader can have.
type Snapshot struct {
	mu   sync.Mutex
	data map[string]int
}

func (s *Snapshot) Set(k string, v int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := make(map[string]int, len(s.data)+1)
	for k, v := range s.data {
		next[k] = v
	}
	next[k] = v
	s.data = next
}

func (s *Snapshot) Get(k string) int {
	s.mu.Lock()
	data := s.data
	s.mu.Unlock()
	return data[k]
}

// No function takes the mutex only to read the map: the lock can be there for
// the writers only.
type Registry struct {
	mu    sync.Mutex
	names map[string]int
}

func (r *Registry) Register(k string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.names[k]++
}

func (r *Registry) Lookup(k string) int { return r.names[k] }

// Server gets its backend in the constructor. A closure refers to the result with
// the server, and one return makes this result nil. The write in the
// constructor needs no lock, and it does not show that the others need none.
type Server struct {
	mu      sync.Mutex
	backend *Index
	name    string
}

var hooks []func() string

func NewServer(name string) (s *Server, err error) {
	s = &Server{name: name}
	s.backend = NewIndex()
	if name == "" {
		return nil, errors.New("no name")
	}
	hooks = append(hooks, func() string { return s.name })
	return s, nil
}

func (s *Server) Replace(x *Index) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.backend = x
}

func (s *Server) Backend() *Index {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.backend
}

func (s *Server) Lookup(k string) int {
	return s.backend.Get(k) // want `elements.Server.backend is read without a lock; every known write holds elements.Server.mu`
}

// The map is in a struct inside the object, and the reader checks it first.
type Nested struct {
	mu    sync.Mutex
	inner struct{ m map[string]int }
}

// newNested makes the object for NewNested.
func newNested() *Nested { return &Nested{} }

func NewNested() *Nested {
	n := newNested()
	n.inner.m = map[string]int{}
	n.inner.m["a"] = 1
	return n
}

func (n *Nested) Put(k string, v int) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.inner.m[k] = v
}

func (n *Nested) Get(k string) int {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.inner.m == nil {
		return 0
	}
	return n.inner.m[k]
}

func (n *Nested) UnsafeGet(k string) int {
	return n.inner.m[k] // want `inner.m\[\*\] is read without a lock; every known write holds elements.Nested.mu`
}
