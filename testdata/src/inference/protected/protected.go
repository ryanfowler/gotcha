// Package protected tests the rule protected-data.
package protected

import "sync"

type Item struct {
	name  string
	ready bool
}

type Index struct {
	mu     sync.Mutex
	items  map[string]*Item
	groups map[string]map[string]int
	queue  []*Item
	done   chan struct{}
}

func (x *Index) Add(k string) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.items[k] = &Item{name: k}
	if x.groups[k] == nil {
		x.groups[k] = make(map[string]int)
	}
	x.groups[k][k]++
}

func (x *Index) Rename(k, name string) {
	x.mu.Lock()
	x.items[k].name = name
	x.mu.Unlock()
}

// The map is the one that Add changes.
func (x *Index) Range() (n int) {
	x.mu.Lock()
	items := x.items
	x.mu.Unlock()
	for range items { // want `protected.Index.items\[\*\] is read after the release of protected.Index.mu`
		n++
	}
	return n
}

// The object is the one that Rename changes.
func (x *Index) Name(k string) string {
	x.mu.Lock()
	it, ok := x.items[k]
	x.mu.Unlock()
	if !ok {
		return ""
	}
	return it.name // want `protected.Item.name is read after the release of protected.Index.mu`
}

// The reference escapes through a result.
func (x *Index) group(k string) (map[string]int, bool) {
	x.mu.Lock()
	defer x.mu.Unlock()
	g, ok := x.groups[k]
	return g, ok
}

func (x *Index) Count(k string) int {
	g, _ := x.group(k)
	return g[k] // want `protected.Index.groups\[\*\]\[\*\] is read after the release of protected.Index.mu`
}

// A copy of the value is safe.
func (x *Index) SafeName(k string) string {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.items[k].name
}

// No write changes the field after the object is shared.
func (x *Index) Ready(k string) bool {
	x.mu.Lock()
	it := x.items[k]
	x.mu.Unlock()
	return it.ready
}

// The function takes the map out of the index, and then owns it.
func (x *Index) Drain() (n int) {
	x.mu.Lock()
	items := x.items
	x.items = make(map[string]*Item)
	x.mu.Unlock()
	for range items {
		n++
	}
	return n
}

// The function takes one object out of the index.
func (x *Index) Take(k string) string {
	x.mu.Lock()
	it := x.items[k]
	delete(x.items, k)
	x.mu.Unlock()
	return it.name
}

// The channel can order the accesses.
func (x *Index) Wait(k string) string {
	x.mu.Lock()
	it := x.items[k]
	x.mu.Unlock()
	<-x.done
	return it.name
}

// The map changes only by replacement: a reader keeps the old map.

type Snapshot struct {
	mu   sync.Mutex
	data map[string]int
}

func (s *Snapshot) Set(k string, v int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := make(map[string]int)
	for k, v := range s.data {
		next[k] = v
	}
	next[k] = v
	s.data = next
}

func (s *Snapshot) Sum() (n int) {
	s.mu.Lock()
	data := s.data
	s.mu.Unlock()
	for _, v := range data {
		n += v
	}
	return n
}

// The object has its own lock also.

type node struct {
	mu      sync.Mutex
	deleted bool
}

type Tree struct {
	mu    sync.Mutex
	nodes map[string]*node
}

func (t *Tree) Delete(k string) {
	t.mu.Lock()
	t.nodes[k].deleted = true
	t.mu.Unlock()
}

func (t *Tree) Deleted(k string) bool {
	t.mu.Lock()
	n := t.nodes[k]
	t.mu.Unlock()
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.deleted
}

// A field that points to the mutex changes nothing here: the function takes
// and releases the mutex through one name.

type Remote struct {
	mu    *sync.Mutex
	items map[string]int
}

func (r *Remote) Set(k string, v int) {
	r.mu.Lock()
	r.items[k] = v
	r.mu.Unlock()
}

func (r *Remote) Sum() (n int) {
	r.mu.Lock()
	items := r.items
	r.mu.Unlock()
	for _, v := range items { // want `protected.Remote.items\[\*\] is read after the release of protected.Remote.mu`
		n += v
	}
	return n
}
