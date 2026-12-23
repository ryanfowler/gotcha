// Package mapuse holds fixtures for maps that the code uses after the
// release of their lock.
package mapuse

import (
	"maps"
	"sync"
)

type Conn struct{}

func (*Conn) Reset() {}

type Pool struct {
	mu     sync.Mutex
	conns  map[*Conn]bool
	byName map[string]map[string]*Conn
	frozen map[string]int
	taken  map[string]int
	copied map[string]int
}

func (p *Pool) Add(c *Conn) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.conns[c] = true
}

func (p *Pool) ResetAll() {
	p.mu.Lock()
	conns := p.conns
	p.mu.Unlock()
	for c := range conns { // want `map mapuse.Pool.conns is read after the release of mapuse.Pool.mu; Add changes the same map`
		c.Reset()
	}
}

func (p *Pool) All() map[*Conn]bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.conns
}

func (p *Pool) Count() (n int) {
	for range p.All() {
		n++
	}
	return n
}

func (p *Pool) AddName(group, name string, c *Conn) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.byName[group] == nil {
		p.byName[group] = make(map[string]*Conn)
	}
	p.byName[group][name] = c
}

func (p *Pool) Find(group, name string) *Conn {
	p.mu.Lock()
	g := p.byName[group]
	p.mu.Unlock()
	return g[name] // want `map mapuse.Pool.byName\[\*\] is read after the release`
}

// The code copies the map under the lock.
func (p *Pool) Snapshot() int {
	p.mu.Lock()
	conns := maps.Clone(p.conns)
	p.mu.Unlock()
	n := 0
	for range conns {
		n++
	}
	return n
}

// A writer replaces the map and does not change it.
func (p *Pool) SetCopied(k string, v int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	next := make(map[string]int, len(p.copied)+1)
	for k, v := range p.copied {
		next[k] = v
	}
	next[k] = v
	p.copied = next
}

func (p *Pool) Copied(k string) int {
	p.mu.Lock()
	m := p.copied
	p.mu.Unlock()
	return m[k]
}

// The function takes the map out of the struct. It then owns the map.
func (p *Pool) Put(k string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.taken[k]++
}

func (p *Pool) Drain() (n int) {
	p.mu.Lock()
	m := p.taken
	p.taken = make(map[string]int)
	p.mu.Unlock()
	for _, v := range m {
		n += v
	}
	return n
}

// Only the constructor changes the map.
func NewPool() *Pool {
	p := &Pool{frozen: make(map[string]int)}
	p.frozen["a"] = 1
	return p
}

func (p *Pool) Frozen(k string) int {
	p.mu.Lock()
	m := p.frozen
	p.mu.Unlock()
	return m[k]
}

// Graph uses the map of a second graph with the lock of the first graph only.
type Graph struct {
	mu    sync.Mutex
	edges map[string]int
}

func (g *Graph) Insert(from string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.edges[from]++
}

// Merge does not release the lock of other: it never holds that lock.
func (g *Graph) Merge(other *Graph) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for from := range other.edges {
		g.edges[from]++
	}
}

func (g *Graph) MergeAfter(other *Graph) {
	other.mu.Lock()
	edges := other.edges
	other.mu.Unlock()
	for from := range edges { // want `map mapuse.Graph.edges is read after the release of mapuse.Graph.mu`
		g.Insert(from)
	}
}
