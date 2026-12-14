package callers

import "sync"

// Table has no lock: the lock of its Client protects it.
type Table struct {
	byID  map[string]int
	slots map[string]int
}

func (t *Table) find(id string) int { return t.byID[id] }
func (t *Table) drop(id string)     { delete(t.byID, id) }
func (t *Table) size() int          { return len(t.byID) }

type Client struct {
	mu    sync.Mutex
	table Table
}

func (c *Client) Find(id string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.table.find(id)
}

func (c *Client) Drop(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.table.drop(id)
}

func (c *Client) Resend(id string) int {
	return c.table.find(id) // want `this call reads callers.Table.byID\[\*\] in find without callers.Client.mu; Find calls it with the lock held`
}

// Each caller of sizeLocked holds the lock.
func (c *Client) sizeLocked() int { return c.table.size() }

func (c *Client) Size() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sizeLocked()
}

// No other code has the new client.
func NewClient(id string) *Client {
	c := &Client{table: Table{byID: map[string]int{id: 1}}}
	c.table.find(id)
	return c
}

// Hook runs only with callbacks, at a time that the package does not know.
type Hook struct{ Run func(string) int }

func (c *Client) Install(h *Hook) {
	h.Run = func(id string) int {
		return c.resend(id)
	}
}

func (c *Client) resend(id string) int {
	return c.table.find(id) // want `this call reads callers.Table.byID\[\*\] in find without callers.Client.mu`
}

// Ring is a table that some code changes without the lock: the lock does not
// protect it.
type Ring struct{ slots map[int]int }

func (r *Ring) get(i int) int { return r.slots[i] }
func (r *Ring) set(i, v int)  { r.slots[i] = v }

type Wheel struct {
	mu   sync.Mutex
	ring Ring
}

func (w *Wheel) Set(i, v int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.ring.set(i, v)
}

func (w *Wheel) Reset(i int) { w.ring.set(i, 0) }

func (w *Wheel) Get(i int) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.ring.get(i)
}

func (w *Wheel) Peek(i int) int { return w.ring.get(i) }

// Nodes call each other: the analysis must end, and find nothing.
type Node struct {
	mu          sync.Mutex
	left, right *Node
	n           int
}

func (n *Node) even(d int) int {
	if d == 0 {
		return n.n
	}
	return n.left.odd(d - 1)
}

func (n *Node) odd(d int) int { return n.right.even(d - 1) }

func (n *Node) Sum(d int) int {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.n = 0
	return n.even(d)
}

// Only callbacks use the cache. They can run at the same time.
type Cache struct {
	mu    sync.Mutex
	items Table
}

type Callbacks struct {
	OnGet, OnPeek func(string) int
	OnDrop        func(string)
}

func (c *Cache) install(cb *Callbacks) {
	cb.OnGet = func(id string) int {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.items.lookup(id)
	}
	cb.OnDrop = func(id string) {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.items.remove(id)
	}
	cb.OnPeek = func(id string) int { return c.peek(id) }
}

func (c *Cache) peek(id string) int {
	return c.items.lookup(id) // want `this call reads callers.Table.slots\[\*\] in lookup without callers.Cache.mu`
}

func (t *Table) lookup(id string) int { return t.slots[id] }
func (t *Table) remove(id string)     { delete(t.slots, id) }

// Store has helpers that call each other, a helper with a lock of its own, and
// helpers that leave the lock to callers that the package does not name.
type Store struct {
	mu  sync.Mutex
	all Index
}

type Index struct {
	mu   sync.RWMutex
	a, b map[string]int
}

func (x *Index) ping(n int) int {
	if n == 0 {
		return x.b["n"]
	}
	return x.pong(n - 1)
}
func (x *Index) pong(n int) int { return x.ping(n) }

func (x *Index) getA(id string) int {
	x.mu.RLock()
	defer x.mu.RUnlock()
	return x.a[id]
}

func (x *Index) putA(id string) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.a[id] = 1
}

func (x *Index) putB(id string) { x.b[id] = 1 }

func (s *Store) Put(id string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.all.putA(id)
	s.all.putB(id)
	return s.all.getA(id) + s.all.ping(2)
}

func (s *Store) GetA(id string) int { return s.all.getA(id) }

func (s *Store) PingLocked() int { return s.all.ping(1) }

func (s *Store) check() { s.all.ping(1) }

func (s *Store) Watch(run func(func())) { run(s.check) }

// Only the constructor calls warm.
func NewWarmClient() *Client {
	c := &Client{}
	c.warm()
	return c
}

func (c *Client) warm() { c.table.find("a") }
