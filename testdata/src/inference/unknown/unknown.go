// Package unknown has functions whose callers the analysis does not know.
package unknown

import (
	"container/heap"
	"fmt"
	"sync"
)

// Service is the interface of server. The conversion in New lets other code
// call the methods of server, but not while this package holds the lock.
type Service interface {
	Set(n int)
	Add(n int)
	Get() int
	String() string
}

type server struct {
	mu sync.Mutex
	n  int
}

func New() Service { return &server{} }

func (s *server) Set(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.n = n
}

func (s *server) Add(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.n += n
}

func (s *server) Sub(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.n -= n
}

func (s *server) Get() int { return s.n } // want `field server.n is read without holding server.mu`

// Print holds the lock while package fmt calls String.
func (s *server) Print() {
	s.mu.Lock()
	defer s.mu.Unlock()
	fmt.Println(s)
}

func (s *server) String() string { return fmt.Sprint(s.n) }

// queue takes its lock before it calls package heap, which calls the methods.
type queue struct {
	mu    sync.Mutex
	items []int
	swaps int
}

func (q *queue) Len() int           { return len(q.items) }
func (q *queue) Less(i, j int) bool { return q.items[i] < q.items[j] }
func (q *queue) Swap(i, j int) {
	q.items[i], q.items[j] = q.items[j], q.items[i]
	q.swaps++
}
func (q *queue) Push(x any) { q.items = append(q.items, x.(int)) }
func (q *queue) Pop() any {
	x := q.items[len(q.items)-1]
	q.items = q.items[:len(q.items)-1]
	return x
}

func (q *queue) add(n int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	heap.Push(q, n)
	q.swaps = 0
	q.items = q.items[:len(q.items):len(q.items)]
}

func (q *queue) Reset() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.items, q.swaps = nil, 0
}

func (q *queue) Next() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.swaps = 0
	return heap.Pop(q).(int)
}

func Use(n int) {
	q := &queue{}
	q.add(n)
	fmt.Println(New(), q.Next())
}

// state shows a function that asks its callers to hold the lock. The code that
// runs hook is not in this package.
type state struct {
	mu     sync.Mutex
	saveMu sync.Mutex
	name   string
	Hook   func(string)
}

func NewState() *state {
	s := &state{}
	s.Hook = s.setNameLocked
	return s
}

func (s *state) setNameLocked(name string) { s.name = name }

func (s *state) clearNameLocked() { s.name = "" }

func (s *state) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clearNameLocked()
}

func (s *state) Rename(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.name != name {
		s.setNameLocked(name)
	}
}

func (s *state) Name() string { return s.name } // want `field state.name is read without holding state.mu`

// door has a name that only looks like the convention.
type door struct {
	mu     sync.Mutex
	opened int
	Check  func() bool
}

func NewDoor() *door {
	d := &door{}
	d.Check = d.isLocked
	return d
}

func (d *door) isLocked() bool { return d.opened == 0 }
func (d *door) Opened() int    { return d.opened }

// plan shows a helper of a function that takes the lock itself. Some callers of
// update are not known, but they cannot hold the lock.
type plan struct {
	mu    sync.Mutex
	kind  string
	steps int
	Run   func()
}

var plans []*plan

func NewPlan() *plan {
	p := &plan{}
	plans = append(plans, p)
	p.kind = "first" // other code has p, but p is not complete
	p.Run = p.update
	return p
}

func (p *plan) SetKind(kind string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.kind = kind
}

func (p *plan) Kind() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.kind
}

func (p *plan) Refresh() { p.update() }

func (p *plan) update() {
	p.mu.Lock()
	steps := p.steps
	p.mu.Unlock()
	p.apply(steps)
}

func (p *plan) apply(steps int) {
	fmt.Println(steps, p.kind) // want `plan.kind is read without a lock; every known write holds unknown.plan.mu`
}

// waiter writes a field that it examined under a read lock.
type waiter struct {
	mu    sync.RWMutex
	done  bool
	count int
	last  int
}

func (w *waiter) Stop() bool {
	w.mu.RLock()
	defer w.mu.RUnlock()
	if w.done {
		return false
	}
	w.done = true // want `field waiter.done is written while holding only a read lock on waiter.mu`
	return true
}

func (w *waiter) Done() bool {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.done
}

func (w *waiter) Add() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.count++
}

// conn has methods for which "Locked" refers to the lock of the owner.
type conn struct {
	mu   sync.Mutex
	open bool
	Done func()
}

func NewConn() *conn {
	c := &conn{}
	c.Done = c.closeOwnerLocked
	return c
}

func (c *conn) closeOwnerLocked() {
	c.mu.Lock()
	c.open = false
	c.mu.Unlock()
	c.reportLocked()
}

func (c *conn) reportLocked() { fmt.Println(c.isOpen()) }

func (c *conn) isOpen() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.open
}

// producer has one producer. Its method Push takes both modes of the lock.
type producer struct {
	mu   sync.RWMutex
	buf  []int
	last int
}

func (q *producer) Push(v int) int {
	if len(q.buf) == cap(q.buf) {
		q.mu.Lock()
		q.buf = append(q.buf, 0)
		q.mu.Unlock()
	}
	q.mu.RLock()
	defer q.mu.RUnlock()
	if q.last < v {
		q.last = v
	}
	return q.last
}

// Poll only writes the field last, and the lock is for another field.
func (w *waiter) Poll() int {
	w.mu.RLock()
	defer w.mu.RUnlock()
	w.last = 1
	return w.count
}

// source gets its map in Init, and other goroutines use it later.
type source struct {
	mu   sync.Mutex
	pods map[string]int
}

func (s *source) Init() { s.pods = make(map[string]int) }

func (s *source) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pods = make(map[string]int)
}

func (s *source) Names() []string {
	out := make([]string, 0, len(s.pods)) // want `field source.pods is read before the function locks source.mu`
	s.mu.Lock()
	defer s.mu.Unlock()
	for name := range s.pods {
		out = append(out, name)
	}
	return out
}
