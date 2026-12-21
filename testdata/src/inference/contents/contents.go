// Package contents has locks that protect the data behind a field, and fields
// that never change after construction.
package contents

import (
	"fmt"
	"sync"

	"inference/contents/lib"
)

// The function loads the map first, and uses it with the lock held.
type flows struct {
	mu   sync.Mutex
	tun  map[string]int
	wire map[string]int
}

func newFlows() *flows { return &flows{tun: map[string]int{}, wire: map[string]int{}} }

func (f *flows) Lookup(k string, wire bool) int {
	m := f.tun
	if wire {
		m = f.wire
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return m[k]
}

func (f *flows) Add(k string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tun[k]++
	f.wire[k]++
}

func (f *flows) Remove(k string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.tun, k)
	delete(f.wire, k)
}

func (f *flows) Size() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.tun) + len(f.wire)
}

// The function uses the map without the lock.
type reader struct {
	mu sync.Mutex
	m  map[string]int
}

func newReader() *reader { return &reader{m: map[string]int{}} }

func (r *reader) Peek(k string) int {
	return r.m[k] // want `field reader.m is read without holding reader.mu`
}

func (r *reader) Add(k string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.m[k]++
}

func (r *reader) Remove(k string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.m, k)
}

func (r *reader) Size() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.m)
}

// The function uses the map after the release.
type late struct {
	mu sync.Mutex
	m  map[string]int
}

func newLate() *late { return &late{m: map[string]int{}} }

func (l *late) Get(k string) int {
	m := l.m // want `field late.m is read without holding late.mu`
	l.mu.Lock()
	n := m[k]
	l.mu.Unlock()
	return n + m[k+"x"]
}

func (l *late) Add(k string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.m[k]++
}

func (l *late) Remove(k string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.m, k)
}

func (l *late) Size() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.m)
}

// Reset assigns the field, so the load needs the lock.
type resetter struct {
	mu sync.Mutex
	m  map[string]int
}

func (r *resetter) Get(k string) int {
	m := r.m // want `field resetter.m is read without holding resetter.mu`
	r.mu.Lock()
	defer r.mu.Unlock()
	return m[k]
}

func (r *resetter) Reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.m = map[string]int{}
}

func (r *resetter) Add(k string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.m[k]++
}

func (r *resetter) Size() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.m)
}

// The callee takes the lock before it uses the map.
type printer struct {
	sync.RWMutex
	m map[string]int
}

func newPrinter() *printer { return &printer{m: map[string]int{}} }

func (p *printer) format(v any) string {
	p.RLock()
	defer p.RUnlock()
	return fmt.Sprintf("%v", v)
}

func (p *printer) String() string { return p.format(p.m) }

func (p *printer) Add(k string) {
	p.Lock()
	defer p.Unlock()
	p.m[k]++
}

func (p *printer) Remove(k string) {
	p.Lock()
	defer p.Unlock()
	delete(p.m, k)
}

func (p *printer) Size() int {
	p.RLock()
	defer p.RUnlock()
	return len(p.m)
}

// The callee takes no lock.
type plainPrinter struct {
	sync.RWMutex
	m map[string]int
}

func newPlainPrinter() *plainPrinter { return &plainPrinter{m: map[string]int{}} }

func (p *plainPrinter) format(v any) string { return fmt.Sprintf("%v", v) }

func (p *plainPrinter) String() string {
	return p.format(p.m) // want `field plainPrinter.m is read without holding plainPrinter.RWMutex`
}

func (p *plainPrinter) Add(k string) {
	p.Lock()
	defer p.Unlock()
	p.m[k]++
}

func (p *plainPrinter) Remove(k string) {
	p.Lock()
	defer p.Unlock()
	delete(p.m, k)
}

func (p *plainPrinter) Size() int {
	p.RLock()
	defer p.RUnlock()
	return len(p.m)
}

// A copy gets the same map. The accesses through the copy count too.
type replacer struct {
	mu     *sync.RWMutex
	static map[string]int
	names  []string
}

func newReplacer() *replacer { return &replacer{mu: &sync.RWMutex{}, static: map[string]int{}} }

func (r *replacer) Without() *replacer { return &replacer{mu: r.mu, static: r.static} }

func (r *replacer) Set(k string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.static[k] = 1
}

func (r *replacer) Remove(k string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.static, k)
}

func (r *replacer) Get(k string) int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.static[k]
}

// The method reads only a part of the object that never changes.
type services struct {
	byName map[string]int
	root   *lib.Backend
}

func newServices() *services { return &services{byName: map[string]int{}, root: &lib.Backend{}} }

func (s *services) add(k string)      { s.byName[k]++ }
func (s *services) remove(k string)   { delete(s.byName, k) }
func (s *services) serve() string     { return s.root.Name() }
func (s *services) has(k string) bool { return s.byName[k] > 0 }

type registry struct {
	mu  sync.Mutex
	all *services
}

func newRegistry() *registry { return &registry{all: newServices()} }

func (r *registry) Serve() string { return r.all.serve() }

func (r *registry) Has(k string) bool {
	return r.all.has(k) // want `field registry.all is read without holding registry.mu`
}

func (r *registry) Add(k string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.all.add(k)
}

func (r *registry) Remove(k string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.all.remove(k)
}

func (r *registry) Move(a, b string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.all.remove(a)
	r.all.add(b)
}

func (r *registry) Swap(a, b string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.all.remove(b)
	r.all.add(a)
}

func (r *registry) Clear(a string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.all.remove(a)
}

func (r *registry) Twice(a string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.all.add(a)
	r.all.add(a)
}

// The lock protects the options. The embedded object is of another package, and
// only the factory changes it, before it returns the object.
type backend struct {
	*lib.Backend
	mu     sync.Mutex
	option int
}

func build() (*backend, error) {
	b := &backend{option: 1}
	b.Backend = &lib.Backend{Clean: func() { b.Tidy() }}
	return b, nil
}

func Factory() (any, error) {
	b, err := build()
	if err != nil {
		return nil, err
	}
	b.Setup("a")
	return b, nil
}

func (b *backend) Tidy() { println(b.Name()) }

func (b *backend) Get() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	println(b.Name())
	return b.option
}

func (b *backend) Set(n int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	println(b.Name())
	b.option = n
}

func (b *backend) Add(n int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	println(b.Name())
	b.option += n
}

func (b *backend) Print1() {
	b.mu.Lock()
	defer b.mu.Unlock()
	println(b.Name(), b.option)
}

func (b *backend) Print2() {
	b.mu.Lock()
	defer b.mu.Unlock()
	println(b.Name(), b.option)
}

func (b *backend) Print3() {
	b.mu.Lock()
	defer b.mu.Unlock()
	println(b.Name(), b.option)
}

func (b *backend) Print4() {
	b.mu.Lock()
	defer b.mu.Unlock()
	println(b.Name(), b.option)
}

func (b *backend) Print5() {
	b.mu.Lock()
	defer b.mu.Unlock()
	println(b.Name(), b.option)
}

// Open completes an object in a named result.
type db struct {
	mu    sync.RWMutex
	stats *stats
	once  func() int
}

type stats struct{ n int }

func Open(ok bool) (d *db, err error) {
	d = &db{}
	d.once = func() int { return d.Count() }
	if ok {
		d.stats = new(stats)
	}
	if !ok {
		return nil, fmt.Errorf("closed")
	}
	return d, nil
}

func (d *db) Count() int {
	if d.stats == nil {
		return 0
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.stats.n
}

func (d *db) Add() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.stats.n++
}

func (d *db) Sub() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.stats.n--
}

func (d *db) Get() int {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.stats.n
}

func (d *db) Print1() {
	d.mu.RLock()
	defer d.mu.RUnlock()
	println(d.stats.n)
}

func (d *db) Print2() {
	d.mu.RLock()
	defer d.mu.RUnlock()
	println(d.stats.n)
}

func (d *db) Print3() {
	d.mu.RLock()
	defer d.mu.RUnlock()
	println(d.stats.n)
}

func (d *db) Print4() {
	d.mu.RLock()
	defer d.mu.RUnlock()
	println(d.stats.n)
}

func (d *db) Print5() {
	d.mu.RLock()
	defer d.mu.RUnlock()
	println(d.stats.n)
}

// The first method that runs makes the channel. Later runs do not change it.
type queue struct {
	mu   sync.Mutex
	ch   chan int
	size int
}

func (q *queue) init() {
	if q.ch == nil {
		q.ch = make(chan int, q.size)
	}
}

func (q *queue) Put(n int) {
	q.mu.Lock()
	q.init()
	q.mu.Unlock()
	q.ch <- n
}

func (q *queue) Len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.init()
	return len(q.ch)
}

func (q *queue) Cap() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.init()
	return cap(q.ch)
}

func (q *queue) Full() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.ch) == cap(q.ch)
}

// This method does not call init, so another run can make the channel now.
func (q *queue) Take() int {
	return <-q.ch // want `field queue.ch is read without holding queue.mu`
}

// Close makes the value change again.
type reopened struct {
	mu sync.Mutex
	ch chan int
}

func (q *reopened) init() {
	if q.ch == nil {
		q.ch = make(chan int)
	}
}

func (q *reopened) Close() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.ch = nil
}

func (q *reopened) Put(n int) {
	q.mu.Lock()
	q.init()
	q.mu.Unlock()
	q.ch <- n // want `field reopened.ch is read`
}

func (q *reopened) Len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.ch)
}

func (q *reopened) Cap() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return cap(q.ch)
}

// Start runs before the other code uses the object.
type manager struct {
	mu   sync.Mutex
	pods map[string]int
}

func (m *manager) Start(pods map[string]int) {
	m.pods = pods
	println(len(m.pods))
	go m.sync()
}

func (m *manager) sync() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pods["a"] = 1
}

func (m *manager) Add(k string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pods[k]++
}

func (m *manager) Remove(k string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.pods, k)
}

func (m *manager) Get(k string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.pods[k]
}

func (m *manager) Has(k string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.pods[k] > 0
}

func (m *manager) Count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.pods)
}

// The goroutine can run before the assignment.
type eager struct {
	mu   sync.Mutex
	pods map[string]int
}

func (m *eager) Start(pods map[string]int) {
	go m.sync()
	m.pods = pods // want `field eager.pods is written without holding eager.mu`
}

func (m *eager) sync() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pods["a"] = 1
}

func (m *eager) Add(k string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pods[k]++
}

func (m *eager) Get(k string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.pods[k]
}

// The deferred call runs after the unlock.
type deferred struct {
	mu sync.Mutex
	m  map[string]int
}

func newDeferred() *deferred { return &deferred{m: map[string]int{}} }

func (s *deferred) Add(k string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[k]++
}

func (s *deferred) Remove(k string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, k)
}

func (s *deferred) Size() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.m)
}

func (s *deferred) Bad() {
	m := s.m // want `field deferred.m is read without holding deferred.mu`
	s.mu.Lock()
	defer func(m map[string]int) { m["x"] = 1 }(m)
	s.mu.Unlock()
}

// The callee uses the map in a goroutine.
type leaked struct {
	mu sync.Mutex
	m  map[string]int
}

func newLeaked() *leaked { return &leaked{m: map[string]int{}} }

func (s *leaked) Add(k string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[k]++
}

func (s *leaked) Remove(k string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, k)
}

func (s *leaked) Size() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.m)
}

func later(m map[string]int) { go func() { m["x"] = 1 }() }

func (s *leaked) Bad() {
	m := s.m // want `field leaked.m is read without holding leaked.mu`
	s.mu.Lock()
	defer s.mu.Unlock()
	later(m)
}

// One of the two calls takes the lock of another object.
type twice struct {
	mu sync.Mutex
	m  map[string]int
}

func newTwice() *twice { return &twice{m: map[string]int{}} }

func (s *twice) Add(k string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[k]++
}

func (s *twice) Remove(k string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, k)
}

func (s *twice) Size() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.m)
}

func (s *twice) get(m map[string]int) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return m["k"]
}

func (s *twice) Bad(other *twice, own bool) int {
	m := s.m // want `field twice.m is read without holding twice.mu`
	if own {
		return s.get(m)
	}
	return other.get(m)
}

// The copy has a lock of its own.
type forked struct {
	mu sync.Mutex
	m  map[string]int
}

func newForked() *forked { return &forked{m: map[string]int{}} }

func (s *forked) Add(k string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[k]++
}

func (s *forked) Remove(k string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, k)
}

func (s *forked) Size() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.m)
}

func (s *forked) Bad() *forked {
	return &forked{m: s.m} // want `field forked.m is read without holding forked.mu`
}

// The field root never changes, but the data behind it does.
type inner struct{ n int }

type outer struct{ root *inner }

type owner struct {
	mu sync.Mutex
	o  *outer
}

func newOwner() *owner { return &owner{o: &outer{root: &inner{}}} }

func (o *outer) set(n int) { o.root.n = n }

func (s *owner) Set(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.o.set(n)
}

func (s *owner) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.o.set(0)
}

func (s *owner) Get() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.o.root.n
}

func (o *outer) get() int { return o.root.n }

func (s *owner) Bad() int {
	return s.o.get() // want `field owner.o is read without holding owner.mu`
}

// Start calls a method that starts a goroutine.
type early struct {
	mu   sync.Mutex
	pods map[string]int
}

func (s *early) spawn() { go s.Sync() }

func (s *early) Sync() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pods["a"]++
}

func (s *early) Remove(k string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.pods, k)
}

func (s *early) Size() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.pods)
}

func (s *early) Start(pods map[string]int) {
	s.spawn()
	s.pods = pods // want `field early.pods is written without holding early.mu`
}

// Warm calls init without the lock, so the channel can change at any time.
type warmed struct {
	mu sync.Mutex
	ch chan int
}

func (q *warmed) init() {
	if q.ch == nil {
		q.ch = make(chan int, 1)
	}
}

func (q *warmed) Warm() { q.init() }

func (q *warmed) Put(n int) {
	q.mu.Lock()
	q.init()
	q.mu.Unlock()
	q.ch <- n // want `field warmed.ch is read without holding warmed.mu`
}

func (q *warmed) Len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.ch)
}

func (q *warmed) Cap() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return cap(q.ch)
}

func (q *warmed) Full() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.ch) == cap(q.ch)
}

func (q *warmed) Empty() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.ch) == 0
}
