package locks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/locks"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestPointerAndStart has a lock that protects only a pointer, and a field that has
// its final value before the goroutine that reads it starts.
func TestPointerAndStart(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"pointer/a.go": `package pointer

import "sync"

type conn struct{ reads, writes int }

func (c *conn) read()  { c.reads++ }
func (c *conn) write() { c.writes++ }

type Safe struct {
	mu sync.RWMutex
	c  *conn
}

func (s *Safe) Read() {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.c != nil {
		s.c.read()
	}
}

func (s *Safe) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.c = nil
}

func (s *Safe) Open() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.c = &conn{}
}

type Bad struct {
	mu sync.RWMutex
	c  *conn
}

func (s *Bad) Read() {
	s.mu.RLock()
	defer s.mu.RUnlock()
	s.c.read() // want "written while holding only a read lock"
}

func (s *Bad) Write() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.c.write()
}

func (s *Bad) Open() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.c = &conn{}
}
`,
		"start/a.go": `package start

import (
	"sync"
	"time"
)

type Safe struct {
	mu    sync.Mutex
	timer *time.Timer
	done  bool
}

func (d *Safe) Call() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.timer == nil {
		d.timer = time.NewTimer(time.Second)
	} else {
		d.timer.Reset(time.Second)
	}
	d.done = false
	go d.loop()
}

func (d *Safe) loop() {
	for !d.once() {
	}
}

func (d *Safe) once() bool {
	<-d.timer.C
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.done {
		d.timer.Stop()
	}
	return d.done
}

// Each call changes the timer, so a goroutine of an earlier call can see the change.
type Bad struct {
	mu    sync.Mutex
	timer *time.Timer
	done  bool
}

func (d *Bad) Call() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.timer != nil {
		d.timer.Stop()
		d.timer.Reset(0)
	}
	d.timer = time.NewTimer(time.Second)
	go d.once()
}

func (d *Bad) once() bool {
	<-d.timer.C // want "timer is read"
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.done {
		d.timer.Stop()
	}
	return d.done
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	cfg := locks.DefaultConfig()
	cfg.Rules = map[string]bool{report.RuleWriteUnderRLock: true, report.RuleUnlockedFieldAccess: true}
	analyzertest.Run(t, dir, locks.NewAnalyzer(cfg), "pointer", "start")
}

// TestMethodChangesCopy has methods with a value receiver that change their copy
// through a method with a pointer receiver.
func TestMethodChangesCopy(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"style/a.go": `package style

type Style struct {
	width int
	tags  map[string]bool
	uses  *int
}

func (s *Style) unset()           { s.width = 0 }
func (s *Style) reset()           { s.unset() }
func (s *Style) tag(name string)  { s.tags[name] = true }
func (s Style) Render() string    { s.reset(); return "" }
func (s Style) RenderTag() string { s.tag("x"); return "" }
func (s *Style) Resize(n int)     { s.width = n }
func (s Style) RenderOne() string { s.count(true, new(int)); return "" }

func (s *Style) count(own bool, other *int) {
	p := s.uses
	if !own {
		p = other
	}
	s.width = *p
	*p = 1
	*s.uses = 2
}
`,
		"view/a.go": `package view

import (
	"style"
	"sync"
)

type Safe struct {
	mu    sync.RWMutex
	style style.Style
}

func (v *Safe) Resize(n int) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.style.Resize(n)
}

func (v *Safe) View() string {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.style.Render()
}

type Bad struct {
	mu    sync.RWMutex
	style style.Style
}

func (v *Bad) Resize(n int) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.style.Resize(n)
}

func (v *Bad) View() string {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.style.RenderTag() // want "written while holding only a read lock"
}

func (v *Bad) ViewOne() string {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.style.RenderOne() // want "written while holding only a read lock"
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	cfg := locks.DefaultConfig()
	cfg.Rules = map[string]bool{report.RuleWriteUnderRLock: true}
	analyzertest.Run(t, dir, locks.NewAnalyzer(cfg), "view")
}

// TestConnection has a lock for the writes to a connection. Its reads need none.
func TestConnection(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"ws/a.go": `package ws

import "time"

type Conn struct{ reads, writes int }

func (c *Conn) NextReader() int                  { c.reads++; return c.reads }
func (c *Conn) WriteMessage(b []byte)            { c.writes++ }
func (c *Conn) SetReadDeadline(time.Time) error  { return nil }
func (c *Conn) SetWriteDeadline(time.Time) error { return nil }
`,
		"peer/a.go": `package peer

import (
	"sync"
	"ws"
)

type Peer struct {
	mu   sync.Mutex
	conn *ws.Conn
}

func (p *Peer) Text(b []byte)  { p.mu.Lock(); defer p.mu.Unlock(); p.conn.WriteMessage(b) }
func (p *Peer) Bytes(b []byte) { p.mu.Lock(); defer p.mu.Unlock(); p.conn.WriteMessage(b) }
func (p *Peer) Ping()          { p.mu.Lock(); defer p.mu.Unlock(); p.conn.WriteMessage(nil) }
func (p *Peer) Pong()          { p.mu.Lock(); defer p.mu.Unlock(); p.conn.WriteMessage(nil) }
func (p *Peer) Open()          { p.mu.Lock(); defer p.mu.Unlock(); p.conn.WriteMessage(nil) }
func (p *Peer) Flush()         { p.mu.Lock(); defer p.mu.Unlock(); p.conn.WriteMessage(nil) }
func (p *Peer) Read() int      { return p.conn.NextReader() }
func (p *Peer) End()           { p.conn.WriteMessage(nil) } // want "is written without holding"
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	cfg := locks.DefaultConfig()
	cfg.Rules = map[string]bool{report.RuleUnlockedOutlier: true}
	analyzertest.Run(t, dir, locks.NewAnalyzer(cfg), "peer")
}

// TestOtherObject has a struct that uses the lock of an object that it points to. The
// lock protects the other object.
func TestOtherObject(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"list/a.go": `package list

import "sync"

type list struct {
	mu       sync.RWMutex
	items    []int
	reserved int
}

// Each goroutine has its own iterator.
type iterator struct {
	list    *list
	started bool
	i       int
}

func (it *iterator) Next() bool {
	it.list.mu.RLock()
	defer it.list.mu.RUnlock()
	if !it.started {
		it.started = true
		return len(it.list.items) > 0
	}
	it.i++
	return it.i < len(it.list.items)
}

// A write under the write lock shows that the lock protects the field.
type cursor struct {
	list *list
	pos  int
}

func (c *cursor) Reset() { c.list.mu.Lock(); defer c.list.mu.Unlock(); c.pos = 0 }

func (c *cursor) Next() {
	c.list.mu.RLock()
	defer c.list.mu.RUnlock()
	if c.pos < len(c.list.items) {
		c.pos++ // want "written while holding only a read lock"
	}
}

// The iterator has the mutex of the list.
type borrower struct {
	mu    *sync.RWMutex
	items []int
	i     int
}

func (l *list) borrow() *borrower { return &borrower{mu: &l.mu, items: l.items} }

func (b *borrower) Next() bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.i+1 >= len(b.items) {
		return false
	}
	b.i++
	return true
}

type sharer struct {
	mu    *sync.RWMutex
	items []int
	i     int
}

func share(items []int) *sharer { return &sharer{mu: new(sync.RWMutex), items: items} }

func (s *sharer) Next() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.i+1 >= len(s.items) {
		return false
	}
	s.i++ // want "written while holding only a read lock"
	return true
}

type own struct {
	mu   sync.RWMutex
	done bool
}

func (o *own) Once() {
	o.mu.RLock()
	defer o.mu.RUnlock()
	if !o.done {
		o.done = true // want "written while holding only a read lock"
	}
}

// The embedded list is a part of the struct.
type view struct {
	*list
	size int
}

func (v *view) grow() { v.mu.Lock(); defer v.mu.Unlock(); v.size = 2 }

func (v *view) Release() {
	if v.size != 0 { // want "is read before the function locks view.list.mu"
		v.mu.Lock()
		v.reserved -= v.size
		v.mu.Unlock()
	}
}

type transfer struct {
	list *list
	size int
}

func (l *list) adopt(t *transfer) { l.mu.Lock(); defer l.mu.Unlock(); l.reserved -= t.size }

func (t *transfer) grow() { t.list.mu.Lock(); defer t.list.mu.Unlock(); t.size = 2 }

func (t *transfer) Release() {
	if t.size != 0 {
		l := t.list
		l.mu.Lock()
		l.reserved -= t.size
		l.mu.Unlock()
	}
}
`,
		"upgrade/a.go": `package upgrade

import "sync"

type cache struct {
	mu   sync.RWMutex
	size int
	data []int
}

func (c *cache) Set(n int) { c.mu.Lock(); defer c.mu.Unlock(); c.size = n }

func (c *cache) Get() []int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	c.grow()
	return c.data
}

// The caller holds the read lock.
func (c *cache) grow() {
	if c.size == 0 {
		return
	}
	c.mu.RUnlock()
	c.mu.Lock()
	defer func() {
		c.mu.Unlock()
		c.mu.RLock()
	}()
	if c.size > len(c.data) {
		c.data = make([]int, c.size)
	}
}

func (c *cache) Check() bool {
	if c.size == 0 { // want "is read without holding cache.mu, which the function acquires"
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.size > len(c.data)
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	cfg := locks.DefaultConfig()
	cfg.Rules = map[string]bool{report.RuleWriteUnderRLock: true, report.RuleUnlockedFieldAccess: true}
	analyzertest.Run(t, dir, locks.NewAnalyzer(cfg), "list", "upgrade")
}

// TestOnlyReceives checks a connection with a lock for the goroutines that send.
func TestOnlyReceives(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"wire/wire.go": `package wire

type Conn struct {
	in, out []byte
	header  int
}

func (c *Conn) Receive() byte { c.header++; c.in = c.in[1:]; return c.in[0] }
func (c *Conn) Send(b byte)   { c.out = append(c.out, b) }
func (c *Conn) Flush()        { c.out = c.out[:0] }
`,
		"p/p.go": `package p

import (
	"sync"
	"wire"
)

type relay struct {
	sendMu sync.Mutex
	conn   *wire.Conn
}

func (r *relay) receive() {
	for r.conn.Receive() != 0 {
	}
}

func (r *relay) A() { r.sendMu.Lock(); defer r.sendMu.Unlock(); r.conn.Send(1); r.conn.Flush() }
func (r *relay) B() { r.sendMu.Lock(); defer r.sendMu.Unlock(); r.conn.Send(2) }
func (r *relay) C() { r.sendMu.Lock(); defer r.sendMu.Unlock(); r.conn.Send(3) }
func (r *relay) D() { r.sendMu.Lock(); defer r.sendMu.Unlock(); r.conn.Send(4) }

func start() *relay {
	r := &relay{conn: new(wire.Conn)}
	go r.receive()
	return r
}

// The lock is also for the goroutines that receive.
type both struct {
	mu   sync.Mutex
	conn *wire.Conn
}

func (r *both) receive() {
	for r.conn.Receive() != 0 { // want "field both.conn is written without holding both.mu"
	}
}

func (r *both) A() { r.mu.Lock(); defer r.mu.Unlock(); r.conn.Send(1); r.conn.Flush() }
func (r *both) B() { r.mu.Lock(); defer r.mu.Unlock(); r.conn.Receive() }
func (r *both) C() { r.mu.Lock(); defer r.mu.Unlock(); r.conn.Send(3) }
func (r *both) D() { r.mu.Lock(); defer r.mu.Unlock(); r.conn.Send(4) }

func startBoth() *both {
	r := &both{conn: new(wire.Conn)}
	go r.receive()
	return r
}

// Reconnect changes the field that receive reads.
type client struct {
	mu   sync.Mutex
	conn *wire.Conn
}

func (r *client) receive() {
	for r.conn.Receive() != 0 { // want "field client.conn is written without holding client.mu"
	}
}

func (r *client) A()         { r.mu.Lock(); defer r.mu.Unlock(); r.conn.Send(1); r.conn.Flush() }
func (r *client) B()         { r.mu.Lock(); defer r.mu.Unlock(); r.conn.Send(2) }
func (r *client) C()         { r.mu.Lock(); defer r.mu.Unlock(); r.conn.Send(3) }
func (r *client) Reconnect() { r.mu.Lock(); defer r.mu.Unlock(); r.conn = new(wire.Conn) }

func startClient() *client {
	r := &client{conn: new(wire.Conn)}
	go r.receive()
	return r
}

type sender struct {
	sendMu sync.Mutex
	conn   *wire.Conn
}

func (r *sender) ping() {
	r.conn.Send(0) // want "field sender.conn is written without holding sender.sendMu"
}

func (r *sender) A() { r.sendMu.Lock(); defer r.sendMu.Unlock(); r.conn.Send(1); r.conn.Flush() }
func (r *sender) B() { r.sendMu.Lock(); defer r.sendMu.Unlock(); r.conn.Send(2) }
func (r *sender) C() { r.sendMu.Lock(); defer r.sendMu.Unlock(); r.conn.Send(3) }
func (r *sender) D() { r.sendMu.Lock(); defer r.sendMu.Unlock(); r.conn.Send(4) }

func startSender() *sender {
	r := &sender{conn: new(wire.Conn)}
	go r.ping()
	return r
}

var _, _, _ = start, startBoth, startSender
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	cfg := locks.DefaultConfig()
	cfg.Rules = map[string]bool{report.RuleUnlockedOutlier: true}
	analyzertest.Run(t, dir, locks.NewAnalyzer(cfg), "p")
}

// TestEmbeddedState has methods of an embedded struct that read only fields that do not
// change.
func TestEmbeddedState(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{"p/p.go": `package p

import "sync"

type port interface{ Flush() }

type state struct {
	out  port
	mode int
}

func (s *state) flush() {
	if s.out != nil {
		s.out.Flush()
	}
}

func (s *state) set(mode int) { s.mode = mode; s.flush() }
func (s *state) busy() bool   { return s.mode != 0 }

type handler struct {
	state
	mu sync.Mutex
}

func (h *handler) A() { h.mu.Lock(); defer h.mu.Unlock(); h.set(1) }
func (h *handler) B() { h.mu.Lock(); defer h.mu.Unlock(); h.set(2) }
func (h *handler) C() { h.mu.Lock(); defer h.mu.Unlock(); h.set(3) }
func (h *handler) D() { h.mu.Lock(); defer h.mu.Unlock(); h.set(4) }
func (h *handler) E() { h.mu.Lock(); defer h.mu.Unlock(); h.set(5) }
func (h *handler) F() { h.mu.Lock(); defer h.mu.Unlock(); h.set(6) }
func (h *handler) G() { h.mu.Lock(); defer h.mu.Unlock(); h.set(7) }
func (h *handler) G1() { h.mu.Lock(); defer h.mu.Unlock(); h.set(7) }
func (h *handler) G2() { h.mu.Lock(); defer h.mu.Unlock(); h.set(7) }
func (h *handler) G3() { h.mu.Lock(); defer h.mu.Unlock(); h.set(7) }
func (h *handler) G4() { h.mu.Lock(); defer h.mu.Unlock(); h.set(7) }
func (h *handler) G5() { h.mu.Lock(); defer h.mu.Unlock(); h.set(7) }

func (h *handler) Tick() { h.flush() }

func (h *handler) Busy() bool {
	return h.busy() // want "field handler.state is read without holding handler.mu"
}

func (s *state) both()          { readAndSet(s, s) }
func readAndSet(a, b *state) { if a.out != nil { b.mode = 1 } }

func (h *handler) Both() {
	h.both() // want "field handler.state is (read|written) without holding handler.mu"
}

type replaced struct {
	state2
	mu sync.Mutex
}

type state2 struct {
	out  port
	mode int
}

func (s *state2) flush() {
	if s.out != nil {
		s.out.Flush()
	}
}

func (s *state2) set(mode int) { s.mode = mode; s.flush() }

func (h *replaced) A() { h.mu.Lock(); defer h.mu.Unlock(); h.set(1) }
func (h *replaced) B() { h.mu.Lock(); defer h.mu.Unlock(); h.set(2) }
func (h *replaced) C() { h.mu.Lock(); defer h.mu.Unlock(); h.set(3) }
func (h *replaced) D() { h.mu.Lock(); defer h.mu.Unlock(); h.set(4) }
func (h *replaced) E() { h.mu.Lock(); defer h.mu.Unlock(); h.set(5) }
func (h *replaced) F() { h.mu.Lock(); defer h.mu.Unlock(); h.set(6) }

func (h *replaced) Reset(out port) { h.mu.Lock(); defer h.mu.Unlock(); h.state2 = state2{out: out} }

func (h *replaced) Tick() {
	h.flush() // want "field replaced.state2 is read without holding replaced.mu"
}

func start(out port) *handler {
	h := &handler{state: state{out: out}}
	go h.Tick()
	return h
}

var _ = start
`})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	cfg := locks.DefaultConfig()
	cfg.Rules = map[string]bool{report.RuleUnlockedOutlier: true}
	analyzertest.Run(t, dir, locks.NewAnalyzer(cfg), "p")
}
