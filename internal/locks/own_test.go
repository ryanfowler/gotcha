package locks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/locks"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestReadsInWriter checks a goroutine that reads the fields of its object without
// the lock.
func TestReadsInWriter(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{"p/p.go": `package p

import "sync"

// Stop clears the field only after the goroutine is done.
type waits struct {
	mu   sync.Mutex
	stop chan struct{}
	done chan struct{}
}

func (s *waits) Start() {
	s.mu.Lock()
	if s.done != nil {
		s.mu.Unlock()
		return
	}
	s.stop = make(chan struct{})
	s.done = make(chan struct{})
	s.mu.Unlock()
	go s.run()
}

func (s *waits) Stop() {
	s.mu.Lock()
	if s.done == nil {
		s.mu.Unlock()
		return
	}
	close(s.stop)
	done := s.done
	s.mu.Unlock()
	<-done
	s.mu.Lock()
	s.done = nil
	s.mu.Unlock()
}

func (s *waits) run() {
	defer close(s.done)
	s.mu.Lock()
	stop := s.stop
	s.mu.Unlock()
	<-stop
}

// Stop clears the field while the goroutine runs.
type leaves struct {
	mu   sync.Mutex
	stop chan struct{}
	done chan struct{}
}

func (s *leaves) Start() {
	s.mu.Lock()
	if s.done != nil {
		s.mu.Unlock()
		return
	}
	s.stop = make(chan struct{})
	s.done = make(chan struct{})
	s.mu.Unlock()
	go s.run()
}

func (s *leaves) Stop() {
	s.mu.Lock()
	if s.done == nil {
		s.mu.Unlock()
		return
	}
	close(s.stop)
	done := s.done
	s.done = nil
	s.mu.Unlock()
	<-done
}

func (s *leaves) run() {
	s.mu.Lock()
	stop := s.stop
	s.mu.Unlock()
	<-stop
	close(s.done) // want "field leaves.done is read without holding leaves.mu"
}

// A second Start replaces the channel of the first goroutine.
type twice struct {
	mu   sync.Mutex
	done chan struct{}
}

func (s *twice) Start() {
	s.mu.Lock()
	s.done = make(chan struct{})
	s.mu.Unlock()
	go s.run()
}

func (s *twice) Done() chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.done
}

func (s *twice) Clear() {
	s.mu.Lock()
	done := s.done
	s.mu.Unlock()
	<-done
	s.mu.Lock()
	s.done = nil
	s.mu.Unlock()
}

func (s *twice) run() {
	close(s.done) // want "field twice.done is read without holding twice.mu"
}

// Stop receives a value, not the close.
type value struct {
	mu   sync.Mutex
	done chan int
}

func (s *value) Start() {
	s.mu.Lock()
	if s.done != nil {
		s.mu.Unlock()
		return
	}
	s.done = make(chan int, 1)
	s.mu.Unlock()
	go s.run()
}

func (s *value) Stop() {
	s.mu.Lock()
	done := s.done
	s.mu.Unlock()
	<-done
	s.mu.Lock()
	s.done = nil
	s.mu.Unlock()
}

func (s *value) Finish() {
	s.mu.Lock()
	s.done <- 1
	s.mu.Unlock()
}

func (s *value) run() {
	close(s.done) // want "field value.done is read without holding value.mu"
}

// Stop waits for the goroutine of another object.
type other struct {
	mu   sync.Mutex
	done chan struct{}
}

func (s *other) Start() {
	s.mu.Lock()
	if s.done != nil {
		s.mu.Unlock()
		return
	}
	s.done = make(chan struct{})
	s.mu.Unlock()
	go s.run()
}

func (s *other) Stop(o *other) {
	o.mu.Lock()
	done := o.done
	o.mu.Unlock()
	<-done
	s.mu.Lock()
	s.done = nil
	s.mu.Unlock()
}

func (s *other) run() {
	close(s.done) // want "field other.done is read without holding other.mu"
}

// Only the goroutine writes n, thus it reads n without the lock.
type download struct {
	mu   sync.Mutex
	n    int
	size int
}

func start(size int) *download {
	d := &download{size: size}
	go d.fetch()
	return d
}

func startAgain() *download { return start(2) }

func (d *download) fetch() {
	for d.n < d.size {
		d.add(1)
	}
}

func (d *download) add(n int) {
	d.mu.Lock()
	d.n += n
	d.mu.Unlock()
}

func (d *download) Len() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.n
}

func (d *download) Left() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.size - d.n
}

// Other code writes n also.
type upload struct {
	mu   sync.Mutex
	n    int
	size int
}

func startUpload(size int) *upload {
	u := &upload{size: size}
	go u.send()
	return u
}

func (u *upload) send() {
	for u.n < u.size { // want "field upload.n is read without holding upload.mu"
		u.add(1)
	}
}

func (u *upload) add(n int) {
	u.mu.Lock()
	u.n += n
	u.mu.Unlock()
}

func (u *upload) Reset() {
	u.mu.Lock()
	u.n = 0
	u.mu.Unlock()
}

func (u *upload) Len() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.n
}

// Stop clears the network only after the scan ends.
type state struct {
	running bool
	network *string
}

type scanner struct {
	mu    sync.Mutex
	state state
	stop  chan bool
	done  chan bool
	wg    sync.WaitGroup
	name  *string
}

func (s *scanner) Start(network string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state.running {
		return
	}
	s.state.running = true
	s.state.network = &network
	s.name = &network
	s.stop = make(chan bool)
	s.done = make(chan bool)
	s.wg.Add(1)
	go s.scan()
}

func (s *scanner) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	close(s.stop)
	go func() {
		<-s.done
		s.mu.Lock()
		defer s.mu.Unlock()
		s.state.running = false
		s.state.network = nil
	}()
}

func (s *scanner) Close() {
	s.wg.Wait()
	s.mu.Lock()
	s.name = nil
	s.mu.Unlock()
}

func (s *scanner) Network() *string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state.running {
		return s.state.network
	}
	return s.name
}

func (s *scanner) Describe() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return *s.state.network + *s.name
}

func (s *scanner) scan() {
	defer close(s.done)
	defer s.wg.Done()
	println(*s.state.network, *s.name)
}

// Start runs two goroutines for one object.
type loops struct {
	mu   sync.Mutex
	done chan struct{}
	name *string
}

func (s *loops) Start(names []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.done != nil {
		return
	}
	s.done = make(chan struct{})
	for i := range names {
		s.name = &names[i]
		go s.run()
	}
}

func (s *loops) Clear() {
	s.mu.Lock()
	done := s.done
	s.mu.Unlock()
	<-done
	s.mu.Lock()
	s.name = nil
	s.mu.Unlock()
}

func (s *loops) Name() *string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.name
}

func (s *loops) Has() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.name != nil
}

func (s *loops) run() {
	defer close(s.done) // ok: Start assigns done before it starts each goroutine
	println(*s.name) // want "field loops.name is read without holding loops.mu"
}

// The field that Start examines does not prevent a second start.
type enabled struct {
	mu   sync.Mutex
	done chan struct{}
	name *string
	on   bool
}

func (s *enabled) Start(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.on {
		return
	}
	s.done = make(chan struct{})
	s.name = &name
	go s.run()
}

func (s *enabled) Clear() {
	s.mu.Lock()
	done := s.done
	s.mu.Unlock()
	<-done
	s.mu.Lock()
	s.name = nil
	s.mu.Unlock()
}

func (s *enabled) Name() *string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.name
}

func (s *enabled) Has() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.name != nil
}

func (s *enabled) run() {
	defer close(s.done)
	println(*s.name) // want "field enabled.name is read without holding enabled.mu"
}

// Stop permits a second start while the goroutine runs.
type restarts struct {
	mu   sync.Mutex
	done chan struct{}
	name *string
	on   bool
}

func (s *restarts) Start(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.on {
		return
	}
	s.on = true
	s.done = make(chan struct{})
	s.name = &name
	go s.run()
}

func (s *restarts) Stop() {
	s.mu.Lock()
	s.on = false
	s.mu.Unlock()
}

func (s *restarts) Clear() {
	s.mu.Lock()
	done := s.done
	s.mu.Unlock()
	<-done
	s.mu.Lock()
	s.name = nil
	s.mu.Unlock()
}

func (s *restarts) Name() *string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.name
}

func (s *restarts) Has() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.name != nil
}

func (s *restarts) run() {
	defer close(s.done)
	println(*s.name) // want "field restarts.name is read without holding restarts.mu"
}

// A function that made the object clears the field.
type scripted struct {
	mu   sync.Mutex
	done chan struct{}
	name *string
	on   bool
}

func (s *scripted) Start(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.on {
		return
	}
	s.on = true
	s.done = make(chan struct{})
	s.name = &name
	go s.run()
}

func restart() {
	s := &scripted{}
	s.Start("a")
	s.mu.Lock()
	s.on = false
	s.mu.Unlock()
	s.Start("b")
}

func (s *scripted) Clear() {
	s.mu.Lock()
	done := s.done
	s.mu.Unlock()
	<-done
	s.mu.Lock()
	s.name = nil
	s.mu.Unlock()
}

func (s *scripted) Name() *string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.name
}

func (s *scripted) Has() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.name != nil
}

func (s *scripted) run() {
	defer close(s.done)
	println(*s.name) // want "field scripted.name is read without holding scripted.mu"
}

// A store of the struct clears the field.
type replaced struct {
	mu   sync.Mutex
	done chan struct{}
	name *string
	on   bool
}

func (s *replaced) Start(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.on {
		return
	}
	s.on = true
	s.done = make(chan struct{})
	s.name = &name
	go s.run()
}

func (s *replaced) Stop() { *s = replaced{} }

func (s *replaced) Clear() {
	s.mu.Lock()
	done := s.done
	s.mu.Unlock()
	<-done
	s.mu.Lock()
	s.name = nil
	s.mu.Unlock()
}

func (s *replaced) Name() *string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.name
}

func (s *replaced) Has() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.name != nil
}

func (s *replaced) run() {
	defer close(s.done)
	println(*s.name) // want "field replaced.name is read without holding replaced.mu"
}

// A store through a pointer clears the field.
type indirect struct {
	mu   sync.Mutex
	done chan struct{}
	name *string
	on   bool
}

func (s *indirect) Start(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.on {
		return
	}
	s.on = true
	s.done = make(chan struct{})
	s.name = &name
	go s.run()
}

func set(p *bool, v bool) { *p = v }

func (s *indirect) Stop() {
	s.mu.Lock()
	set(&s.on, false)
	s.mu.Unlock()
}

func (s *indirect) Clear() {
	s.mu.Lock()
	done := s.done
	s.mu.Unlock()
	<-done
	s.mu.Lock()
	s.name = nil
	s.mu.Unlock()
}

func (s *indirect) Name() *string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.name
}

func (s *indirect) Has() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.name != nil
}

func (s *indirect) run() {
	defer close(s.done)
	println(*s.name) // want "field indirect.name is read without holding indirect.mu"
}

// The value that Reset stores can be nil.
type token struct {
	mu   sync.Mutex
	done chan struct{}
	name *string
	on   *int
}

func (s *token) Start(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.on != nil {
		return
	}
	s.on = new(int)
	s.done = make(chan struct{})
	s.name = &name
	go s.run()
}

func (s *token) Reset(p *int) {
	s.mu.Lock()
	s.on = p
	s.mu.Unlock()
}

func (s *token) Clear() {
	s.mu.Lock()
	done := s.done
	s.mu.Unlock()
	<-done
	s.mu.Lock()
	s.name = nil
	s.mu.Unlock()
}

func (s *token) Name() *string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.name
}

func (s *token) Has() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.name != nil
}

func (s *token) run() {
	defer close(s.done)
	println(*s.name) // want "field token.name is read without holding token.mu"
}

// Only the argument is a new object.
type argument struct {
	mu   sync.Mutex
	done chan struct{}
	name *string
}

type config struct{ n int }

func (s *argument) Start(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.done = make(chan struct{})
	s.name = &name
	go s.run(&config{n: 1})
}

func (s *argument) Clear() {
	s.mu.Lock()
	done := s.done
	s.mu.Unlock()
	<-done
	s.mu.Lock()
	s.name = nil
	s.mu.Unlock()
}

func (s *argument) Name() *string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.name
}

func (s *argument) Has() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.name != nil
}

func (s *argument) run(*config) {
	defer close(s.done)
	println(*s.name) // want "field argument.name is read without holding argument.mu"
}

// The goroutine reads the field after the signal.
type late struct {
	mu   sync.Mutex
	done chan struct{}
	name *string
	on   bool
}

func (s *late) Start(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.on {
		return
	}
	s.on = true
	s.done = make(chan struct{})
	s.name = &name
	go s.run()
}

func (s *late) Clear() {
	s.mu.Lock()
	done := s.done
	s.mu.Unlock()
	<-done
	s.mu.Lock()
	s.name = nil
	s.mu.Unlock()
}

func (s *late) Name() *string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.name
}

func (s *late) Has() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.name != nil
}

func (s *late) print() {
	println(*s.name) // want "field late.name is read without holding late.mu"
}

func (s *late) run() {
	defer s.print()
	defer close(s.done)
}

// Start writes the field of another object.
type neighbor struct {
	mu   sync.Mutex
	done chan struct{}
	name *string
	on   bool
}

func (s *neighbor) Start(o *neighbor, name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.on {
		return
	}
	s.on = true
	s.done = make(chan struct{})
	o.mu.Lock()
	o.name = &name
	o.mu.Unlock()
	go s.run()
}

func (s *neighbor) Clear() {
	s.mu.Lock()
	done := s.done
	s.mu.Unlock()
	<-done
	s.mu.Lock()
	s.name = nil
	s.mu.Unlock()
}

func (s *neighbor) Name() *string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.name
}

func (s *neighbor) Has() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.name != nil
}

func (s *neighbor) run() {
	defer close(s.done)
	println(*s.name) // want "field neighbor.name is read without holding neighbor.mu"
}

// Clear waits for the goroutine of another object.
type linked struct {
	mu   sync.Mutex
	done chan struct{}
	name *string
	on   bool
	next *linked
}

func (s *linked) Start(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.on {
		return
	}
	s.on = true
	s.done = make(chan struct{})
	s.name = &name
	go s.run()
}

func (s *linked) Clear() {
	s.mu.Lock()
	done := s.next.done
	s.mu.Unlock()
	<-done
	s.mu.Lock()
	s.name = nil
	s.mu.Unlock()
}

func (s *linked) Name() *string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.name
}

func (s *linked) Has() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.name != nil
}

func (s *linked) run() {
	defer close(s.done)
	println(*s.name) // want "field linked.name is read without holding linked.mu"
}

// Other code can close the channel before the goroutine ends.
type closes struct {
	mu   sync.Mutex
	done chan struct{}
	name *string
	on   bool
}

func (s *closes) Start(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.on {
		return
	}
	s.on = true
	s.done = make(chan struct{})
	s.name = &name
	go s.run()
}

func (s *closes) Cancel() {
	s.mu.Lock()
	close(s.done)
	s.mu.Unlock()
}

func (s *closes) Clear() {
	s.mu.Lock()
	done := s.done
	s.mu.Unlock()
	<-done
	s.mu.Lock()
	s.name = nil
	s.mu.Unlock()
}

func (s *closes) Name() *string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.name
}

func (s *closes) Has() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.name != nil
}

func (s *closes) run() {
	defer close(s.done)
	println(*s.name) // want "field closes.name is read without holding closes.mu"
}
`})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	cfg := locks.DefaultConfig()
	cfg.Rules = map[string]bool{report.RuleUnlockedOutlier: true, report.RuleProtectedData: true}
	analyzertest.Run(t, dir, locks.NewAnalyzer(cfg), "p")
}

// TestEventLoop checks a field that only one loop writes. The loop never returns, so only
// one goroutine runs it for each object.
func TestEventLoop(t *testing.T) {
	src := func(typ, end, more, want string) string {
		return `
type ` + typ + ` struct {
	mu        sync.RWMutex
	clients   map[int]bool
	add, drop chan int
	quit      chan bool
}

func (h *` + typ + `) Run() {
	for {
		select {
		case c := <-h.add:
			h.mu.Lock()
			h.clients[c] = true
			h.mu.Unlock()
			println(len(h.clients)) ` + want + `
		case c := <-h.drop:
			h.remove(c)
		case <-h.quit:
			` + end + `
		}
	}
}

func (h *` + typ + `) remove(c int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.clients, c)
}

func (h *` + typ + `) Len() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.clients)
}
` + more
	}
	const want = "// want `clients is read after`"
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{"p/p.go": "package p\n\nimport \"sync\"\n" +
		src("hub", "println()", "", "") +
		src("ends", "return", "", want) +
		src("other", "println()", "func (h *other) Clear() {\n\th.mu.Lock()\n\th.clients = nil\n\th.mu.Unlock()\n}\n", want),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	cfg := locks.DefaultConfig()
	cfg.Rules = map[string]bool{report.RuleUnlockedFieldAccess: true}
	analyzertest.Run(t, dir, locks.NewAnalyzer(cfg), "p")
}

// TestCloseConnection checks a connection whose lock is only for the writers. Every
// goroutine can close a connection.
func TestCloseConnection(t *testing.T) {
	src := func(name, use, want string) string {
		return `
type ` + name + ` struct {
	mu   sync.Mutex
	Conn *ws.Conn
}

func New` + name + `(conn *ws.Conn) *` + name + ` {
	h := &` + name + `{Conn: conn}
	go h.ping()
	return h
}

func (h *` + name + `) ping() {
	if err := h.Send(nil); err != nil {
		` + use + ` ` + want + `
	}
}

func (h *` + name + `) Send(data []byte) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.Conn.SetWriteDeadline(time.Now())
	_, err := h.Conn.Write(data)
	return err
}

func (h *` + name + `) End() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.Conn.SetWriteDeadline(time.Now())
	h.Conn.Write(nil)
}
`
	}
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"ws/ws.go": `package ws

import "time"

type Conn struct {
	limit  time.Time
	size   int
	closed bool
}

func (c *Conn) SetWriteDeadline(t time.Time) error { c.limit = t; return nil }
func (c *Conn) Write(data []byte) (int, error)     { c.size += len(data); return 0, nil }
func (c *Conn) Close() error                       { return nil }
`,
		"p/p.go": "package p\n\nimport (\n\t\"sync\"\n\t\"time\"\n\t\"ws\"\n)\n" +
			src("closes", "h.Conn.Close()", "") +
			src("writes", "h.Conn.Write(nil)", "// want `writes.Conn is (read|written) without holding`"),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	cfg := locks.DefaultConfig()
	cfg.Rules = map[string]bool{report.RuleUnlockedOutlier: true}
	analyzertest.Run(t, dir, locks.NewAnalyzer(cfg), "p")
}

// TestLoopOfObject checks a loop that alone writes a field of its object, and that ends. A
// constructor makes the object, and several functions call the function that starts the loop.
func TestLoopOfObject(t *testing.T) {
	src := func(typ, start, more, want string) string {
		return `
type ` + typ + ` struct {
	mu      sync.Mutex
	stopped bool
	peer    *` + typ + `
	events  chan int
}

func make_` + typ + `() *` + typ + ` {
	x := &` + typ + `{events: make(chan int)}
	return x
}

func start_` + typ + `(old *` + typ + `) *` + typ + ` {
	` + start + `
	go x.run()
	return x
}

func One_` + typ + `() { start_` + typ + `(nil) }
func Two_` + typ + `() { start_` + typ + `(nil) }

func (x *` + typ + `) run() {
	for n := range x.events {
		x.handle(n)
		if n == 0 {
			return
		}
	}
}

func (x *` + typ + `) handle(n int) {
	fail := func() { x.stop() }
	if n == 1 {
		fail()
	}
	if n == 2 {
		x.mu.Lock()
		x.stopLocked()
		x.mu.Unlock()
	}
	if x.stopped { ` + want + `
		println()
	}
}

func (x *` + typ + `) stop() {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.stopLocked()
}

func (x *` + typ + `) stopLocked() { x.stopped = true }
` + more
	}
	const want = "// want `stopped is read after the function released`"
	// A different goroutine also runs the function that writes the field.
	escapes := func(typ, use string) string {
		return `
type ` + typ + ` struct {
	mu      sync.Mutex
	stopped bool
	events  chan int
}

func Start_` + typ + `() {
	x := &` + typ + `{events: make(chan int)}
	go x.run()
}

func (x *` + typ + `) run() {
	for n := range x.events {
		x.handle(n)
	}
}

func (x *` + typ + `) handle(n int) {
	fail := func() { x.stop() }
	if n == 1 {
		fail()
	}
	` + use + `
	x.mu.Lock()
	println(n)
	x.mu.Unlock()
	if x.stopped { ` + want + `
		println()
	}
}

func (x *` + typ + `) stop() {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.stopped = true
}
`
	}
	// The goroutine is a function literal that gets its object as a parameter.
	const params = `
type params struct {
	mu      sync.Mutex
	stopped bool
}

func StartParams(n int) {
	for i := 0; i < n; i++ {
		x := &params{}
		go func(y *params) {
			for j := 0; j < 10; j++ {
				y.step()
				y.peek()
			}
		}(x)
	}
}

func (x *params) step() {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.stopped {
		x.stopped = false
	}
}

func (x *params) peek() {
	if x.stopped {
		x.mu.Lock()
		defer x.mu.Unlock()
		println(x.stopped)
	}
}
`
	// The function literal gets a different object than that of the goroutine.
	literal := func(typ, stop string) string {
		return `
type ` + typ + ` struct {
	mu      sync.Mutex
	stopped bool
	peer    *` + typ + `
	events  chan int
}

func Start_` + typ + `(peer *` + typ + `) {
	x := &` + typ + `{events: make(chan int), peer: peer}
	go x.run()
}

func (x *` + typ + `) run() {
	for n := range x.events {
		x.handle(n)
	}
}

func (x *` + typ + `) handle(n int) {
	stop := func(x *` + typ + `) {
		` + stop + `
	}
	stop(x.peer)
	x.mu.Lock()
	println(n)
	x.mu.Unlock()
	if x.stopped { ` + want + `
		println()
	}
}

func (x *` + typ + `) stopLocked() { x.stopped = true }
`
	}
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{"p/p.go": "package p\n\nimport (\n\t\"sync\"\n\t\"time\"\n)\n" +
		src("own", "x := make_own()", "", "") +
		src("again", "x := old", "", want) +
		src("outside", "x := make_outside()", "func (x *outside) Close() { x.stop() }\n", want) +
		src("peers", "x := make_peers()", "func (x *peers) stopPeer() { x.peer.stop() }\n\nfunc (x *peers) Close() { x.stopPeer() }\n", want) +
		literal("calls", "x.mu.Lock()\n\t\tx.stopLocked()\n\t\tx.mu.Unlock()") +
		escapes("timer", "time.AfterFunc(time.Second, fail)") +
		escapes("value", "time.AfterFunc(time.Second, x.stop)") +
		escapes("sends", "calls_sends <- fail") +
		"\nvar calls_sends = make(chan func())\n" + params,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	cfg := locks.DefaultConfig()
	cfg.Rules = map[string]bool{report.RuleUnlockedOutlier: true, report.RuleUnlockedFieldAccess: true}
	analyzertest.Run(t, dir, locks.NewAnalyzer(cfg), "p")
}

// TestOutlierOtherLock checks a helper that most callers call with two locks. A call with
// only one of them is correct if this lock protects the data.
func TestOutlierOtherLock(t *testing.T) {
	// Two calls hold only one of the two locks, and not the same one.
	split := func() string {
		out := `
type split struct {
	a, b  sync.Mutex
	count int
}

func (x *split) bump() { x.count++ }

func (x *split) OnlyA() {
	x.a.Lock()
	x.bump() // want "call to bump without holding split.b"
	x.a.Unlock()
}

func (x *split) OnlyB() {
	x.b.Lock()
	x.bump() // want "call to bump without holding split.a"
	x.b.Unlock()
}
`
		for _, name := range []string{"A", "B", "C", "D", "E", "F", "G", "H"} {
			out += "\nfunc (x *split) Both" + name + "() {\n\tx.a.Lock()\n\tx.b.Lock()\n\tx.bump()\n\tx.b.Unlock()\n\tx.a.Unlock()\n}\n"
		}
		return out
	}
	src := func(typ, set string) string {
		out := `
type ` + typ + ` struct {
	mu, reload sync.Mutex
	count      int
}

func (x *` + typ + `) showLocked() { println(x.count) }

func (x *` + typ + `) Set(n int) {
	x.mu.Lock()
	x.count = n
	` + set + `
}
`
		for _, name := range []string{"A", "B", "C", "D", "E"} {
			out += `
func (x *` + typ + `) ` + name + `() {
	x.reload.Lock()
	defer x.reload.Unlock()
	x.mu.Lock()
	x.showLocked()
	x.mu.Unlock()
}
`
		}
		return out
	}
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{"p/p.go": "package p\n\nimport \"sync\"\n" +
		src("guarded", "x.showLocked()\n\tx.mu.Unlock()") +
		src("bare", "x.mu.Unlock()\n\tx.showLocked() // want `call to showLocked without holding bare`") + split(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	cfg := locks.DefaultConfig()
	cfg.Rules = map[string]bool{report.RuleUnlockedOutlier: true}
	analyzertest.Run(t, dir, locks.NewAnalyzer(cfg), "p")
}
