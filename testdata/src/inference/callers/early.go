package callers

import "sync"

type Status struct {
	mu      sync.Mutex
	msg     string
	last    string
	waiters []chan string
}

// setMsg leaves the lock to its caller.
func (s *Status) setMsg(msg string) { s.msg = msg }

func (s *Status) notify() {
	for _, w := range s.waiters {
		w <- s.msg
	}
}

func (s *Status) Fail(msg string) {
	s.setMsg(msg) // want `callers.Status.msg is written here, before the function takes callers.Status.mu`
	s.mu.Lock()
	defer s.mu.Unlock()
	s.notify()
}

// The lock comes first.
func (s *Status) Done() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.setMsg("")
	s.notify()
}

// The function does not use the data again with the lock held.
func (s *Status) Note(msg string) {
	s.last = msg
	s.mu.Lock()
	defer s.mu.Unlock()
	s.waiters = nil
}

// No other code has the object.
func NewStatus(msg string) *Status {
	s := &Status{}
	s.setMsg(msg)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.notify()
	return s
}

// Grant starts with the lock held, releases it, and takes it again.
type Grant struct {
	mu   sync.Mutex
	busy bool
}

func (g *Grant) runLockedAndUnlock(f func()) {
	defer g.mu.Unlock()
	g.busy = true
	g.mu.Unlock()
	f()
	g.mu.Lock()
	g.busy = false
}

func (g *Grant) Run(f func()) {
	g.mu.Lock()
	g.runLockedAndUnlock(f)
}

// Only the constructor calls setup.
func NewStatusWithSetup() *Status {
	s := &Status{}
	s.setup()
	return s
}

func (s *Status) setup() {
	s.setMsg("new")
	s.mu.Lock()
	defer s.mu.Unlock()
	s.notify()
}

// Follow uses the data without the lock at other places too.
type Follow struct {
	mu  sync.Mutex
	pos int
}

func (f *Follow) Run() {
	f.pos = 1
	f.mu.Lock()
	println(f.pos)
	f.mu.Unlock()
	f.pos = 2
}

// The lock can be new too.
type Borrow struct {
	mu *sync.Mutex
	n  int
}

func (b *Borrow) Use(mu *sync.Mutex) {
	b.mu = mu
	b.n = 1
	b.mu.Lock()
	defer b.mu.Unlock()
	println(b.n)
}
