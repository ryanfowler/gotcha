package locks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestLockInOnce(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleSelfDeadlock, map[string]string{
		"p/p.go": `package p

import "sync"

type server struct {
	mu   sync.Mutex
	once sync.Once
	n    int
}

func (s *server) Start() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Stop() // want "lock server\\.mu is acquired while already held; the function of sync\\.Once acquires it at .*"
}

func (s *server) Stop() {
	s.once.Do(func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.n = 0
	})
}

type direct struct {
	mu   sync.Mutex
	once sync.Once
	n    int
}

func (d *direct) load() {
	d.mu.Lock()
	d.n++
	d.mu.Unlock()
}

func (d *direct) Get() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.once.Do(d.load) // want "lock direct\\.mu is acquired while already held"
	return d.n
}

// renewed has a caller without the lock, but Start makes a new sync.Once.
type renewed struct {
	mu   sync.Mutex
	once sync.Once
	n    int
}

func (r *renewed) Start() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.once = sync.Once{}
	if r.n > 0 {
		r.Stop() // want "lock renewed\\.mu is acquired while already held"
	}
	r.n = 1
}

func (r *renewed) Restart() {
	r.Stop()
	r.Start()
}

func (r *renewed) Stop() {
	r.once.Do(func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.n = 0
	})
}

// The constructor of ran calls init before each method.
type ran struct {
	mu   sync.Mutex
	once sync.Once
	n    int
}

func newRan() *ran {
	r := &ran{}
	r.init()
	return r
}

func (r *ran) init() {
	r.once.Do(func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.n = 1
	})
}

func (r *ran) GetSafe() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.init()
	return r.n
}

// A renewal before the lock does not help: stop runs before the lock.
type early struct {
	mu   sync.Mutex
	once sync.Once
}

func (e *early) StartSafe() {
	e.once = sync.Once{}
	e.stop()
	e.mu.Lock()
	defer e.mu.Unlock()
	e.stop()
}

func (e *early) stop() {
	e.once.Do(func() {
		e.mu.Lock()
		e.mu.Unlock()
	})
}

type released struct {
	mu   sync.Mutex
	once sync.Once
}

func (r *released) StartSafe() {
	r.mu.Lock()
	r.mu.Unlock()
	r.stop()
}

func (r *released) stop() {
	r.once.Do(func() {
		r.mu.Lock()
		r.mu.Unlock()
	})
}

// The function is also a value, so other code can run it first.
type value struct {
	mu   sync.Mutex
	once sync.Once
	f    func()
}

func (v *value) set() { v.f = v.stop }

func (v *value) StartSafe() {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.stop()
}

func (v *value) stop() {
	v.once.Do(func() {
		v.mu.Lock()
		v.mu.Unlock()
	})
}
`,
	}, "p")
}
