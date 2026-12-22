package locks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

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
	analysistest.Run(t, dir, locks.NewAnalyzer(cfg), "pointer", "start")
}
