package locks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/locks"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestClosesOwnChannel checks a goroutine that closes the channel of its own field.
func TestClosesOwnChannel(t *testing.T) {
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
`})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	cfg := locks.DefaultConfig()
	cfg.Rules = map[string]bool{report.RuleUnlockedOutlier: true}
	analysistest.Run(t, dir, locks.NewAnalyzer(cfg), "p")
}
