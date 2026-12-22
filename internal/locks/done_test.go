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
`})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	cfg := locks.DefaultConfig()
	cfg.Rules = map[string]bool{report.RuleUnlockedOutlier: true}
	analysistest.Run(t, dir, locks.NewAnalyzer(cfg), "p")
}
