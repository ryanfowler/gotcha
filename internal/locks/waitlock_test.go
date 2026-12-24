package locks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/locks"
	"github.com/ryanfowler/gotcha/internal/report"
)

func TestWaitWithLock(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"group/a.go": `package group

import "sync"

type S struct {
	mu   sync.Mutex
	rw   sync.RWMutex
	wg   sync.WaitGroup
	stop chan struct{}
	n    int
}

func (s *S) Start() {
	s.wg.Add(1)
	go s.run()
}

func (s *S) run() {
	defer s.wg.Done()
	for {
		select {
		case <-s.stop:
			return
		default:
			s.step()
		}
	}
}

func (s *S) step() {
	s.mu.Lock()
	s.n++
	s.mu.Unlock()
	s.rw.RLock()
	defer s.rw.RUnlock()
}

func (s *S) Bad() {
	s.mu.Lock()
	defer s.mu.Unlock()
	close(s.stop)
	s.wg.Wait() // want "waits for a goroutine while holding S.mu, but the goroutine can need S.mu at a.go:25 before it ends"
}

func (s *S) Good() {
	s.mu.Lock()
	close(s.stop)
	s.mu.Unlock()
	s.wg.Wait()
}

func (s *S) wait() { s.wg.Wait() }

func (s *S) BadCall() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.wait() // want "this call of wait waits for a goroutine while holding S.mu"
}

// Two readers do not block each other.
func (s *S) GoodRead() {
	s.rw.RLock()
	defer s.rw.RUnlock()
	s.wg.Wait()
}

func (s *S) BadWrite() {
	s.rw.Lock()
	defer s.rw.Unlock()
	s.wg.Wait() // want "while holding S.rw"
}

// The wait runs after the release.
func (s *S) GoodDefer() {
	defer s.wg.Wait()
	s.mu.Lock()
	defer s.mu.Unlock()
}

func (s *S) BadDefer() {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer s.wg.Wait() // want "while holding S.mu"
}
`,
		"branch/a.go": `package branch

import "sync"

type S struct {
	mu   sync.Mutex
	wg   sync.WaitGroup
	a, b chan struct{}
	n    int
}

func (s *S) Start(skip bool) {
	s.wg.Add(1)
	go s.run(skip)
	go func() {
		defer close(s.a)
		s.mu.Lock()
		s.n++
		s.mu.Unlock()
	}()
}

// The branch with the lock does not give the signal.
func (s *S) run(skip bool) {
	if skip {
		defer s.wg.Done()
		return
	}
	s.mu.Lock()
	s.n++
	s.mu.Unlock()
}

func (s *S) Good() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.wg.Wait()
}

func use(a, b struct{}) {}

func (s *S) Bad() {
	s.mu.Lock()
	defer s.mu.Unlock()
	use(<-s.a, <-s.b) // want "while holding S.mu"
}
`,
		"done/a.go": `package done

import "sync"

type S struct {
	mu    sync.Mutex
	other sync.Mutex
	done  chan struct{}
	ready chan struct{}
	stop  chan struct{}
	n     int
}

func (s *S) Start() {
	go func() {
		defer close(s.done)
		for range s.stop {
			s.mu.Lock()
			s.n++
			s.mu.Unlock()
		}
	}()
	// This goroutine takes the lock only after the signal.
	go func() {
		close(s.ready)
		s.mu.Lock()
		s.n++
		s.mu.Unlock()
	}()
}

func (s *S) Bad() {
	s.mu.Lock()
	defer s.mu.Unlock()
	close(s.stop)
	<-s.done // want "while holding S.mu"
}

func (s *S) GoodReady() {
	s.mu.Lock()
	defer s.mu.Unlock()
	<-s.ready
}

func (s *S) GoodOther() {
	s.other.Lock()
	defer s.other.Unlock()
	<-s.done
}

func (s *S) GoodSelect(c chan int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	select {
	case <-s.done:
	case <-c:
	}
}
`,
		"local/a.go": `package local

import "sync"

type S struct {
	mu sync.Mutex
	n  int
}

func (s *S) add() {
	s.mu.Lock()
	s.n++
	s.mu.Unlock()
}

func (s *S) Bad(xs []int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var wg sync.WaitGroup
	for range xs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.add()
		}()
	}
	wg.Wait() // want "while holding S.mu"
}

func (s *S) BadGo(o *S) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var wg sync.WaitGroup
	wg.Go(func() { s.add() })
	wg.Wait() // want "while holding S.mu"
}

// The goroutine uses the lock of a different object.
func (s *S) GoodObject(o *S) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var wg sync.WaitGroup
	wg.Go(func() { o.add() })
	wg.Wait()
}

// The goroutine of a different group takes the lock.
func (s *S) GoodGroup() {
	s.mu.Lock()
	defer s.mu.Unlock()
	var wg, late sync.WaitGroup
	wg.Go(func() {})
	late.Go(func() { s.add() })
	wg.Wait()
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	cfg := locks.DefaultConfig()
	cfg.Rules = map[string]bool{report.RuleWaitWithLock: true}
	analyzertest.Run(t, dir, locks.NewAnalyzer(cfg), "group", "branch", "done", "local")
}
