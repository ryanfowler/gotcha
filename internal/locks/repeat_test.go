package locks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/locks"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestRepeatedLock checks a lock that an iteration of a loop still holds when it ends.
func TestRepeatedLock(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"p/p.go": `package p

import "sync"

type item struct {
	mu sync.Mutex
	n  int
}

type S struct {
	mu    sync.Mutex
	rw    sync.RWMutex
	items []*item
	n     int
}

func (s *S) BadDefer(ks []int) {
	for _, k := range ks {
		s.mu.Lock() // want "the deferred release at p.go:20 runs only when the function returns"
		defer s.mu.Unlock()
		s.n += k
	}
}

func (s *S) BadContinue(ks []int) {
	for _, k := range ks {
		s.mu.Lock() // want "the iteration that ends at p.go:28 does not release the lock"
		if k == 0 {
			continue
		}
		s.n += k
		s.mu.Unlock()
	}
}

func (s *S) BadExit(ks []int) error {
	for _, k := range ks {
		s.rw.Lock() // want "does not release the lock"
		if k < 0 {
			s.rw.Unlock()
			return nil
		}
		if k == 0 {
			continue
		}
		s.n += k
		s.rw.Unlock()
	}
	return nil
}

func (s *S) BadAfterRelease(ks []int) {
	s.mu.Lock()
	s.n = 0
	s.mu.Unlock()
	for range ks {
		s.mu.Lock() // want "runs only when the function returns"
		defer s.mu.Unlock()
		s.n++
	}
}

func (s *S) GoodItems() {
	for _, it := range s.items {
		it.mu.Lock()
		defer it.mu.Unlock()
		it.n++
	}
}

func (s *S) GoodReturn(ks []int) {
	for _, k := range ks {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.n += k
		return
	}
}

func (s *S) GoodClosure(ks []int) {
	for _, k := range ks {
		func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.n += k
		}()
	}
}

// The next iteration leaves the loop.
func (s *S) GoodFlag(ks []int) {
	for done := false; !done; {
		s.mu.Lock()
		s.n++
		done = true
	}
	s.mu.Unlock()
}

// The loop releases the lock for its work.
func (s *S) GoodRelease(work func() bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for s.n > 0 {
		s.mu.Unlock()
		work()
		s.mu.Lock()
	}
}

func (s *S) GoodFirst(ks []int) {
	for i, k := range ks {
		if i == 0 {
			s.mu.Lock()
			defer s.mu.Unlock()
		}
		s.n += k
	}
}

func (s *S) GoodRead(ks []int) {
	for range ks {
		s.rw.RLock()
		defer s.rw.RUnlock()
	}
}

type handoff struct {
	mu sync.Mutex
	n  int
}

// The goroutine releases the lock.
func (s *handoff) GoodHandoff(ks []int) {
	for _, k := range ks {
		s.mu.Lock()
		go func() {
			s.n += k
			s.mu.Unlock()
		}()
	}
}
`})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analysistest.Run(t, dir, locks.NewAnalyzer(locks.Config{Rules: map[string]bool{report.RuleSelfDeadlock: true}}), "p")
}
