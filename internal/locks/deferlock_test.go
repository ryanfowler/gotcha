package locks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/locks"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestDeferredLock checks a deferred call of Lock that must be a call of Unlock.
func TestDeferredLock(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"p/p.go": `package p

import "sync"

type S struct {
	mu, other sync.Mutex
	rw        sync.RWMutex
	n         int
}

func (s *S) Bad() {
	s.mu.Lock()
	defer s.mu.Lock() // want "acquires lock S.mu again"
	s.n++
}

func (s *S) BadRead() int {
	s.rw.RLock()
	defer s.rw.RLock() // want "acquires lock S.rw again"
	return s.n
}

func (s *S) Good() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.n++
}

func (s *S) wait() { // the caller holds the lock
	s.mu.Unlock()
	defer s.mu.Lock()
}

func (s *S) GoodAgain() {
	s.mu.Lock()
	s.n++
	s.mu.Unlock()
	defer s.mu.Lock()
}

func (s *S) GoodDeferredUnlock() {
	s.mu.Lock()
	defer s.mu.Lock()
	defer func() { s.mu.Unlock() }() // runs first
	s.n++
}

func (s *S) release() { s.mu.Unlock() }

func (s *S) GoodHelper() {
	s.mu.Lock()
	defer s.mu.Lock()
	s.release()
}

func (s *S) releaseSoon() { s.release() }

func (s *S) GoodTwoHelpers() {
	s.mu.Lock()
	defer s.mu.Lock()
	s.releaseSoon()
}

func (s *S) GoodOther() {
	s.mu.Lock()
	defer s.other.Lock()
	s.n++
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, locks.NewAnalyzer(locks.Config{Rules: map[string]bool{report.RuleSelfDeadlock: true}}), "p")
}
