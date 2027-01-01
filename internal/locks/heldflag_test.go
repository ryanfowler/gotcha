package locks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/locks"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestReleaseForCaller checks helpers that release the lock of a caller that holds it, and take the lock themselves for other callers.
// A wrong summary of one helper must not change the findings about another, so each helper has its own package.
func TestReleaseForCaller(t *testing.T) {
	const head = `

import "sync"

type S struct {
	mu    sync.Mutex
	rw    sync.RWMutex
	x     int
	items map[int]*S
}

`
	const step = `func (s *S) step(held bool) {
	if !held {
		s.mu.Lock()
		s.mu.Unlock()
	} else {
		s.mu.Unlock()
	}
}
`
	const early = `	s.mu.Lock()
	if early {
		s.mu.Unlock()
		return
	}
`
	// The caller gives the lock to step, and takes it again.
	const good = `func (s *S) Good(early bool) {
` + early + `	s.step(true)
}

func (s *S) GoodAgain(early bool) {
` + early + `	s.step(true)
	s.mu.Lock()
	s.x++
	s.mu.Unlock()
}
`
	// The caller still has the lock after step.
	const bad = `func (s *S) Bad() {
	s.mu.Lock()
	s.step(true)
	s.mu.Lock() // want "S.mu is acquired while already held"
	s.x++
	s.mu.Unlock()
}
`
	packages := map[string]string{
		// Correct code.
		"flag": step + good,
		"swapped": `func (s *S) step(held bool) {
	if held {
		s.mu.Unlock()
	} else {
		s.mu.Lock()
		s.mu.Unlock()
	}
}
` + good,
		"three": `func (s *S) step(held bool) {
	switch {
	case !held:
		s.mu.Lock()
		s.mu.Unlock()
	case s.x > 0:
		s.mu.Unlock()
	default:
		s.x++
		s.mu.Unlock()
	}
}
` + good,
		"oneunlock": `func (s *S) step(held bool) {
	if !held {
		s.mu.Lock()
	}
	s.x++
	s.mu.Unlock()
}
` + good,
		"twounlocks": `func (s *S) step(held bool) int {
	if !held {
		s.mu.Lock()
	}
	if s.x == 0 {
		s.mu.Unlock()
		return 0
	}
	s.mu.Unlock()
	return 1
}
` + good,
		"toggle": `func (s *S) step(held bool) {
	if held {
		s.mu.Unlock()
	} else {
		s.mu.Lock()
	}
}
` + good,
		"wrapped": step + `func (s *S) outer(held bool) { s.step(held) }

func (s *S) Good(early bool) {
` + early + `	s.outer(true)
}
`,
		"read": `func (s *S) step(held bool) {
	if !held {
		s.rw.RLock()
		s.rw.RUnlock()
	} else {
		s.rw.RUnlock()
	}
}

func (s *S) Good(early bool) {
	s.rw.RLock()
	if early {
		s.rw.RUnlock()
		return
	}
	s.step(true)
}
`,

		// The helper releases only its own lock.
		"samecondition": `func (s *S) step(held bool) {
	if !held {
		s.mu.Lock()
	}
	s.x++
	if !held {
		s.mu.Unlock()
	}
}
` + bad,
		"deferred": `func (s *S) step(held bool) {
	if !held {
		s.mu.Lock()
		defer s.mu.Unlock()
	}
	s.x++
}
` + bad,
		"literal": `func (s *S) step(held bool) {
	if !held {
		s.mu.Lock()
	}
	defer func() {
		if !held {
			s.mu.Unlock()
		}
	}()
	s.x++
}
` + bad,
		"balanced": `func (s *S) step(held bool) {
	if !held {
		s.mu.Lock()
		s.mu.Unlock()
	}
}
` + bad,
		"loop": `func (s *S) step(held bool) {
	for range s.items {
		s.mu.Lock()
		s.x++
		s.mu.Unlock()
	}
}
` + bad,
		// The first visit of the code after the loop does not know that the loop takes the lock.
		"variable": `func (s *S) step(held bool) {
	locked := false
	for k := range s.items {
		if !locked {
			s.mu.Lock()
			locked = true
		}
		if k > 3 {
			s.mu.Unlock()
			locked = false
		}
	}
	if locked {
		s.mu.Unlock()
	}
}
` + bad,

		// A helper that releases the lock of its caller does not hide other deadlocks with this lock.
		"others": step + `func (s *S) Bad() {
	s.mu.Lock()
	s.mu.Lock() // want "S.mu is acquired while already held"
	s.x++
	s.mu.Unlock()
}

func (s *S) lock() {
	s.step(false)
	s.mu.Lock()
}

func (s *S) BadLock() {
	s.lock()
	s.mu.Lock() // want "S.mu is acquired while already held"
	s.x++
	s.mu.Unlock()
}

func (s *S) BadItem(k int) {
	s.mu.Lock()
	s.items[k].step(false)
	s.mu.Lock() // want "S.mu is acquired while already held"
	s.x++
	s.mu.Unlock()
}
`,
	}
	files := make(map[string]string, len(packages))
	paths := make([]string, 0, len(packages))
	for name, code := range packages {
		files[name+"/p.go"] = "package " + name + head + code
		paths = append(paths, name)
	}
	cfg := locks.DefaultConfig()
	cfg.Rules = map[string]bool{report.RuleSelfDeadlock: true, report.RuleMissingUnlock: true}
	analyzertest.Run(t, analyzertest.WriteFiles(t, files), locks.NewAnalyzer(cfg), paths...)
}

// TestWriteAfterReleaseForCaller checks a write after a helper released the lock.
func TestWriteAfterReleaseForCaller(t *testing.T) {
	dir := analyzertest.WriteFiles(t, map[string]string{"p/p.go": `package p

import "sync"

type S struct {
	mu sync.Mutex
	x  int
}

func (s *S) step(held bool) {
	if !held {
		s.mu.Lock()
		s.mu.Unlock()
	} else {
		s.mu.Unlock()
	}
}

func (s *S) Set(n int) { s.mu.Lock(); s.x = n; s.mu.Unlock() }
func (s *S) Add()      { s.mu.Lock(); s.x++; s.mu.Unlock() }
func (s *S) Get() int  { s.mu.Lock(); defer s.mu.Unlock(); return s.x }

func (s *S) Bad() {
	s.mu.Lock()
	s.x = 2
	s.step(true)
	s.x = 1 // want "field S.x is written without holding S.mu"
}

func Run() {
	s := &S{}
	go s.Add()
	go s.Set(1)
	go s.Bad()
	println(s.Get())
}
`})
	cfg := locks.DefaultConfig()
	cfg.Rules = map[string]bool{report.RuleUnlockedOutlier: true}
	analyzertest.Run(t, dir, locks.NewAnalyzer(cfg), "p")
}

// TestReleaseForCallerInOtherPackage checks that the facts of another package describe such helpers like those of the same package.
func TestReleaseForCallerInOtherPackage(t *testing.T) {
	dir := analyzertest.WriteFiles(t, map[string]string{
		"step/step.go": `package step

import "sync"

type S struct {
	Mu sync.Mutex
	X  int
}

func (s *S) Step(held bool) {
	if !held {
		s.Mu.Lock()
		s.Mu.Unlock()
	} else {
		s.Mu.Unlock()
	}
}

func (s *S) Outer(held bool) { s.Step(held) }

func Toggle(mu *sync.Mutex, held bool) {
	if held {
		mu.Unlock()
	} else {
		mu.Lock()
	}
}

// Within releases only its own lock.
func (s *S) Within(held bool) {
	if !held {
		s.Mu.Lock()
	}
	s.X++
	if !held {
		s.Mu.Unlock()
	}
}
`,
		"p/p.go": `package p

import "step"

func Good(s *step.S, early bool) {
	s.Mu.Lock()
	if early {
		s.Mu.Unlock()
		return
	}
	s.Step(true)
}

func GoodAgain(s *step.S) {
	s.Mu.Lock()
	s.Outer(true)
	s.Mu.Lock()
	s.X++
	s.Mu.Unlock()
}

func GoodToggle(s *step.S) {
	s.Mu.Lock()
	step.Toggle(&s.Mu, true)
	s.Mu.Lock()
	s.X++
	s.Mu.Unlock()
}

func Bad(s *step.S) {
	s.Mu.Lock()
	s.Within(true)
	s.Mu.Lock() // want "S.Mu is acquired while already held"
	s.X++
	s.Mu.Unlock()
}

func BadTwice(s *step.S) {
	s.Step(false)
	s.Mu.Lock()
	s.Mu.Lock() // want "S.Mu is acquired while already held"
	s.X++
	s.Mu.Unlock()
}
`})
	cfg := locks.DefaultConfig()
	cfg.Rules = map[string]bool{report.RuleSelfDeadlock: true, report.RuleMissingUnlock: true}
	analyzertest.Run(t, dir, locks.NewAnalyzer(cfg), "p")
}
