package locks_test

import (
	"fmt"
	"strings"
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/locks"
	"github.com/ryanfowler/gotcha/internal/report"
)

// runRule checks packages that each have one file.
func runRule(t *testing.T, rule string, sources map[string]string) {
	t.Helper()
	files := make(map[string]string)
	var names []string
	for name, src := range sources {
		files[name+"/a.go"] = "package " + name + "\n" + src
		names = append(names, name)
	}
	dir, cleanup, err := analysistest.WriteFiles(files)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	cfg := locks.DefaultConfig()
	cfg.Rules = map[string]bool{rule: true}
	analyzertest.Run(t, dir, locks.NewAnalyzer(cfg), names...)
}

// order returns a method that takes the lock from and then the lock to.
func order(from, to, want string) string {
	name := strings.ToUpper(from + to)
	if want != "" {
		want = " // want `" + want + "`"
	}
	return fmt.Sprintf("func (s *S) %s() { s.%s.Lock(); defer s.%s.Unlock(); s.%s.Lock(); s.%s.Unlock() }%s\n",
		name, from, from, to, to, want)
}

func TestLockCycles(t *testing.T) {
	const decl = `
import "sync"

type S struct {
	a, b, c, d, e, f, g sync.Mutex
	rw            sync.RWMutex
	n             int
}

`
	const abc = `lock S.a is acquired while holding S.c, which completes a cycle of lock orders \(S.a before S.b at a.go:\d+, S.b before S.c at a.go:\d+\); this can cause a deadlock`
	runRule(t, report.RuleLockOrder, map[string]string{
		"three": decl + order("a", "b", "") + order("b", "c", "") + order("c", "a", abc),
		"four": decl + order("a", "b", "") + order("b", "c", "") + order("c", "d", "") +
			order("d", "a", `S.a is acquired while holding S.d, which completes a cycle`),
		"six": decl + order("a", "b", "") + order("b", "c", "") + order("c", "d", "") + order("d", "e", "") +
			order("e", "f", "") + order("f", "a", ""), // more than maxLockCycle
		"no_cycle": decl + order("a", "b", "") + order("b", "c", "") + order("a", "c", ""),
		// The two locks a and b already have a finding, which the cycle contains.
		"contains_pair": decl + order("a", "b", "") + order("b", "c", "") + order("c", "a", "") +
			order("b", "a", `lock S.a is acquired while holding S.b, opposite to the order`),
		// Two cycles with one common order are two defects.
		"two": decl + order("a", "b", "") + order("b", "c", "") + order("c", "a", abc) +
			order("b", "d", "") + order("d", "a", `S.a is acquired while holding S.d, which completes`),
		// Two of the three goroutines hold g, so they do not run at the same time.
		"gate": decl + order("a", "b", "") + `
func (s *S) BC() { s.g.Lock(); defer s.g.Unlock(); s.b.Lock(); defer s.b.Unlock(); s.c.Lock(); s.c.Unlock() }
func (s *S) CA() { s.g.Lock(); defer s.g.Unlock(); s.c.Lock(); defer s.c.Unlock(); s.a.Lock(); s.a.Unlock() }
`,
		// The goroutine that has b and wants c has a too. Thus a and c alone are
		// the defect.
		"holds_first": decl + order("a", "b", "") + `
func (s *S) ABC() { s.a.Lock(); defer s.a.Unlock(); s.b.Lock(); defer s.b.Unlock(); s.c.Lock(); s.c.Unlock() }
` + order("c", "a", `lock S.a is acquired while holding S.c, opposite to the order`),
		// The lock in the middle of the cycle does not stop another reader.
		"readers": decl + order("a", "b", "") + `
func (s *S) BR() { s.b.Lock(); defer s.b.Unlock(); s.rw.RLock(); s.rw.RUnlock() }
func (s *S) RA() { s.rw.RLock(); defer s.rw.RUnlock(); s.a.Lock(); s.a.Unlock() }
`,
		"one_writer": decl + order("a", "b", "") + `
func (s *S) BR() { s.b.Lock(); defer s.b.Unlock(); s.rw.Lock(); s.rw.Unlock() }
func (s *S) RA() { s.rw.RLock(); defer s.rw.RUnlock(); s.a.Lock(); s.a.Unlock() } // want "S.a is acquired while holding S.rw, which completes"
`,
		// The first place for b before c cannot block, but the second one can.
		"second_place": decl + order("a", "b", "") + `
func (s *S) CA() { s.g.Lock(); defer s.g.Unlock(); s.c.Lock(); defer s.c.Unlock(); s.a.Lock(); s.a.Unlock() } // want "S.b before S.c at a.go:15"
func (s *S) BC1() { s.g.Lock(); defer s.g.Unlock(); s.b.Lock(); defer s.b.Unlock(); s.c.Lock(); s.c.Unlock() }
func (s *S) BC2() { s.b.Lock(); defer s.b.Unlock(); s.takeC() }
func (s *S) takeC() { s.c.Lock(); defer s.c.Unlock(); s.n++ }
`,
	})
}

// TestLockOrderDynamicCalls checks locks that the package takes in a function
// literal with captured variables, or behind an interface.
func TestLockOrderDynamicCalls(t *testing.T) {
	const store = `
import "sync"

type Putter interface{ Put() }

type Store struct {
	mu sync.Mutex
	s  *Server
	n  int
}

type Server struct {
	mu    sync.Mutex
	store Putter
	n     int
}

func New() *Server {
	s := &Server{}
	s.store = &Store{s: s}
	return s
}

func (s *Server) Add() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.store.Put()
}

func (s *Server) Count() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.n++
}

func (t *Store) Put() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.n++
}
`
	runRule(t, report.RuleLockOrder, map[string]string{
		"closure": `
import "sync"

type S struct {
	a, b sync.Mutex
	n    int
}

func (s *S) AB() {
	var add func(n int)
	add = func(n int) {
		s.b.Lock()
		defer s.b.Unlock()
		s.n += n
		if n > 0 {
			add(n - 1)
		}
	}
	s.a.Lock()
	defer s.a.Unlock()
	add(1)
}
` + order("b", "a", "lock S.a is acquired while holding S.b"),
		"iface": store + `
func (t *Store) Flush() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.s.Count() // want "lock Server.mu is acquired in this call of Count while holding Store.mu, opposite to the order at a.go"
}
`,
		"iface_same_order": store + `
func (t *Store) Flush() {
	t.mu.Lock()
	t.mu.Unlock()
	t.s.Count()
}
`,
	})
}

// TestMissingUnlockAfterFatal checks a return that never runs. The method of
// testing.TB is called through an interface.
func TestMissingUnlockAfterFatal(t *testing.T) {
	runRule(t, report.RuleMissingUnlock, map[string]string{"fatal": `
import (
	"sync"
	"testing"
)

type S struct {
	mu sync.Mutex
	n  int
}

func (s *S) Fatal(tb testing.TB) int {
	s.mu.Lock()
	if s.n > 0 {
		tb.Fatal("n")
		return 1
	}
	s.mu.Unlock()
	return 0
}

func (s *S) Log(tb testing.TB) int {
	s.mu.Lock()
	if s.n > 0 {
		tb.Log("n")
		return 1 // want "this return leaves it locked"
	}
	s.mu.Unlock()
	return 0
}
`})
}
