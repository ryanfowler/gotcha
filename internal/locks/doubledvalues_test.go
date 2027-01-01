package locks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestDoubledValues has functions that use each value two times for the next one. Each test is for one search.
func TestDoubledValues(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ rule, code string }{
		"condition that leaves a loop": {report.RuleSelfDeadlock, `
type S struct {
	mu sync.Mutex
	n  int
}

func (s *S) Count(ks []int) {
	for _, k := range ks {
		s.mu.Lock() // want "does not release the lock"
		n := k
		n += n // 30 times
		if n == 7 {
			return
		}
		if k == 0 {
			continue
		}
		s.n++
		s.mu.Unlock()
	}
}`},
		"value that each iteration stores": {report.RuleSelfDeadlock, `
type S struct {
	mu   sync.Mutex
	n, m int
}

func (s *S) Count(ks []int, first int) {
	for _, k := range ks {
		s.mu.Lock() // want "does not release the lock"
		n := first + 1
		n += n // 30 times
		s.n = n
		if s.m == 7 {
			return
		}
		if k == 0 {
			continue
		}
		s.mu.Unlock()
	}
}`},
		"condition of the second iteration": {report.RuleSelfDeadlock, `
type S struct {
	mu sync.Mutex
	n  int
}

func (s *S) Count(k int) {
	for i := 0; ; i++ {
		s.mu.Lock() // want "does not release the lock"
		n := i
		n += n // 30 times
		if n == 7 {
			return
		}
		if k == 0 {
			continue
		}
		s.n++
		s.mu.Unlock()
	}
}`},
		"name of an entry": {report.RuleLostMapEntry, `
type entry struct{ n int }

type store struct {
	mu      sync.RWMutex
	entries map[string]*entry
}

func (s *store) Update(key string) {
	key += key // 30 times
	s.mu.RLock()
	e, ok := s.entries[key]
	s.mu.RUnlock()
	if !ok {
		e = &entry{}
		s.mu.Lock()
		s.entries[key] = e // want "can replace the entry"
		s.mu.Unlock()
	}
	e.n++
}

func Run() {
	s := &store{entries: make(map[string]*entry)}
	go s.Update("a")
	go s.Update("b")
}`},
		"list of arguments": {report.RuleUnlockedFieldAccess, `
type Store struct {
	mu     sync.Mutex
	closed bool
	n      *int
}

func (s *Store) Get() *int  { s.mu.Lock(); defer s.mu.Unlock(); return s.n }
func (s *Store) Next() *int { s.mu.Lock(); defer s.mu.Unlock(); return s.n }

func (s *Store) Close() *int {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	return s.n // the method Set does not change the field now
}

func print(list []any) { println(len(list)) }

func (s *Store) Set(n *int) {
	list := []any{}
	list = []any{list, list} // 30 times
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.closed {
		print(list)
		s.n = n
	}
}`},
		"index of an element": {report.RuleWriteUnderRLock, `
type item struct{ done bool }

var (
	mu    sync.RWMutex
	items []item
)

func Finish(i int) {
	a, b := i, i
	a += a // 30 times
	b += b // 30 times
	mu.RLock()
	defer mu.RUnlock()
	if items[a].done {
		return
	}
	items[b].done = true // want "while holding only a read lock on mu"
}`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			runFiles(t, tc.rule, map[string]string{"p/p.go": analyzertest.RepeatLines("package p\n\nimport \"sync\"\n" + tc.code + "\n")}, "p")
		})
	}
}
