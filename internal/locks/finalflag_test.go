package locks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/locks"
)

// TestFinalFlag checks a read without the lock after the function set a flag. There is no race if each writer stops when it sees the flag.
func TestFinalFlag(t *testing.T) {
	const start = `package store

import "sync"

type Store struct {
	mu, other sync.Mutex
	wake      *sync.Cond
	closed    bool
	Exported  bool
	n         *int
	next      *Store
}

func (s *Store) Get() *int  { s.mu.Lock(); defer s.mu.Unlock(); return s.n }
func (s *Store) Next() *int { s.mu.Lock(); defer s.mu.Unlock(); return s.n }
func (s *Store) pause()     { s.mu.Unlock(); s.mu.Lock() }
`
	const (
		set   = "func (s *Store) Set(n *int) { s.mu.Lock(); defer s.mu.Unlock(); if !s.closed { s.n = n } }\n"
		close = "func (s *Store) Close() *int { s.mu.Lock(); s.closed = true; s.mu.Unlock(); return s.n }\n"
	)
	for _, tc := range []struct {
		name, code string
		found      bool
	}{
		{"the writer sees the flag", set + close, false},
		{"the writer returns", "func (s *Store) Set(n *int) { s.mu.Lock(); if s.closed { s.mu.Unlock(); return }; s.n = n; s.mu.Unlock() }\n" + close, false},
		{"the reader sees the flag", set + "func (s *Store) Close() { s.mu.Lock(); s.closed = true; s.mu.Unlock() }\n" +
			"func (s *Store) Last() *int { s.mu.Lock(); if !s.closed { s.mu.Unlock(); return nil }; s.mu.Unlock(); return s.n }\n", false},
		{"only the first run writes", "func (s *Store) Close() *int { s.mu.Lock(); if s.closed { s.mu.Unlock(); return nil }; s.closed = true; s.mu.Unlock()\n" +
			"n := s.n; s.mu.Lock(); s.n = nil; s.mu.Unlock(); return n }\n", false},
		{"each run writes", "func (s *Store) Close() *int { s.mu.Lock(); s.closed = true; s.mu.Unlock()\n" +
			"n := s.n; s.mu.Lock(); s.n = nil; s.mu.Unlock(); return n }\n", true},
		{"a writer does not examine the flag", set + close + "func (s *Store) Force(n *int) { s.mu.Lock(); defer s.mu.Unlock(); s.n = n }\n", true},
		{"a different run clears the flag", set + close + "func (s *Store) Open() { s.mu.Lock(); defer s.mu.Unlock(); s.closed = false }\n", true},
		{"a different run replaces the object", set + close + "func (s *Store) Open() { *s = Store{} }\n", true},
		{"a different run sets the flag without the lock", set + close + "func (s *Store) Kill() { s.closed = true }\n", true},
		{"a different run sets the flag with a different lock", set + close + "func (s *Store) Kill() { s.other.Lock(); s.closed = true; s.other.Unlock() }\n", true},
		{"other packages can clear the flag", "func (s *Store) Set(n *int) { s.mu.Lock(); defer s.mu.Unlock(); if !s.Exported { s.n = n } }\n" +
			"func (s *Store) Close() *int { s.mu.Lock(); s.Exported = true; s.mu.Unlock(); return s.n }\n", true},
		{"code gets the address of the flag", set + close + "func (s *Store) Flag() *bool { return &s.closed }\n", true},
		{"the writer releases the lock after the check", "func (s *Store) Set(n *int) { s.mu.Lock(); ok := !s.closed; s.mu.Unlock(); if ok { s.mu.Lock(); s.n = n; s.mu.Unlock() } }\n" + close, true},
		{"the writer calls a function that releases a different lock", "func (s *Store) Set(n *int) { s.mu.Lock(); defer s.mu.Unlock(); if !s.closed { s.other.Lock(); s.free(); s.n = n } }\n" +
			"func (s *Store) free() { s.other.Unlock() }\n" + close, false},
		{"the writer calls a function that releases the lock", "func (s *Store) Set(n *int) { s.mu.Lock(); defer s.mu.Unlock(); if !s.closed { s.pause(); s.n = n } }\n" + close, true},
		{"the writer waits after the check", "func (s *Store) Set(n *int) { s.mu.Lock(); defer s.mu.Unlock(); if !s.closed { s.wake.Wait(); s.n = n } }\n" + close, true},
		{"the writer calls a function that waits", "func (s *Store) Set(n *int) { s.mu.Lock(); defer s.mu.Unlock(); if !s.closed { s.idle(); s.n = n } }\n" +
			"func (s *Store) idle() { s.wake.Wait() }\n" + close, true},
		{"the writer waits for a channel", "func (s *Store) Set(n *int, ready chan bool) { s.mu.Lock(); defer s.mu.Unlock(); if !s.closed { <-ready; s.n = n } }\n" + close, false},
		{"the writer examines the flag of a different object", "func (s *Store) Set(n *int) { s.mu.Lock(); defer s.mu.Unlock(); if !s.next.closed { s.n = n } }\n" + close, true},
		{"the writer writes if the flag is set", "func (s *Store) Set(n *int) { s.mu.Lock(); defer s.mu.Unlock(); if s.closed { s.n = n } }\n" + close, true},
		{"the reader sets the flag after the read", set + "func (s *Store) Close() *int { s.mu.Lock(); s.mu.Unlock(); n := s.n; s.mu.Lock(); s.closed = true; s.mu.Unlock(); return n }\n", true},
		{"a condition can prevent the change of the flag", set + "func (s *Store) Close(all bool) *int { s.mu.Lock(); if all { s.closed = true }; s.mu.Unlock(); return s.n }\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := analyzertest.WriteFiles(t, map[string]string{"store/store.go": start + tc.code})
			found := false
			for _, r := range analyzertest.Run(discard{t}, dir, locks.Analyzer, "store") {
				for _, f := range r.Result.(*locks.Result).Findings {
					found = true
					t.Log(f.Line, f.Rule, f.Message)
				}
			}
			if found != tc.found {
				t.Errorf("a finding: %v, want %v", found, tc.found)
			}
		})
	}
}
