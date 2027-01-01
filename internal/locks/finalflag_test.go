package locks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/locks"
)

// TestFinalFlag checks a read without the lock after the function set a flag. There is no race if each writer stops when it sees the flag.
func TestFinalFlag(t *testing.T) {
	const start = `package store

import (
	"strings"
	"sync"
)

var _ = strings.ToUpper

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
		{"the writer possibly releases the lock through a pointer, so its lock is not known", "func (s *Store) Set(n *int) { s.mu.Lock(); defer s.mu.Unlock(); if !s.closed { shared.Unlock(); shared.Lock(); s.n = n } }\n" +
			"var one Store\nvar shared = &one.mu\n" + close, false},
		{"the writer calls a function that releases the lock through a pointer", "func (s *Store) Set(n *int) { s.mu.Lock(); defer s.mu.Unlock(); if !s.closed { free(); s.n = n } }\n" +
			"var one Store\nvar shared = &one.mu\nfunc free() { shared.Unlock(); shared.Lock() }\n" + close, true},
		{"the writer takes a different lock through a pointer", "func (s *Store) Set(n *int) { s.mu.Lock(); defer s.mu.Unlock(); if !s.closed { shared.Lock(); shared.Unlock(); s.n = n } }\n" +
			"var shared = new(sync.Mutex)\n" + close, false},
		{"the writer calls a function that releases the lock", "func (s *Store) Set(n *int) { s.mu.Lock(); defer s.mu.Unlock(); if !s.closed { s.pause(); s.n = n } }\n" + close, true},
		{"the writer waits after the check", "func (s *Store) Set(n *int) { s.mu.Lock(); defer s.mu.Unlock(); if !s.closed { s.wake.Wait(); s.n = n } }\n" + close, true},
		{"the writer calls a function that waits", "func (s *Store) Set(n *int) { s.mu.Lock(); defer s.mu.Unlock(); if !s.closed { s.idle(); s.n = n } }\n" +
			"func (s *Store) idle() { s.wake.Wait() }\n" + close, true},
		{"the writer calls a function that possibly releases the lock", "func (s *Store) Set(n *int) { s.mu.Lock(); defer s.mu.Unlock(); if !s.closed { s.again(n == nil); s.n = n } }\n" +
			"func (s *Store) again(lock bool) { if lock { s.mu.Lock() }; s.mu.Unlock(); s.mu.Lock() }\n" + close, true},
		{"the writer calls a function that takes a free lock and releases it", "func (s *Store) Set(n *int) { s.mu.Lock(); defer s.mu.Unlock(); if !s.closed { s.count(); s.n = n } }\n" +
			"func (s *Store) count() { s.other.Lock(); defer s.other.Unlock(); s.next = nil }\n" + close, false},
		{"the writer calls a local function that releases the lock", "func (s *Store) Set(n *int) { s.mu.Lock(); defer s.mu.Unlock(); if !s.closed { f := func() { s.mu.Unlock(); s.mu.Lock() }; f(); s.n = n } }\n" +
			"" + close, true},
		{"the writer calls a local function", "func (s *Store) Set(n *int) { s.mu.Lock(); defer s.mu.Unlock(); if !s.closed { f := func() { s.next = nil }; f(); s.n = n } }\n" +
			"" + close, false},
		{"the writer gives the release to a function", "func (s *Store) Set(n *int) { s.mu.Lock(); defer s.mu.Unlock(); if !s.closed { run(s.mu.Unlock); s.mu.Lock(); s.n = n } }\n" +
			"func run(f func()) { f() }\n" + close, true},
		{"the writer gives a different function to a function", "func (s *Store) Set(n *int) { s.mu.Lock(); defer s.mu.Unlock(); if !s.closed { run(func() { s.next = nil }); s.n = n } }\n" +
			"func run(f func()) { f() }\n" + close, false},
		{"the writer gives the release to a function with a list", "func (s *Store) Set(n *int) { s.mu.Lock(); defer s.mu.Unlock(); if !s.closed { run(s.mu.Unlock); s.mu.Lock(); s.n = n } }\n" +
			"func run(all ...func()) { for _, f := range all { f() } }\n" + close, true},
		{"the writer keeps the release in a variable", "func (s *Store) Set(n *int) { s.mu.Lock(); defer s.mu.Unlock(); if !s.closed { f := s.mu.Unlock; f(); s.mu.Lock(); s.n = n } }\n" +
			"" + close, true},
		{"the writer gives the condition to a function", "func (s *Store) Set(n *int) { s.mu.Lock(); defer s.mu.Unlock(); if !s.closed { wait(s.wake); s.n = n } }\n" +
			"type waiter interface{ Wait() }\nfunc wait(w waiter) { w.Wait() }\n" + close, true},
		{"the writer wakes the others", "func (s *Store) Set(n *int) { s.mu.Lock(); defer s.mu.Unlock(); if !s.closed { s.wake.Broadcast(); s.n = n } }\n" +
			"" + close, false},
		{"the writer gives the lock to a function", "func (s *Store) Set(n *int) { s.mu.Lock(); defer s.mu.Unlock(); if !s.closed { pause(&s.mu); s.n = n } }\n" +
			"func pause(l sync.Locker) { l.Unlock(); l.Lock() }\n" + close, true},
		{"the writer calls a function that the code does not show", "func (s *Store) Set(n *int, hook func()) { s.mu.Lock(); defer s.mu.Unlock(); if !s.closed { hook(); s.n = n } }\n" +
			"" + close, true},
		{"the writer calls a method that the code does not show", "func (s *Store) Set(n *int, hook Hook) { s.mu.Lock(); defer s.mu.Unlock(); if !s.closed { hook.Run(); s.n = n } }\n" +
			"type Hook interface{ Run() }\n" + close, true},
		{"the writer calls a function of a different package", "func (s *Store) Set(n *int, name string) { s.mu.Lock(); defer s.mu.Unlock(); if !s.closed { println(strings.ToUpper(name)); s.n = n } }\n" +
			"" + close, false},
		{"the writer calls a function of a different package with a function", "func (s *Store) Set(n *int, once *sync.Once) { s.mu.Lock(); defer s.mu.Unlock(); if !s.closed { once.Do(s.pause); s.n = n } }\n" +
			"" + close, true},
		{"the writer waits for a channel", "func (s *Store) Set(n *int, ready chan bool) { s.mu.Lock(); defer s.mu.Unlock(); if !s.closed { <-ready; s.n = n } }\n" + close, false},
		{"the writer examines the flag of a different object", "func (s *Store) Set(n *int) { s.mu.Lock(); defer s.mu.Unlock(); if !s.next.closed { s.n = n } }\n" + close, true},
		{"the writer writes if the flag is set", "func (s *Store) Set(n *int) { s.mu.Lock(); defer s.mu.Unlock(); if s.closed { s.n = n } }\n" + close, true},
		{"the reader sets the flag after the read", set + "func (s *Store) Close() *int { s.mu.Lock(); s.mu.Unlock(); n := s.n; s.mu.Lock(); s.closed = true; s.mu.Unlock(); return n }\n", true},
		{"a condition can prevent the change of the flag", set + "func (s *Store) Close(all bool) *int { s.mu.Lock(); if all { s.closed = true }; s.mu.Unlock(); return s.n }\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if found := hasFinding(t, start+tc.code); found != tc.found {
				t.Errorf("a finding: %v, want %v", found, tc.found)
			}
		})
	}
}

// TestUnknownCallKeepsLock checks a writer that calls code which the package does not show. This code can release the lock only if some function
// releases it for a caller, or gives it to other code.
func TestUnknownCallKeepsLock(t *testing.T) {
	const code = `package store

import "sync"

type Hook interface{ Run() }

type Store struct {
	mu     sync.Mutex
	wake   *sync.Cond
	closed bool
	n      *int
}

func (s *Store) Get() *int           { s.mu.Lock(); defer s.mu.Unlock(); return s.n }
func (s *Store) Next() *int          { s.mu.Lock(); defer s.mu.Unlock(); return s.n }
func (s *Store) Set(n *int, h Hook)  { s.mu.Lock(); defer s.mu.Unlock(); if !s.closed { h.Run(); s.n = n } }
func (s *Store) Close() *int         { s.mu.Lock(); s.closed = true; s.mu.Unlock(); return s.n }
`
	for _, tc := range []struct {
		name, code string
		found      bool
	}{
		{"only functions that take the lock release it", "func (s *Store) Len() int { s.mu.Lock(); if s.n == nil { s.mu.Unlock(); return 0 }; s.mu.Unlock(); return 1 }", false},
		{"a function releases the lock for a caller", "func (s *Store) Free() { s.mu.Unlock(); s.mu.Lock() }", true},
		{"a function gives the lock to other code", "func (s *Store) Locker() sync.Locker { return &s.mu }", true},
		{"a function gives a different lock to other code", "func (s *Store) Locker() (sync.Locker, func()) { var mu sync.Mutex; return &mu, other.Unlock }\nvar other sync.Mutex", false},
		{"a function gives a field with the same name to other code", "type Other struct{ mu sync.Mutex }\nfunc (o *Other) Locker() sync.Locker { return &o.mu }", false},
		{"a function gives the release to other code", "func (s *Store) Take() func() { s.mu.Lock(); return s.mu.Unlock }", true},
		{"a function gives the release of an embedded lock to other code", "type Other struct{ sync.Mutex }\nfunc (o *Other) Take() func() { o.Lock(); return o.Unlock }", false},
		{"a function waits", "func (s *Store) Idle() { s.wake.Wait() }", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if found := hasFinding(t, code+tc.code); found != tc.found {
				t.Errorf("a finding: %v, want %v", found, tc.found)
			}
		})
	}
}

// TestCallOfOtherPackageKeepsLock checks a writer that calls a different package. This package can release the lock only with a method of the
// object that releases it for a caller.
func TestCallOfOtherPackageKeepsLock(t *testing.T) {
	const ext = `package ext

type Dropper interface{ Drop() }

var saved Dropper

func Save(d Dropper)            { saved = d }
func DropSaved()                { saved.Drop() }
func Drop(d Dropper)            { d.Drop() }
func DropAny[T Dropper](d T)    { d.Drop() }
func DropAll(all ...Dropper)    { for _, d := range all { d.Drop() } }
`
	const code = `package store

import (
	"ext"
	"fmt"
	"sync"
)

var _ = fmt.Sprint
var _ = ext.Save

type Store struct {
	mu     sync.Mutex
	closed bool
	n      *int
}

func (s *Store) Get() *int   { s.mu.Lock(); defer s.mu.Unlock(); return s.n }
func (s *Store) Next() *int  { s.mu.Lock(); defer s.mu.Unlock(); return s.n }
func (s *Store) Close() *int { s.mu.Lock(); s.closed = true; s.mu.Unlock(); return s.n }
`
	const (
		releases = "func (s *Store) Drop() { s.mu.Unlock(); s.mu.Lock() }\n"
		keeps    = "func (s *Store) Drop() { s.mu.TryLock() }\n"
		text     = "func (s *Store) String() string { s.mu.Unlock(); s.mu.Lock(); return \"\" }\n"
		inside   = "type wrap struct{ s *Store }\nfunc (w wrap) String() string { w.s.mu.Unlock(); w.s.mu.Lock(); return \"\" }\n"
	)
	for _, tc := range []struct {
		name, method, call string
		found              bool
	}{
		{"the function calls a method that releases the lock", releases, "ext.Drop(s)", true},
		{"a generic function calls the method", releases, "ext.DropAny(s)", true},
		{"a function with a variable number of arguments calls the method", releases, "ext.DropAll(s)", true},
		{"the package has the object from an earlier call", releases + "func (s *Store) Init() { ext.Save(s) }\n", "ext.DropSaved()", true},
		{"no method releases the lock", keeps, "ext.Drop(s)", false},
		{"the standard library calls the method", text, "_ = fmt.Sprint(s)", true},
		{"the standard library calls the method of an object in a map", inside, "_ = fmt.Sprint(map[string]wrap{\"k\": {s}})", true},
		{"the standard library calls the method of an object in a list", inside, "_ = fmt.Sprint([]wrap{{s}})", true},
		{"the standard library does not get the object", text, "_ = fmt.Sprint(1)", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			set := "func (s *Store) Set(n *int) { s.mu.Lock(); defer s.mu.Unlock(); if !s.closed { " + tc.call + "; s.n = n } }\n"
			dir := analyzertest.WriteFiles(t, map[string]string{"ext/ext.go": ext, "store/store.go": code + tc.method + set})
			if found := findingIn(t, dir); found != tc.found {
				t.Errorf("a finding: %v, want %v", found, tc.found)
			}
		})
	}
}

// hasFinding reports whether the analysis of the package store with this code has a finding.
func hasFinding(t *testing.T, code string) bool {
	return findingIn(t, analyzertest.WriteFiles(t, map[string]string{"store/store.go": code}))
}

// findingIn reports whether the analysis of the package store in dir has a finding.
func findingIn(t *testing.T, dir string) (found bool) {
	for _, r := range analyzertest.Run(discard{t}, dir, locks.Analyzer, "store") {
		for _, f := range r.Result.(*locks.Result).Findings {
			found = true
			t.Log(f.Line, f.Rule, f.Message)
		}
	}
	return found
}
