package locks_test

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// Each type has a method count that takes its lock.
const (
	embeds            = "type T struct { sync.Mutex; n int }\nfunc (s *T) count() { s.Lock(); defer s.Unlock(); s.n++ }\n"
	embedsDeep        = "type base struct{ sync.Mutex }\ntype T struct { base }\nfunc (s *T) count() { s.Lock(); defer s.Unlock() }\n"
	embedsPointerDeep = "type base struct{ sync.Mutex }\ntype T struct { *base }\nfunc (s *T) count() { s.Lock(); defer s.Unlock() }\n"
	embedsPointer     = "type T struct { *sync.Mutex }\nfunc (s *T) count() { s.Lock(); defer s.Unlock() }\n"
	embedsRW          = "type T struct { sync.RWMutex; n int }\nfunc (s *T) count() { s.Lock(); defer s.Unlock(); s.n++ }\n"
	hasPointer        = "type T struct { mu *sync.Mutex; n int }\nfunc (s *T) count() { s.mu.Lock(); defer s.mu.Unlock(); s.n++ }\n"
	hasMutex          = "type T struct { mu sync.Mutex; n int }\nfunc (s *T) count() { s.mu.Lock(); defer s.mu.Unlock(); s.n++ }\n"
)

// TestFreedLock checks code between two locks that changes which mutex is locked: a release through an interface such as sync.Locker, or a new
// mutex. The same code for a different object, and code that only some runs execute, do not prevent the deadlock.
func TestFreedLock(t *testing.T) {
	cases := []struct {
		name, object, body, helper string
		found                      bool
	}{
		{"sync.Locker releases the embedded mutex", embeds, "s.Lock(); sync.Locker(s).Unlock(); s.count()", "", false},
		{"the same function locks again", embeds, "s.Lock(); sync.Locker(s).Unlock(); s.Lock(); s.Unlock()", "", false},
		{"a helper releases the sync.Locker", embeds, "s.Lock(); free(s); s.count()", "func free(l sync.Locker) { l.Unlock() }\n", false},
		{"the mutex is in an embedded struct", embedsDeep, "s.Lock(); free(s); s.count()", "func free(l sync.Locker) { l.Unlock() }\n", false},
		{"the embedded struct is the sync.Locker", embedsDeep, "s.Lock(); sync.Locker(&s.base).Unlock(); s.count()", "", false},
		{"the embedded struct is behind a pointer", embedsPointerDeep, "s.Lock(); sync.Locker(s).Unlock(); s.count()", "", false},
		{"the embedded mutex is behind a pointer", embedsPointer, "s.Lock(); sync.Locker(s).Unlock(); s.count()", "", false},
		{"the mutex is an RWMutex", embedsRW, "s.Lock(); sync.Locker(s).Unlock(); s.count()", "", false},
		{"the mutex is a field", hasMutex, "s.mu.Lock(); free(&s.mu); s.count()", "func free(l sync.Locker) { l.Unlock() }\n", false},
		{"a method value releases the sync.Locker", embeds, "s.Lock(); u := sync.Locker(s).Unlock; u(); s.count()", "", false},
		{"the interface has more methods", embeds, "s.Lock(); var i iface = s; i.Unlock(); i.count()", "type iface interface { Lock(); Unlock(); count() }\n", false},
		{"only the branch that locks again releases", embeds, "s.Lock(); l := sync.Locker(s); if c { l.Unlock(); s.count(); return }; l.Unlock()", "", false},
		{"the other branch returns", embeds, "s.Lock(); if c { sync.Locker(s).Unlock() }; if !c { s.Unlock(); return }; s.count()", "", false},
		{"each iteration releases", embeds, "for i := range 3 { s.Lock(); sync.Locker(s).Unlock(); println(i) }", "", false},
		{"the lock is free for two calls", embeds, "s.Lock(); sync.Locker(s).Unlock(); s.count(); s.count()", "", false},
		{"no release", embeds, "s.Lock(); s.count()", "", true},
		{"sync.Locker of a different object", embeds, "s.Lock(); sync.Locker(o).Unlock(); s.count()", "", true},
		{"sync.Locker of a different object, the same function locks", embeds, "s.Lock(); sync.Locker(o).Unlock(); s.Lock()", "", true},
		{"a helper releases a different object", embeds, "s.Lock(); free(o); s.count()", "func free(l sync.Locker) { l.Unlock() }\n", true},
		{"a read lock, and sync.Locker of a different object", embedsRW, "s.RLock(); sync.Locker(o).Unlock(); s.count()", "", true},
		{"only one branch releases", embeds, "s.Lock(); if c { sync.Locker(s).Unlock() }; s.count()", "", true},
		{"the branch that releases returns", embeds, "s.Lock(); if c { sync.Locker(s).Unlock(); return }; s.count()", "", true},
		{"sync.Locker locks again", embeds, "s.Lock(); l := sync.Locker(s); l.Unlock(); l.Lock(); s.count()", "", true},
		{"a helper releases and locks again", embeds, "s.Lock(); pause(s); s.count()", "func pause(l sync.Locker) { l.Unlock(); l.Lock() }\n", true},
		{"the release is deferred", embeds, "s.Lock(); defer sync.Locker(s).Unlock(); s.count()", "", true},
		{"each iteration releases a different object", embeds, "for i := range 3 { s.Lock(); sync.Locker(o).Unlock(); println(i) }", "", true},
		{"a new pointer", hasPointer, "s.mu.Lock(); s.mu = new(sync.Mutex); s.count()", "", false},
		{"a helper stores a new pointer", hasPointer, "s.mu.Lock(); renew(&s.mu); s.count()", "func renew(p **sync.Mutex) { *p = new(sync.Mutex) }\n", false},
		{"a helper stores a new pointer, the same function locks", hasPointer, "s.mu.Lock(); renew(&s.mu); s.mu.Lock()", "func renew(p **sync.Mutex) { *p = new(sync.Mutex) }\n", false},
		{"a new owner with a new pointer", hasPointer, "s.mu.Lock(); *s = T{mu: new(sync.Mutex)}; s.count()", "", false},
		{"a copy of the owner with a new pointer", hasPointer, "s.mu.Lock(); t := *s; t.mu = new(sync.Mutex); *s = t; s.count()", "", false},
		{"a new mutex behind the pointer", hasPointer, "s.mu.Lock(); *s.mu = sync.Mutex{}; s.count()", "", false},
		{"a new mutex behind a copy of the pointer", hasPointer, "s.mu.Lock(); m := s.mu; *m = sync.Mutex{}; s.count()", "", false},
		{"a new mutex in the field", hasMutex, "s.mu.Lock(); s.mu = sync.Mutex{}; s.count()", "", false},
		{"a new mutex in the field, the same function locks", hasMutex, "s.mu.Lock(); s.mu = sync.Mutex{}; s.mu.Lock()", "", false},
		{"a helper stores a new mutex", hasMutex, "s.mu.Lock(); wipe(&s.mu); s.count()", "func wipe(m *sync.Mutex) { *m = sync.Mutex{} }\n", false},
		{"a function literal stores a new mutex", hasMutex, "s.mu.Lock(); func() { s.mu = sync.Mutex{} }(); s.count()", "", false},
		{"a new owner", hasMutex, "s.mu.Lock(); *s = T{}; s.count()", "", false},
		{"only the branch that locks again stores a new mutex", hasMutex, "s.mu.Lock(); if c { s.mu = sync.Mutex{}; s.count(); return }; s.mu.Unlock()", "", false},
		{"each iteration stores a new mutex", hasMutex, "for i := range 3 { s.mu.Lock(); s.mu = sync.Mutex{}; println(i) }", "", false},
		{"the function that locks stores a new mutex first", hasMutex, "s.mu.Lock(); reset(s)", "func reset(s *T) { s.mu = sync.Mutex{}; s.mu.Lock(); s.n = 0; s.mu.Unlock() }\n", false},
		{"the function between them stores a new mutex", hasMutex, "s.mu.Lock(); outer(s)", "func outer(s *T) { s.mu = sync.Mutex{}; inner(s) }\nfunc inner(s *T) { s.count() }\n", false},
		{"the deferred call locks the new mutex", hasMutex, "s.mu.Lock(); s.mu = sync.Mutex{}; defer s.mu.Lock()", "", false},
		{"a new mutex behind the pointer of a different object", hasPointer, "s.mu.Lock(); *o.mu = sync.Mutex{}; s.count()", "", true},
		{"a new mutex in a different object", hasMutex, "s.mu.Lock(); o.mu = sync.Mutex{}; s.count()", "", true},
		{"a helper stores a new mutex in a different object", hasMutex, "s.mu.Lock(); wipe(&o.mu); s.count()", "func wipe(m *sync.Mutex) { *m = sync.Mutex{} }\n", true},
		{"a different owner gets a new pointer", hasPointer, "s.mu.Lock(); *o = T{mu: new(sync.Mutex)}; s.count()", "", true},
		{"only one branch stores a new mutex", hasMutex, "s.mu.Lock(); if c { s.mu = sync.Mutex{} }; s.count()", "", true},
		{"a helper possibly stores a new mutex", hasMutex, "s.mu.Lock(); maybeWipe(&s.mu, c); s.count()", "func maybeWipe(m *sync.Mutex, c bool) { if c { *m = sync.Mutex{} } }\n", true},
		{"the branch with the new mutex returns", hasMutex, "s.mu.Lock(); if c { s.mu = sync.Mutex{}; return }; s.count()", "", true},
		{"the new mutex comes before the lock", hasMutex, "s.mu = sync.Mutex{}; s.mu.Lock(); s.count()", "", true},
		{"the new mutex comes too late", hasMutex, "s.mu.Lock(); s.count(); s.mu = sync.Mutex{}", "", true},
		{"the function also locks the new mutex", hasMutex, "s.mu.Lock(); s.mu = sync.Mutex{}; s.mu.Lock(); s.count()", "", true},
		{"each iteration stores a new mutex in a different object", hasMutex, "for i := range 3 { s.mu.Lock(); o.mu = sync.Mutex{}; println(i) }", "", true},
		{"a new owner with the same pointer", hasPointer, "s.mu.Lock(); *s = T{mu: s.mu, n: 1}; s.count()", "", true},
		{"a changed copy of the owner with the same pointer", hasPointer, "s.mu.Lock(); t := *s; t.n = 1; *s = t; s.count()", "", true},
		{"the old mutex comes back", hasMutex, "s.mu.Lock(); t := s.mu; s.mu = sync.Mutex{}; s.mu = t; s.count()", "", true},
		{"the deferred call locks, a different object has the new mutex", hasMutex, "s.mu.Lock(); o.mu = sync.Mutex{}; defer s.mu.Lock()", "", true},
	}
	files := map[string]string{"go.mod": "module example.com/demo\n\ngo 1.25\n"}
	for i, tc := range cases {
		files[fmt.Sprintf("p%d/p.go", i)] = "package p\n\nimport \"sync\"\n\n" + tc.object + tc.helper + "func Run(s, o *T, c bool) { " + tc.body + " }\n"
	}
	dir := clitest.WriteModule(t, files)
	rep := clitest.JSONReportIn(t, dir, "--enable="+report.RuleSelfDeadlock, "./...")
	if len(rep.Missing) > 0 {
		t.Fatalf("some packages have no analysis: %v", rep.Missing)
	}
	found := make(map[string]int)
	for _, f := range rep.Findings {
		found[filepath.Base(filepath.Dir(f.File))]++
	}
	for i, tc := range cases {
		want := 0
		if tc.found {
			want = 1
		}
		if got := found[fmt.Sprintf("p%d", i)]; got != want {
			t.Errorf("%s: %d findings, want %d:\n%s", tc.name, got, want, tc.body)
		}
	}
}
