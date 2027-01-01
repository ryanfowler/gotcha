package locks_test

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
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
	embedded          = "type T struct { sync.Mutex; n int }\nfunc (s *T) count() { s.Mutex.Lock(); defer s.Mutex.Unlock(); s.n++ }\n"
	nestedPointer     = "type in struct { mu *sync.Mutex }\ntype T struct { in in; n int }\nfunc (s *T) count() { s.in.mu.Lock(); defer s.in.mu.Unlock(); s.n++ }\n"
	twoMutexes        = "type T struct { sync.Mutex; other sync.Mutex; n int }\nfunc (s *T) count() { s.Mutex.Lock(); defer s.Mutex.Unlock(); s.n++ }\n"
	ownUnlockDeep     = "type base struct{ sync.Mutex }\nfunc (b *base) Unlock() {}\ntype T struct { base; n int }\nfunc (s *T) count() { s.Mutex.Lock(); defer s.Mutex.Unlock(); s.n++ }\n"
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
		{"the type has its own Unlock without effect", embedded, "s.Mutex.Lock(); sync.Locker(s).Unlock(); s.count()", "func (s *T) Unlock() {}\n", true},
		{"a helper calls the own Unlock without effect", embedded, "s.Mutex.Lock(); free(s); s.count()", "func (s *T) Unlock() {}\nfunc free(l sync.Locker) { l.Unlock() }\n", true},
		{"the embedded struct has its own Unlock without effect", ownUnlockDeep, "s.Lock(); sync.Locker(s).Unlock(); s.count()", "", true},
		{"the own Unlock releases a different mutex", twoMutexes, "s.Mutex.Lock(); sync.Locker(s).Unlock(); s.count()", "func (s *T) Unlock() { s.other.Unlock() }\n", true},
		{"a helper calls the own Unlock for a different mutex", twoMutexes, "s.Mutex.Lock(); free(s); s.count()", "func (s *T) Unlock() { s.other.Unlock() }\nfunc free(l sync.Locker) { l.Unlock() }\n", true},
		{"the own Unlock releases the mutex", embedded, "s.Mutex.Lock(); sync.Locker(s).Unlock(); s.count()", "func (s *T) Unlock() { s.Mutex.Unlock() }\n", false},
		{"the own Unlock also counts", embedded, "s.Mutex.Lock(); sync.Locker(s).Unlock(); s.count()", "func (s *T) Unlock() { s.n++; s.Mutex.Unlock() }\n", false},
		{"a helper stores the old pointer again", hasPointer, "s.mu.Lock(); old := s.mu; *s = T{mu: new(sync.Mutex)}; put(&s.mu, old); s.count()", "func put(p **sync.Mutex, m *sync.Mutex) { *p = m }\n", true},
		{"the old mutex comes back after a helper", hasMutex, "s.mu.Lock(); old := s.mu; reset(&s.mu); s.mu = old; s.count()", "func reset(m *sync.Mutex) { *m = sync.Mutex{} }\n", true},
		{"a deferred function literal stores the old mutex again", hasMutex, "s.mu.Lock(); tmp(s); s.count()", "func tmp(s *T) { old := s.mu; defer func() { s.mu = old }(); s.mu = sync.Mutex{} }\n", true},
		{"the helper stores a new pointer", hasPointer, "s.mu.Lock(); put(&s.mu, new(sync.Mutex)); s.count()", "func put(p **sync.Mutex, m *sync.Mutex) { *p = m }\n", false},
		{"the helper stores the same pointer", hasPointer, "s.mu.Lock(); put(&s.mu, s.mu); s.count()", "func put(p **sync.Mutex, m *sync.Mutex) { *p = m }\n", true},
		{"only one branch gives the copy a new pointer", hasPointer, "s.mu.Lock(); t := *s; if c { t.mu = new(sync.Mutex) }; *s = t; s.count()", "", true},
		{"the copy always gets a new pointer", hasPointer, "s.mu.Lock(); t := *s; t.mu = new(sync.Mutex); *s = t; s.count()", "", false},
		{"the complete copy replaces the new pointer", hasPointer, "s.mu.Lock(); var t T; t.mu = new(sync.Mutex); t = *s; *s = t; s.count()", "", true},
		{"only one branch gives the nested field a new pointer", nestedPointer, "s.in.mu.Lock(); t := *s; if c { t.in.mu = new(sync.Mutex) }; *s = t; s.count()", "", true},
		{"only one branch replaces the nested struct", nestedPointer, "s.in.mu.Lock(); t := *s; if c { t.in = in{mu: new(sync.Mutex)} }; *s = t; s.count()", "", true},
		{"the nested field always gets a new pointer", nestedPointer, "s.in.mu.Lock(); t := *s; t.in.mu = new(sync.Mutex); *s = t; s.count()", "", false},
		{"only one branch gives the copy a new mutex", hasMutex, "s.mu.Lock(); t := *s; if c { t.mu = sync.Mutex{} }; *s = t; s.count()", "", true},
		{"the helper waits for the lock before its deferred release", embedded, "s.Lock(); helper(s); s.count()", "func helper(l sync.Locker) { defer l.Unlock(); l.Lock(); l.Unlock() }\n", true},
		{"the helper releases, and a deferred call locks again", embedded, "s.Lock(); helper(s); s.count()", "func helper(l sync.Locker) { l.Unlock(); defer l.Lock() }\n", true},
		{"the last deferred call releases, and the first one locks again", embedded, "s.Lock(); helper(s); s.count()", "func helper(l sync.Locker) { defer l.Lock(); defer l.Unlock() }\n", true},
		{"a deferred call of the helper releases", embedded, "s.Lock(); helper(s); s.count()", "func helper(l sync.Locker) { defer l.Unlock(); println() }\n", false},
		{"the helper locks again, and a deferred call releases", embedded, "s.Lock(); helper(s); s.count()", "func helper(l sync.Locker) { l.Unlock(); l.Lock(); defer l.Unlock() }\n", false},
		{"the helper defers the release only in some runs", embedded, "s.Lock(); helper(s, c); s.count()", "func helper(l sync.Locker, c bool) { if c { defer l.Unlock() }; println() }\n", true},
		{"two parameters are the same lock, the second one locks again", embedded, "s.Lock(); f(s, s); s.count()", "func f(a, b sync.Locker) { a.Unlock(); b.Lock() }\n", true},
		{"two parameters are the same lock, the first one locks again", embedded, "s.Lock(); f(s, s); s.count()", "func f(a, b sync.Locker) { b.Unlock(); a.Lock() }\n", true},
		{"two parameters of two helpers are the same lock", embedded, "s.Lock(); f(s, s); s.count()", "func f(a, b sync.Locker) { g(a, b) }\nfunc g(a, b sync.Locker) { a.Unlock(); b.Lock() }\n", true},
		{"two parameters are different locks", embedded, "s.Lock(); f(s, o); s.count()", "func f(a, b sync.Locker) { a.Unlock(); b.Lock() }\n", false},
		{"two parameters are the same lock, and it is free at the end", embedded, "s.Lock(); f(s, s); s.count()", "func f(a, b sync.Locker) { a.Unlock(); b.Lock(); a.Unlock() }\n", false},
		{"a copy of the locked mutex comes back after the release", embedded, "s.Lock(); t := *s; sync.Locker(s).Unlock(); *s = t; s.count()", "", true},
		{"a copy of the free mutex", embedded, "s.Lock(); sync.Locker(s).Unlock(); t := *s; t.n = 1; *s = t; s.count()", "", false},
		{"a copy from before the lock", embedded, "t := *s; s.Lock(); *s = t; s.count()", "", false},
		{"the helper releases, and then waits for its own second lock", embedded, "s.Lock(); helper(s); s.count()", "func helper(l sync.Locker) { l.Unlock(); l.Lock(); l.Lock(); l.Unlock() }\n", true},
		{"the helper releases, and then waits in the second iteration", embedded, "s.Lock(); helper(s); s.count()", "func helper(l sync.Locker) { l.Unlock(); for range 2 { l.Lock() }; l.Unlock() }\n", true},
		{"the helper locks again two times, and releases each time", embedded, "s.Lock(); helper(s); s.count()", "func helper(l sync.Locker) { l.Unlock(); l.Lock(); l.Unlock(); l.Lock(); l.Unlock() }\n", false},
		{"the helper locks and releases in each iteration", embedded, "s.Lock(); helper(s); s.count()", "func helper(l sync.Locker) { l.Unlock(); for range 2 { l.Lock(); l.Unlock() } }\n", false},
		{"the deferred lock of the helper waits", embedded, "s.Lock(); helper(s); s.count()", "func helper(l sync.Locker) { defer l.Unlock(); defer l.Lock() }\n", true},
		{"the deferred lock comes after a release", embedded, "s.Lock(); helper(s); s.count()", "func helper(l sync.Locker) { defer l.Unlock(); defer l.Lock(); l.Unlock() }\n", false},
		{"the deferred lock comes after a deferred release", embedded, "s.Lock(); helper(s); s.count()", "func helper(l sync.Locker) { defer l.Unlock(); defer l.Lock(); defer l.Unlock() }\n", false},
		{"a function literal stores the complete owner after the new pointer", hasPointer, "s.mu.Lock(); var t T; t.mu = new(sync.Mutex); func() { t = *s }(); *s = t; s.count()", "", true},
		{"a function literal changes a different field after the new pointer", hasPointer, "s.mu.Lock(); var t T; t.mu = new(sync.Mutex); func() { t.n = 1 }(); *s = t; s.count()", "", false},
		{"a helper gets the address of the copy after the new pointer", hasPointer, "s.mu.Lock(); var t T; t.mu = new(sync.Mutex); fill(&t, s); *s = t; s.count()", "func fill(t, s *T) { *t = *s }\n", true},
		{"the last of many helpers locks again", embedded, "s.Lock(); sync.Locker(s).Unlock(); h0(s); s.count()", "func h0(l sync.Locker) { h1(l) }\nfunc h1(l sync.Locker) { h2(l) }\nfunc h2(l sync.Locker) { h3(l) }\nfunc h3(l sync.Locker) { h4(l) }\nfunc h4(l sync.Locker) { h5(l) }\nfunc h5(l sync.Locker) { h6(l) }\nfunc h6(l sync.Locker) { h7(l) }\nfunc h7(l sync.Locker) { l.Lock() }\n", true},
		{"the last of many helpers with the owner locks again", embedded, "s.Lock(); sync.Locker(s).Unlock(); h0(s); s.count()", "func h0(s *T) { h1(s) }\nfunc h1(s *T) { h2(s) }\nfunc h2(s *T) { h3(s) }\nfunc h3(s *T) { h4(s) }\nfunc h4(s *T) { h5(s) }\nfunc h5(s *T) { h6(s) }\nfunc h6(s *T) { h7(s) }\nfunc h7(s *T) { h8(s) }\nfunc h8(l sync.Locker) { l.Lock() }\n", true},
		{"a helper releases, and the last of many helpers locks again", embedded, "s.Lock(); helper(s); s.count()", "func helper(s *T) { sync.Locker(s).Unlock(); h0(s) }\nfunc h0(s *T) { h1(s) }\nfunc h1(s *T) { h2(s) }\nfunc h2(s *T) { h3(s) }\nfunc h3(s *T) { h4(s) }\nfunc h4(s *T) { h5(s) }\nfunc h5(s *T) { h6(s) }\nfunc h6(s *T) { h7(s) }\nfunc h7(s *T) { h8(s) }\nfunc h8(l sync.Locker) { l.Lock() }\n", true},
		{"the last of many helpers locks and releases", embedded, "s.Lock(); sync.Locker(s).Unlock(); h0(s); s.count()", "func h0(l sync.Locker) { h1(l) }\nfunc h1(l sync.Locker) { h2(l) }\nfunc h2(l sync.Locker) { h3(l) }\nfunc h3(l sync.Locker) { h4(l) }\nfunc h4(l sync.Locker) { h5(l) }\nfunc h5(l sync.Locker) { h6(l) }\nfunc h6(l sync.Locker) { h7(l) }\nfunc h7(l sync.Locker) { l.Lock(); l.Unlock() }\n", false},
		{"the last of many helpers releases", embedded, "s.Lock(); h0(s); s.count()", "func h0(l sync.Locker) { h1(l) }\nfunc h1(l sync.Locker) { h2(l) }\nfunc h2(l sync.Locker) { h3(l) }\nfunc h3(l sync.Locker) { h4(l) }\nfunc h4(l sync.Locker) { h5(l) }\nfunc h5(l sync.Locker) { h6(l) }\nfunc h6(l sync.Locker) { h7(l) }\nfunc h7(l sync.Locker) { l.Unlock() }\n", false},
		{"two parameters in a different order", embedded, "s.Lock(); f(s, s, 1); s.count()", "func f(a, b sync.Locker, n int) { if n > 0 { f(b, a, n-1); return }; a.Unlock(); b.Lock() }\n", true},
		{"a helper possibly locks again after the release", embedded, "s.Lock(); sync.Locker(s).Unlock(); maybeLock(s, c); s.count()", "func maybeLock(s *T, c bool) { if c { s.Lock() } }\n", true},
		{"a helper possibly locks the sync.Locker again after the release", embedded, "s.Lock(); sync.Locker(s).Unlock(); maybeLock(s, c); s.count()", "func maybeLock(l sync.Locker, c bool) { if c { l.Lock() } }\n", true},
		{"a helper possibly locks a different object after the release", embedded, "s.Lock(); sync.Locker(s).Unlock(); maybeLock(o, c); s.count()", "func maybeLock(s *T, c bool) { if c { s.Lock() } }\n", false},
		{"a helper possibly locks again after the new mutex", hasMutex, "s.mu.Lock(); s.mu = sync.Mutex{}; maybeLock(s, c); s.count()", "func maybeLock(s *T, c bool) { if c { s.mu.Lock() } }\n", true},
		{"a helper releases, and possibly locks again", embedded, "s.Lock(); helper(s, c); s.count()", "func helper(l sync.Locker, c bool) { l.Unlock(); if c { l.Lock() } }\n", true},
		{"a helper of the helper possibly locks again", embedded, "s.Lock(); helper(s, c); s.count()", "func helper(s *T, c bool) { sync.Locker(s).Unlock(); maybeLock(s, c) }\nfunc maybeLock(s *T, c bool) { if c { s.Lock() } }\n", true},
		{"a helper possibly locks, and always releases", embedded, "s.Lock(); sync.Locker(s).Unlock(); helper(s, c); s.count()", "func helper(s *T, c bool) { if c { s.Lock(); s.Unlock() } }\n", false},
		{"a helper possibly stores a new mutex after the release", hasMutex, "s.mu.Lock(); sync.Locker(&s.mu).Unlock(); maybeWipe(&s.mu, c); s.count()", "func maybeWipe(m *sync.Mutex, c bool) { if c { *m = sync.Mutex{} } }\n", false},
		{"a copy of the lock that a helper possibly took", embedded, "s.Lock(); sync.Locker(s).Unlock(); maybeLock(s, c); t := *s; *s = t; s.count()", "func maybeLock(s *T, c bool) { if c { s.Lock() } }\n", true},
		{"a copy of the lock that only a different object possibly took", embedded, "s.Lock(); sync.Locker(s).Unlock(); maybeLock(o, c); t := *s; *s = t; s.count()", "func maybeLock(s *T, c bool) { if c { s.Lock() } }\n", false},
		{"TryLock after the release", embedded, "s.Lock(); sync.Locker(s).Unlock(); s.TryLock(); s.count()", "", true},
		{"TryLock of a different object after the release", embedded, "s.Lock(); sync.Locker(s).Unlock(); o.TryLock(); s.count()", "", false},
		{"TryLock in a helper after the release", embedded, "s.Lock(); sync.Locker(s).Unlock(); try(s); s.count()", "func try(s *T) { s.TryLock() }\n", true},
		{"a helper releases and calls TryLock", embedded, "s.Lock(); helper(s); s.count()", "func helper(s *T) { sync.Locker(s).Unlock(); s.TryLock() }\n", true},
		{"only a successful TryLock releases", embedded, "s.Lock(); sync.Locker(s).Unlock(); if s.TryLock() { s.n++; s.Unlock() }; s.count()", "", false},
		{"a successful TryLock does not release", embedded, "s.Lock(); sync.Locker(s).Unlock(); if s.TryLock() { s.n++ }; s.count()", "", true},
		{"a failed TryLock returns", embedded, "s.Lock(); sync.Locker(s).Unlock(); if !s.TryLock() { return }; s.Unlock(); s.count()", "", false},
		{"a helper releases after a successful TryLock", embedded, "s.Lock(); sync.Locker(s).Unlock(); helper(s); s.count()", "func helper(s *T) { if s.TryLock() { s.n++; s.Unlock() } }\n", false},
		{"a loop waits for TryLock", embedded, "s.Lock(); sync.Locker(s).Unlock(); for !s.TryLock() { println() }; s.count()", "", true},
		{"a helper defers the lock in a loop", embedded, "s.Lock(); helper(s); s.count()", "func helper(l sync.Locker) { l.Unlock(); for range 2 { defer l.Lock() } }\n", true},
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
		if i, err := strconv.Atoi(filepath.Base(filepath.Dir(f.File))[1:]); err == nil && strings.Contains(cases[i].name, "waits") && f.Confidence == report.ConfidenceProven {
			t.Errorf("%s: the call after the helper never runs, but the finding is proven", cases[i].name)
		}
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
