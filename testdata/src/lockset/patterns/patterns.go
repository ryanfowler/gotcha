// Package patterns holds lock idioms that need more than a must-held
// set: conditional locks, released entry locks, unlock functions,
// private parameters, and unknown callers.
package patterns

import (
	"errors"
	"sync"
)

type Store struct {
	mu    sync.Mutex
	n     int
	items []int
	saved func()
}

// ---- A helper that releases and reacquires the lock of its caller.

func (s *Store) waitLocked() { // want `summary waitLocked: requires\[p0.mu:X\]$`
	s.n++ // want `write Store.n held<p0.mu:X>$`
	s.mu.Unlock()
	s.n++ // want `write Store.n held<>$`
	s.mu.Lock()
	s.n++ // want `write Store.n held<p0.mu:X>$`
}

func (s *Store) Wait() {
	s.mu.Lock()
	s.waitLocked()
	s.n++ // want `write Store.n held<p0.mu:X>$`
	s.mu.Unlock()
}

// ---- A helper that locks on some paths and reports it.

func (s *Store) acquire(c bool) bool { // want `summary acquire: uncertain\[p0.mu\]$`
	if c {
		s.mu.Lock()
		return true
	}
	return false
}

func (s *Store) UseAcquire(c bool) { // want `summary UseAcquire: uncertain\[p0.mu\]$`
	if s.acquire(c) {
		s.n++ // want `write Store.n held<> maybe<p0.mu>$`
		s.mu.Unlock()
	}
}

// ---- A helper that returns the unlock function.

func (s *Store) locked() func() { // want `summary locked: acquires\[p0.mu:X\]$`
	s.mu.Lock()
	return s.mu.Unlock
}

func (s *Store) UseLocked() { // want `summary UseLocked: uncertain\[p0.mu\] releases-unknown$`
	unlock := s.locked()
	s.n++ // want `write Store.n held<p0.mu:X>$`
	unlock()
	s.n++ // want `write Store.n held<> maybe<p0.mu>$`
}

func (s *Store) DeferLocked() { // want `summary DeferLocked: uncertain\[p0.mu\] releases-unknown$`
	defer s.locked()()
	s.n++ // want `write Store.n held<p0.mu:X>$`
}

// ---- Privacy is per parameter.

func link(fresh, shared *Store) {
	fresh.n = 1  // want `write Store.n held<> private$`
	shared.n = 2 // want `write Store.n held<>$`
}

func NewLinked(shared *Store) *Store { // want `summary NewLinked: fresh$`
	s := &Store{}
	link(s, shared)
	return s
}

// ---- A private object stops being private inside the helper.

func (s *Store) start() {
	s.n = 1 // want `write Store.n held<> private$`
	go s.Wait()
	s.n = 2 // want `write Store.n held<>$`
}

func NewRunning() *Store { // want `summary NewRunning: fresh$`
	s := &Store{}
	s.start()
	return s
}

// ---- A constructor call is no evidence against a helper requirement.

func (s *Store) reset() { // want `summary reset: requires\[p0.mu:X\]$`
	s.n = 0 // want `write Store.n held<p0.mu:X>$`
}

func NewReset() *Store { // want `summary NewReset: fresh$`
	s := &Store{}
	s.reset()
	return s
}

func (s *Store) Reset1() { s.mu.Lock(); s.reset(); s.mu.Unlock() }
func (s *Store) Reset2() { s.mu.Lock(); s.reset(); s.mu.Unlock() }

// ---- A global object passed to a helper: the lock has two names.

var global Store

func bump(s *Store) { // want `summary bump: requires\[p0.mu:X global.mu:X\]$`
	s.n++ // want `write Store.n held<p0.mu:X global.mu:X>$`
}

func BumpGlobal() {
	global.mu.Lock()
	bump(&global)
	global.mu.Unlock()
}

// ---- Mutual recursion below a locked entry point.

func (s *Store) even(k int) { // want `summary even: requires\[p0.mu:X\]$`
	s.n++ // want `write Store.n held<p0.mu:X>$`
	if k > 0 {
		s.odd(k - 1)
	}
}

func (s *Store) odd(k int) { // want `summary odd: requires\[p0.mu:X\]$`
	s.n++ // want `write Store.n held<p0.mu:X>$`
	if k > 0 {
		s.even(k - 1)
	}
}

func (s *Store) Parity(k int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.even(k)
}

// ---- Method values.

func (s *Store) work() { // want `summary work: requires\[p0.mu:X\]$`
	s.n++ // want `write Store.n held<p0.mu:X>$`
}

func (s *Store) CallValue() {
	s.mu.Lock()
	f := s.work
	f()
	s.mu.Unlock()
}

func (s *Store) stored() {
	s.n++ // want `write Store.n held<> maybe<p0.mu> ambiguous$`
}

func (s *Store) KeepValue() {
	s.mu.Lock()
	s.stored()
	s.saved = s.stored // want `write Store.saved held<p0.mu:X>$`
	s.mu.Unlock()
}

// ---- Interface dispatch with unknown targets.

type runner interface{ run() }

func (s *Store) run() {
	s.n++ // want `write Store.n held<> maybe<p0.mu> ambiguous$`
}

func (s *Store) RunDirect() {
	s.mu.Lock()
	s.run()
	s.mu.Unlock()
}

func RunAny(r runner) {
	r.run()
}

// ---- Fresh results with an error, and from a generic function.

func Open(ok bool) (*Store, error) { // want `summary Open: fresh$`
	if !ok {
		return nil, errors.New("closed")
	}
	return &Store{}, nil
}

func UseOpen() *Store { // want `summary UseOpen: fresh$`
	s, err := Open(true)
	if err != nil {
		return nil
	}
	s.n = 1 // want `write Store.n held<> private$`
	return s
}

type Box[T any] struct {
	mu sync.Mutex
	v  T
}

func NewBox[T any](v T) *Box[T] { // want `summary NewBox: fresh$`
	return &Box[T]{v: v} // want `write Box.v held<> private$`
}

func UseBox() *Box[int] { // want `summary UseBox: fresh$`
	b := NewBox(1)
	b.v = 2 // want `write Box.v held<> private$`
	return b
}

// ---- A method named init is an ordinary method.

func (s *Store) init() { // want `summary init: requires\[p0.mu:X\]$`
	s.n = 1 // want `write Store.n held<p0.mu:X>$`
}

func (s *Store) Init() {
	s.mu.Lock()
	s.init()
	s.mu.Unlock()
}

// ---- Lock wrappers.

// The callback is also stored: the function is not a wrapper.
func (s *Store) withSaved(f func()) {
	s.mu.Lock()
	f()
	s.mu.Unlock()
	s.saved = f // want `write Store.saved held<>$`
}

func (s *Store) UseSaved() {
	s.withSaved(func() {
		s.n++ // want `write Store.n held<> ambiguous$`
	})
}

// The wrapper releases the lock of its caller before the callback.
func (s *Store) unlocked(f func()) { // want `summary unlocked: requires\[p0.mu:X\]$`
	s.mu.Unlock()
	f()
	s.mu.Lock()
}

func (s *Store) UseUnlocked() {
	s.mu.Lock()
	s.unlocked(func() {
		s.n++ // want `write Store.n held<> ambiguous$`
	})
	s.mu.Unlock()
}

// The wrapper holds a lock that the caller cannot name.
func pick() *Store { return nil }

func withPicked(f func()) {
	s := pick()
	s.mu.Lock()
	defer s.mu.Unlock()
	f()
}

func (s *Store) UsePicked() {
	withPicked(func() {
		s.n++ // want `write Store.n held<> ambiguous$`
	})
}

// ---- sync.OnceFunc runs the function later.

func (s *Store) Later() func() {
	s.mu.Lock()
	defer s.mu.Unlock()
	return sync.OnceFunc(func() {
		s.n++ // want `write Store.n held<> ambiguous once$`
	})
}

// ---- Swap and process: the object leaves the shared structure.

func (s *Store) Drain() int {
	s.mu.Lock()
	items := s.items // want `read Store.items held<p0.mu:X>$`
	s.items = nil    // want `write Store.items held<p0.mu:X>$`
	s.mu.Unlock()
	total := 0
	for _, v := range items {
		total += v
	}
	return total
}

type node struct {
	mu   sync.Mutex
	next *node
	val  int
}

type List struct {
	mu   sync.Mutex
	head *node
}

func (l *List) Flush() {
	l.mu.Lock()
	batch := l.head // want `read List.head held<p0.mu:X>$`
	l.head = nil    // want `write List.head held<p0.mu:X>$`
	l.mu.Unlock()
	for n := batch; n != nil; n = n.next { // want `read node.next held<> ambiguous$`
		n.val = 0 // want `write node.val held<> ambiguous$`
	}
}

// ---- A custom locker interface.

type locker interface {
	Lock()
	Unlock()
}

type Guarded struct {
	l locker
	n int
}

func (g *Guarded) Inc() {
	g.l.Lock()   // want `read Guarded.l held<>$`
	g.n++        // want `write Guarded.n held<p0.l:X>$`
	g.l.Unlock() // want `read Guarded.l held<p0.l:X>$`
	g.n++        // want `write Guarded.n held<>$`
}

// ---- A conditional lock that the same condition releases.

func (s *Store) Cond(c bool) { // want `summary Cond: uncertain\[p0.mu\]$`
	if c {
		s.mu.Lock()
	}
	s.n++ // want `write Store.n held<> maybe<p0.mu>$`
	if c {
		s.mu.Unlock()
	}
}

func (s *Store) AfterCond(c bool) { // want `summary AfterCond: uncertain\[p0.mu\]$`
	s.Cond(c)
	s.n++ // want `write Store.n held<> maybe<p0.mu>$`
}
