package locks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/locks"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestRepeatedLock checks a lock that an iteration of a loop still holds when it ends.
func TestRepeatedLock(t *testing.T) {
	dir := analyzertest.WriteFiles(t, map[string]string{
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

func (s *S) BadOuterDefer(ks []int) {
	defer s.mu.Unlock()
	for _, k := range ks {
		s.mu.Lock() // want "the iteration that ends at p.go:67 does not release the lock"
		if k == 0 {
			continue
		}
		s.n += k
		s.mu.Unlock()
	}
}

// The constant is not a condition of the loop.
func (s *S) BadUnrelated(ks []int) {
	first := true
	for _, k := range ks {
		s.mu.Lock() // want "runs only when the function returns"
		defer s.mu.Unlock()
		if first {
			s.n += k
		}
		first = false
	}
}

// The closure only reads the limit.
func (s *S) BadCaptured(n int) {
	for i := 0; i < n; i++ {
		s.mu.Lock() // want "runs only when the function returns"
		defer s.mu.Unlock()
		func() { s.n += n }()
	}
}

func (s *S) GoodOneIteration() {
	for i := 0; i < 1; i++ {
		s.mu.Lock()
		defer s.mu.Unlock()
	}
}

func (s *S) goodOneArgument(n int) {
	for i := 0; i < n; i++ {
		s.mu.Lock()
		defer s.mu.Unlock()
	}
}

func (s *S) badTwoArguments(n int) {
	for i := 0; i < n; i++ {
		s.mu.Lock() // want "runs only when the function returns"
		defer s.mu.Unlock()
	}
}

func (s *S) Arguments() {
	s.goodOneArgument(1)
	s.goodOneArgument(1)
	s.badTwoArguments(1)
	s.badTwoArguments(2)
}

func (s *S) GoodOneRange() {
	for range 1 {
		s.mu.Lock()
		defer s.mu.Unlock()
	}
}

func (s *S) GoodOneElement() {
	for _, k := range []int{1} {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.n += k
	}
}

func (s *S) GoodClosureFlag() {
	done := false
	for !done {
		s.mu.Lock()
		defer s.mu.Unlock()
		func() { done = true }()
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
	analyzertest.Run(t, dir, locks.NewAnalyzer(locks.Config{Rules: map[string]bool{report.RuleSelfDeadlock: true}}), "p")
}

// TestValueReceiver checks the locks that a function reaches through a copy of a struct, and
// through a pointer that a constructor sets.
func TestValueReceiver(t *testing.T) {
	dir := analyzertest.WriteFiles(t, map[string]string{
		"p/p.go": `package p

import "sync"

type shared struct {
	mu sync.Mutex
	n  int
}

type handler struct {
	name string
	s    *shared
}

func newHandler(s *shared) handler { return handler{name: "a", s: s} }

func (h handler) add() {
	h.s.mu.Lock()
	defer h.s.mu.Unlock()
	h.s.n++
}

func (h handler) BadCall() {
	h.s.mu.Lock()
	defer h.s.mu.Unlock()
	h.add() // want "add acquires handler.s.mu unconditionally"
}

func (h handler) BadClosure() {
	h.s.mu.Lock()
	defer h.s.mu.Unlock()
	func() {
		h.add() // want "add acquires handler.s.mu unconditionally"
	}()
}

type holder struct{ h handler }

func (o *holder) BadField() {
	o.h.s.mu.Lock()
	defer o.h.s.mu.Unlock()
	o.h.add() // want "add acquires holder.h.s.mu unconditionally"
}

func (h handler) GoodOrder() {
	h.s.mu.Lock()
	h.s.n = 0
	h.s.mu.Unlock()
	h.add()
}

// The variable can have a different value.
func GoodOther(h handler, other handler) {
	h.s.mu.Lock()
	defer h.s.mu.Unlock()
	h = other
	h.add()
}

func change(h *handler) {}

func GoodEscape(h handler) {
	h.s.mu.Lock()
	defer h.s.mu.Unlock()
	change(&h)
	h.add()
}

type list struct {
	mu   sync.Mutex
	next *list
}

func (l *list) GoodReassigned() {
	l.next.mu.Lock()
	l.next = l.next.next
	l.next.mu.Lock()
}
`})
	analyzertest.Run(t, dir, locks.NewAnalyzer(locks.Config{Rules: map[string]bool{report.RuleSelfDeadlock: true}}), "p")
}

// TestReleaseInLiteral checks that a call of a literal, or of a function value, counts as a release of the lock.
func TestReleaseInLiteral(t *testing.T) {
	dir := analyzertest.WriteFiles(t, map[string]string{
		"p/p.go": `package p

import "sync"

type S struct {
	mu sync.RWMutex
	n  int
}

func (s *S) GoodRepeat(xs []int) {
	s.mu.Lock()
	f := func() { s.mu.Unlock() }
	for _, x := range xs {
		f()
		s.n += x
		s.mu.Lock()
	}
	f()
}

func (s *S) GoodUnlockTwice(c bool) {
	s.mu.Lock()
	f := func() { s.mu.Unlock() }
	if c {
		f()
		s.mu.Lock()
	}
	s.n++
	s.mu.Unlock()
	s.mu.Lock()
	f()
}

func (s *S) GoodAfterUnlock() {
	s.mu.Lock()
	relock := func() { s.mu.Unlock(); s.mu.Lock() }
	s.mu.Unlock()
	s.mu.Lock()
	relock()
	s.mu.Unlock()
}

func (s *S) GoodReturn(c bool) int {
	s.mu.Lock()
	f := func() { s.mu.Unlock() }
	if c {
		f()
		return 0
	}
	s.n++
	s.mu.Unlock()
	return s.n
}

func (s *S) GoodModes(c bool) {
	s.mu.Lock()
	f := func() { s.mu.Unlock() }
	f()
	s.mu.RLock()
	defer s.mu.RUnlock()
	if c {
		println(s.n)
	}
}

func (s *S) GoodDefer(c bool) {
	s.mu.Lock()
	f := func() { s.mu.Unlock() }
	defer f()
	if c {
		s.mu.Unlock()
		s.mu.Lock()
	}
	s.n++
}

func (s *S) BadRepeat(xs []int) {
	f := func() { s.mu.Unlock() }
	for _, x := range xs {
		s.mu.Lock() // want "the next iteration acquires it again"
		if x == 0 {
			continue
		}
		s.n += x
		f()
	}
}

func (s *S) BadDefer(xs []int) {
	for _, x := range xs {
		s.mu.Lock() // want "the next iteration acquires it again"
		defer func() { s.mu.Unlock() }()
		s.n += x
	}
}
`,
		"q/q.go": `package q

import "sync"

type S struct {
	mu sync.RWMutex
	n  int
}

func (s *S) lock() func() {
	s.mu.Lock()
	return s.unlock
}

func (s *S) unlock() { s.mu.Unlock() }

var shared S

func GoodRepeat(xs []int) {
	unlock := shared.lock()
	for _, x := range xs {
		unlock()
		shared.n += x
		shared.mu.Lock()
	}
	unlock()
}

func GoodReturn(c bool) int {
	unlock := shared.lock()
	if c {
		unlock()
		return 0
	}
	unlock()
	shared.mu.Lock()
	shared.n++
	shared.mu.Unlock()
	return 1
}

func GoodMode(c bool) {
	unlock := shared.lock()
	unlock()
	shared.mu.RLock()
	if c {
		println(shared.n)
	}
	shared.mu.RUnlock()
}

func GoodTwice() {
	shared.mu.Lock()
	shared.mu.Unlock()
	unlock := shared.lock()
	shared.n++
	unlock()
	shared.mu.Lock()
	shared.mu.Unlock()
}

func GoodLater(c bool) int {
	shared.mu.Lock()
	unlock := shared.unlock
	if c {
		unlock()
		return 0
	}
	shared.n++
	shared.mu.Unlock()
	return shared.n
}

func GoodRelock() {
	shared.mu.Lock()
	unlock := shared.unlock
	unlock()
	unlock = shared.lock()
	shared.mu.Unlock()
}
`,
	})
	rules := map[string]bool{
		report.RuleSelfDeadlock: true, report.RuleDoubleUnlock: true, report.RuleMissingUnlock: true, report.RuleMismatchedUnlock: true,
	}
	analyzertest.Run(t, dir, locks.NewAnalyzer(locks.Config{Rules: rules}), "p", "q")
}
