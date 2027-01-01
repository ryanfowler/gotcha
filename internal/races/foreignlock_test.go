package races_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/races"
	"github.com/ryanfowler/gotcha/internal/report"
)

const foreignGuard = `package guard

import (
	"errors"
	"sync"
	"sync/atomic"
)

var (
	on  bool
	all sync.Mutex
	Big = new(sync.Mutex)

	One, Two sync.Mutex

	other sync.Mutex
	rw    sync.RWMutex
	both  struct{ a, b sync.Mutex }

	first  = new(sync.Mutex)
	second = first
)

func Configure(v bool) { on = v }

func Enter(mu *sync.Mutex) { mu.Lock() }
func Leave(mu *sync.Mutex) { mu.Unlock() }

func Nothing(mu *sync.Mutex) {}
func Brief(mu *sync.Mutex)   { mu.Lock(); mu.Unlock() }
func First(a, b *sync.Mutex) { a.Lock() }

func EnterAny(l sync.Locker) { l.Lock() }
func LeaveAny(l sync.Locker) { l.Unlock() }

func EnterRead(mu *sync.RWMutex)  { mu.RLock() }
func LeaveRead(mu *sync.RWMutex)  { mu.RUnlock() }
func EnterWrite(mu *sync.RWMutex) { mu.Lock() }
func LeaveWrite(mu *sync.RWMutex) { mu.Unlock() }

// A caller does not see this condition.
func Perhaps(mu *sync.Mutex) { if on { mu.Lock() } }
func PerhapsLeave(mu *sync.Mutex) { if on { mu.Unlock() } }

func EnterIf(mu *sync.Mutex, really bool) { if really { mu.Lock() } }
func LeaveIf(mu *sync.Mutex, really bool) { if really { mu.Unlock() } }

// These functions release the lock of a caller that holds it, and take it themselves for other callers.
func Step(mu *sync.Mutex, held bool) { if !held { mu.Lock(); mu.Unlock() } else { mu.Unlock() } }
func Toggle(mu *sync.Mutex, held bool) { if held { mu.Unlock() } else { mu.Lock() } }
func Finish(mu *sync.Mutex, held bool) { if !held { mu.Lock() }; mu.Unlock() }

// This one releases only its own lock.
func Within(mu *sync.Mutex, held bool) { if !held { mu.Lock() }; if !held { mu.Unlock() } }

func Attempt(mu *sync.Mutex) bool { return mu.TryLock() }

func EnterAll() { all.Lock() }
func LeaveAll() { all.Unlock() }
func EnterBig() { Big.Lock() }
func LeaveBig() { Big.Unlock() }

func EnterOne()    { One.Lock() }
func EnterFirst()  { first.Lock() }
func LeaveFirst()  { first.Unlock() }
func EnterSecond() { second.Lock() }
func LeaveSecond() { second.Unlock() }

func EnterOther()     { other.Lock() }
func LeaveOther()     { other.Unlock() }
func EnterAllRead()   { rw.RLock() }
func LeaveAllRead()   { rw.RUnlock() }
func EnterAllWrite()  { rw.Lock() }
func LeaveAllWrite()  { rw.Unlock() }
func EnterA()         { both.a.Lock() }
func LeaveA()         { both.a.Unlock() }
func EnterB()         { both.b.Lock() }
func LeaveB()         { both.b.Unlock() }

// These take the lock only if on is true too.
func EnterIfOn(mu *sync.Mutex, really bool) { if really && on { mu.Lock() } }
func LeaveIfOn(mu *sync.Mutex, really bool) { if really && on { mu.Unlock() } }

func EnterUnless(mu *sync.Mutex, skip bool) { if skip { return }; mu.Lock() }
func EnterSurely(mu *sync.Mutex) { EnterIf(mu, true) }
func LeaveSurely(mu *sync.Mutex) { LeaveIf(mu, true) }

var ErrBusy = errors.New("busy")

// These do not show that the lock is not held: ErrNone is nil, and ErrLater is nil at the start.
var ErrNone, ErrLater error

func Prepare() { ErrLater = errors.New("busy") }

func AttemptNone(mu *sync.Mutex) error { if !mu.TryLock() { return ErrNone }; return nil }
func AttemptNever(mu *sync.Mutex) error { if !mu.TryLock() { return ErrLater }; return nil }

// The result is not that of the lock at the return.
func AttemptLost(mu *sync.Mutex) bool { ok := mu.TryLock(); if on { mu.Unlock() }; return ok }
func AttemptLostEarly(mu *sync.Mutex) bool { if !mu.TryLock() { return false }; if on { mu.Unlock() }; return true }
func AttemptLostLate(mu *sync.Mutex) bool { ok := mu.TryLock(); if on { defer mu.Unlock() }; return ok }
func AttemptLostInside(mu *sync.Mutex) bool { ok := Attempt(mu); PerhapsLeave(mu); return ok }
func AttemptKept(mu *sync.Mutex) bool { ok := mu.TryLock(); if !ok { println("busy") }; return ok }

func AttemptErr(mu *sync.Mutex) error { if !mu.TryLock() { return ErrBusy }; return nil }
func AttemptValue(mu *sync.Mutex) (int, error) {
	if !Attempt(mu) { return 0, errors.New("busy") }
	return 1, nil
}
// The result tells nothing about the lock.
func AttemptOdd(mu *sync.Mutex) bool { mu.TryLock(); return on }
// The result tells that there is no lock.
func AttemptBusy(mu *sync.Mutex) bool { return !mu.TryLock() }

func EnterIndexed(locks []*sync.Mutex, i int) { locks[i].Lock() }
func LeaveIndexed(locks []*sync.Mutex, i int) { locks[i].Unlock() }

// The names below do not tell what the functions do.
func LockNothing(mu *sync.Mutex)  {}
func LockBrief(mu *sync.Mutex)    { mu.Lock(); mu.Unlock() }
func Lock(mu *sync.Mutex)         { mu.Lock() }
func Unlock(mu *sync.Mutex)       { mu.Unlock() }
func LockIf(mu *sync.Mutex, really bool) { if really { mu.Lock() } }
func MaybeLock(mu *sync.Mutex) { if on { mu.Lock() } }
func TryLock(mu *sync.Mutex) bool { return mu.TryLock() }
func RLock(mu *sync.RWMutex)      { mu.RLock() }
func RUnlock(mu *sync.RWMutex)    { mu.RUnlock() }

// Spin uses no lock of package sync.
type Spin struct{ n atomic.Int32 }

func (s *Spin) Lock()   { for !s.n.CompareAndSwap(0, 1) { } }
func (s *Spin) Unlock() { s.n.Store(0) }

// Optional has a lock that the user can disable.
type Optional struct {
	mu  sync.Mutex
	off bool
}

func NewOptional(off bool) *Optional { return &Optional{off: off} }

func (o *Optional) Lock()   { if !o.off { o.mu.Lock() } }
func (o *Optional) LockNow() { if !o.off { o.mu.Lock() } }
func (o *Optional) Unlock() { if !o.off { o.mu.Unlock() } }

type Handle struct{ mu *sync.Mutex }

func NewHandle(mu *sync.Mutex) Handle { return Handle{mu} }

func (h Handle) Enter() { h.mu.Lock() }
func (h Handle) Leave() { h.mu.Unlock() }

type Gate struct{ mu sync.Mutex }

func (g *Gate) Enter() { g.mu.Lock() }
func (g *Gate) Leave() { g.mu.Unlock() }

type Shared struct{ mu *sync.Mutex }

func NewShared() *Shared { return &Shared{mu: new(sync.Mutex)} }

func (g *Shared) Enter() { g.mu.Lock() }
func (g *Shared) Leave() { g.mu.Unlock() }

type Box[T any] struct {
	mu sync.Mutex
	v  T
}

func (b *Box[T]) Enter() { b.mu.Lock() }
func (b *Box[T]) Leave() { b.mu.Unlock() }
`

// TestForeignLockHelpers checks accesses in two goroutines that helpers of another package protect, or not. The names of the helpers do
// not tell that they use a lock.
func TestForeignLockHelpers(t *testing.T) {
	tests := []struct {
		name string
		want string // the confidence of the finding, or "" for correct code
		// Each goroutine runs one of these.
		a, b string
	}{
		{"function", "", "guard.Enter(&s.mu); s.n++; guard.Leave(&s.mu)", ""},
		{"deferred", "", "guard.Enter(&s.mu); defer guard.Leave(&s.mu); s.n++", ""},
		{"direct", "", "guard.Enter(&s.mu); s.n++; guard.Leave(&s.mu)", "s.mu.Lock(); s.n++; s.mu.Unlock()"},
		{"mixed", "", "guard.Enter(&s.mu); s.n++; s.mu.Unlock()", "s.mu.Lock(); s.n++; guard.Leave(&s.mu)"},
		{"method", "", "s.gate.Enter(); s.n++; s.gate.Leave()", ""},
		{"methodvalue", "", "enter := s.gate.Enter; enter(); s.n++; s.gate.Leave()", ""},
		{"embedded", "", "s.Gate.Enter(); s.n++; s.Leave()", "s.Enter(); s.n++; s.Gate.Leave()"},
		{"pointer", "", "s.ptr.Enter(); s.n++; s.ptr.Leave()", ""},
		{"inner", "", "s.shared.Enter(); s.n++; s.shared.Leave()", ""},
		{"generic", "", "s.box.Enter(); s.n++; s.box.Leave()", ""},
		{"locker", "", "guard.EnterAny(&s.mu); s.n++; guard.LeaveAny(&s.mu)", ""},
		{"hiddenvariable", "", "guard.EnterAll(); s.n++; guard.LeaveAll()", ""},
		{"variable", "", "guard.EnterBig(); s.n++; guard.LeaveBig()", "guard.Big.Lock(); s.n++; guard.Big.Unlock()"},
		{"samepointer", "", "guard.EnterFirst(); s.n++; guard.LeaveFirst()", "guard.EnterSecond(); s.n++; guard.LeaveSecond()"},
		{"write", "", "guard.EnterWrite(&s.rw); s.n++; guard.LeaveWrite(&s.rw)", "guard.EnterRead(&s.rw); println(s.n); guard.LeaveRead(&s.rw)"},
		{"asked", "", "guard.EnterIf(&s.mu, true); s.n++; guard.LeaveIf(&s.mu, true)", ""},
		{"attempt", "", "guard.Enter(&s.mu); s.n++; guard.Leave(&s.mu)", "if guard.Attempt(&s.mu) { s.n++; guard.Leave(&s.mu) }"},
		{"far", "", "s.far.Add()", ""},
		{"step", "", "s.mu.Lock(); s.n++; guard.Step(&s.mu, true)", ""},
		{"stepfree", "", "guard.Step(&s.mu, false); s.mu.Lock(); s.n++; s.mu.Unlock()", ""},
		{"stepother", "", "s.mu.Lock(); guard.Step(&s.other, false); s.n++; s.mu.Unlock()", ""},
		{"stepkeeps", "", "s.mu.Lock(); guard.Within(&s.mu, true); s.n++; s.mu.Unlock()", ""},
		{"toggle", "", "guard.Toggle(&s.mu, false); s.n++; guard.Toggle(&s.mu, true)", ""},
		{"stepafter", report.ConfidenceProven, "s.mu.Lock(); guard.Step(&s.mu, true); s.n++", ""},
		{"toggleafter", report.ConfidenceLikely, "s.mu.Lock(); guard.Toggle(&s.mu, true); s.n++", ""},
		{"finishafter", report.ConfidenceLikely, "s.mu.Lock(); guard.Finish(&s.mu, true); s.n++", ""},

		{"nolock", report.ConfidenceProven, "s.n++", "guard.Enter(&s.mu); s.n++; guard.Leave(&s.mu)"},
		{"after", report.ConfidenceProven, "guard.Enter(&s.mu); guard.Leave(&s.mu); s.n++", ""},
		{"aftermixed", report.ConfidenceProven, "s.mu.Lock(); guard.Leave(&s.mu); s.n++", ""},
		{"aftermethod", report.ConfidenceProven, "s.gate.Enter(); s.gate.Leave(); s.n++", ""},
		{"afterinner", report.ConfidenceProven, "s.shared.Enter(); s.shared.Leave(); s.n++", ""},
		{"afterhiddenvariable", report.ConfidenceProven, "guard.EnterAll(); guard.LeaveAll(); s.n++", ""},
		{"wrongmutex", report.ConfidenceProven, "guard.Enter(&s.mu); s.n++; guard.Leave(&s.mu)", "guard.Enter(&s.other); s.n++; guard.Leave(&s.other)"},
		{"wrongargument", report.ConfidenceProven, "guard.First(&s.mu, &s.other); s.n++; guard.Leave(&s.mu)", "guard.First(&s.other, &s.mu); s.n++; guard.Leave(&s.other)"},
		{"wrongrelease", "", "guard.Enter(&s.mu); guard.Leave(&s.other); s.n++; guard.Leave(&s.mu)", ""},
		{"wronggate", report.ConfidenceProven, "s.gate.Enter(); s.n++; s.gate.Leave()", "s.Gate.Enter(); s.n++; s.Gate.Leave()"},
		{"wrongvariable", report.ConfidenceProven, "guard.EnterOne(); s.n++; guard.One.Unlock()", "guard.Two.Lock(); s.n++; guard.Two.Unlock()"},
		{"readers", report.ConfidenceProven, "guard.EnterRead(&s.rw); s.n++; guard.LeaveRead(&s.rw)", ""},
		{"nothing", report.ConfidenceProven, "guard.Nothing(&s.mu); s.n++; guard.Nothing(&s.mu)", ""},
		{"brief", report.ConfidenceProven, "guard.Brief(&s.mu); s.n++", ""},
		{"condition", report.ConfidenceLikely, "guard.Perhaps(&s.mu); s.n++; guard.PerhapsLeave(&s.mu)", ""},
		{"notasked", report.ConfidenceProven, "guard.EnterIf(&s.mu, false); s.n++; guard.LeaveIf(&s.mu, false)", ""},
		{"attemptunused", report.ConfidenceLikely, "guard.Attempt(&s.mu); s.n++", ""},
		{"farafter", report.ConfidenceProven, "s.far.AddAfter()", ""},
		// A lock without a name in the caller possibly gives an order too, so these are not proven.
		{"hiddenother", report.ConfidenceLikely, "guard.EnterAll(); s.n++; guard.LeaveAll()", "guard.EnterOther(); s.n++; guard.LeaveOther()"},
		{"hiddenfields", report.ConfidenceLikely, "guard.EnterA(); s.n++; guard.LeaveA()", "guard.EnterB(); s.n++; guard.LeaveB()"},
		{"hiddenfield", "", "guard.EnterA(); s.n++; guard.LeaveA()", ""},
		{"hiddenandfield", report.ConfidenceProven, "guard.EnterAll(); s.n++; guard.LeaveAll()", "s.mu.Lock(); s.n++; s.mu.Unlock()"},
		{"hiddenreaders", report.ConfidenceLikely, "guard.EnterAllRead(); s.n++; guard.LeaveAllRead()", ""},
		{"hiddenwriter", "", "guard.EnterAllRead(); println(s.n); guard.LeaveAllRead()", "guard.EnterAllWrite(); s.n++; guard.LeaveAllWrite()"},
		{"askedafter", report.ConfidenceProven, "guard.EnterIf(&s.mu, true); guard.LeaveIf(&s.mu, true); s.n++", ""},
		{"askedhidden", report.ConfidenceLikely, "guard.EnterIfOn(&s.mu, true); s.n++; guard.LeaveIfOn(&s.mu, true)", ""},
		{"askedunknown", report.ConfidenceLikely, "guard.EnterIf(&s.mu, s.set); s.n++; guard.LeaveIf(&s.mu, s.set)", ""},
		{"askednested", "", "guard.EnterSurely(&s.mu); s.n++; guard.LeaveSurely(&s.mu)", ""},
		{"askednestedafter", report.ConfidenceProven, "guard.EnterSurely(&s.mu); guard.LeaveSurely(&s.mu); s.n++", ""},
		{"unless", report.ConfidenceLikely, "guard.EnterUnless(&s.mu, true); s.n++", ""},
		{"possiblerelease", report.ConfidenceLikely, "s.mu.Lock(); guard.PerhapsLeave(&s.mu); s.n++", ""},
		{"notreleased", "", "s.mu.Lock(); guard.LeaveIf(&s.mu, false); s.n++; s.mu.Unlock()", ""},
		{"attemptfails", report.ConfidenceLikely, "guard.Enter(&s.mu); s.n++; guard.Leave(&s.mu)", "if !guard.Attempt(&s.mu) { s.n++ }"},
		{"attemptlogged", report.ConfidenceLikely, "ok := guard.Attempt(&s.mu); println(ok); s.n++", ""},
		{"attemptlater", "", "guard.Enter(&s.mu); s.n++; guard.Leave(&s.mu)", "ok := guard.Attempt(&s.mu); println(ok); if ok { s.n++; s.mu.Unlock() }"},
		{"attemptreturn", "", "guard.Enter(&s.mu); s.n++; guard.Leave(&s.mu)", "if !guard.Attempt(&s.mu) { return }; s.n++; s.mu.Unlock()"},
		{"attemptafter", report.ConfidenceLikely, "s.n++", "if !guard.Attempt(&s.mu) { return }; guard.Leave(&s.mu); s.n++"},
		{"attempterror", "", "guard.Enter(&s.mu); s.n++; guard.Leave(&s.mu)", "if err := guard.AttemptErr(&s.mu); err == nil { s.n++; s.mu.Unlock() }"},
		{"attempterrorfails", report.ConfidenceLikely, "guard.Enter(&s.mu); s.n++; guard.Leave(&s.mu)", "if err := guard.AttemptErr(&s.mu); err != nil { s.n++ }"},
		{"attemptvalue", "", "guard.Enter(&s.mu); s.n++; guard.Leave(&s.mu)", "_, err := guard.AttemptValue(&s.mu); if err != nil { return }; s.n++; s.mu.Unlock()"},
		{"attemptvaluefails", report.ConfidenceLikely, "guard.Enter(&s.mu); s.n++; guard.Leave(&s.mu)", "_, err := guard.AttemptValue(&s.mu); if err != nil { s.n++ }"},
		{"attemptodd", report.ConfidenceLikely, "guard.Enter(&s.mu); s.n++; guard.Leave(&s.mu)", "if guard.AttemptOdd(&s.mu) { s.n++ }"},
		{"attemptbusy", report.ConfidenceLikely, "guard.Enter(&s.mu); s.n++; guard.Leave(&s.mu)", "if guard.AttemptBusy(&s.mu) { s.n++ }"},
		{"indexedrelease", report.ConfidenceLikely, "guard.Enter(&s.mu); guard.LeaveIndexed(s.locks, s.i); s.n++", ""},
		{"indexed", "", "guard.EnterIndexed(s.locks, s.i); s.n++; guard.LeaveIndexed(s.locks, s.i)", ""},
		{"indexedafter", report.ConfidenceLikely, "guard.EnterIndexed(s.locks, s.i); guard.LeaveIndexed(s.locks, s.i); s.n++", ""},
		{"locknothing", report.ConfidenceProven, "guard.LockNothing(&s.mu); s.n++", ""},
		{"lockbrief", report.ConfidenceProven, "guard.LockBrief(&s.mu); s.n++", ""},
		{"trylockunused", report.ConfidenceLikely, "guard.TryLock(&s.mu); s.n++", ""},
		{"trylock", "", "guard.Enter(&s.mu); s.n++; guard.Leave(&s.mu)", "if guard.TryLock(&s.mu) { s.n++; guard.Unlock(&s.mu) }"},
		{"lock", "", "guard.Lock(&s.mu); s.n++; guard.Unlock(&s.mu)", "s.mu.Lock(); s.n++; s.mu.Unlock()"},
		{"lockafter", report.ConfidenceProven, "guard.Lock(&s.mu); guard.Unlock(&s.mu); s.n++", ""},
		{"lockother", report.ConfidenceProven, "guard.Lock(&s.mu); s.n++; guard.Unlock(&s.mu)", "guard.Lock(&s.other); s.n++; guard.Unlock(&s.other)"},
		{"rlock", report.ConfidenceProven, "guard.RLock(&s.rw); s.n++; guard.RUnlock(&s.rw)", ""},
		{"spin", "", "s.spin.Lock(); s.n++; s.spin.Unlock()", ""},
		{"optional", "", "s.opt.Lock(); s.n++; s.opt.Unlock()", ""},
		{"handle", "", "s.handle.Enter(); s.n++; s.handle.Leave()", ""},
		{"handleafter", report.ConfidenceProven, "s.handle.Enter(); s.handle.Leave(); s.n++", ""},
		{"localhandle", "", "h := guard.NewHandle(&s.mu); h.Enter(); s.n++; h.Leave()", ""},
		{"localhandleafter", report.ConfidenceProven, "h := guard.NewHandle(&s.mu); h.Enter(); h.Leave(); s.n++", ""},
		{"attemptperhaps", report.ConfidenceLikely, "guard.Enter(&s.mu); s.n++; guard.Leave(&s.mu)", "ok := guard.Attempt(&s.mu); guard.PerhapsLeave(&s.mu); if ok { s.n++ }"},
		{"attemptindexed", report.ConfidenceLikely, "guard.Enter(&s.mu); s.n++; guard.Leave(&s.mu)", "ok := guard.Attempt(&s.mu); guard.LeaveIndexed(s.locks, s.i); if ok { s.n++ }"},
		{"attemptjoin", report.ConfidenceLikely, "guard.Enter(&s.mu); s.n++; guard.Leave(&s.mu)", "ok := guard.Attempt(&s.mu); if s.set { guard.Leave(&s.mu) }; if ok { s.n++ }"},
		// The other lock is necessary: without it, the wait at s.mu is possibly the order of the accesses, as for a plain mutex.
		{"attemptdirect", report.ConfidenceLikely, "guard.Enter(&s.mu); s.n++; guard.Leave(&s.mu)", "s.other.Lock(); ok := guard.Attempt(&s.mu); s.mu.Unlock(); if ok { s.n++ }"},
		{"attemptdirectjoin", report.ConfidenceLikely, "guard.Enter(&s.mu); s.n++; guard.Leave(&s.mu)", "ok := guard.Attempt(&s.mu); if s.set { s.mu.Unlock() }; if ok { s.n++ }"},
		{"attemptlocal", report.ConfidenceLikely, "guard.Enter(&s.mu); s.n++; guard.Leave(&s.mu)", "ok := guard.Attempt(&s.mu); s.leave(); if ok { s.n++ }"},
		{"attemptloop", report.ConfidenceLikely, "guard.Enter(&s.mu); s.n++; guard.Leave(&s.mu)", "ok := guard.Attempt(&s.mu); for range 2 { if ok { s.n++; s.mu.Unlock() } }"},
		{"attemptinloop", "", "guard.Enter(&s.mu); s.n++; guard.Leave(&s.mu)", "for range 2 { if guard.Attempt(&s.mu) { s.n++; guard.Leave(&s.mu) } }"},
		{"attemptwait", "", "guard.Enter(&s.mu); s.n++; guard.Leave(&s.mu)", "for !guard.Attempt(&s.mu) { }; s.n++; guard.Leave(&s.mu)"},
		{"attemptother", report.ConfidenceLikely, "guard.Enter(&s.mu); s.n++; guard.Leave(&s.mu)", "ok := guard.Attempt(&s.other); mine := guard.Attempt(&s.mu); println(mine); if ok { s.n++ }"},
		{"attemptboth", "", "guard.Enter(&s.mu); s.n++; guard.Leave(&s.mu)", "ok := guard.Attempt(&s.mu); mine := guard.Attempt(&s.other); if ok { s.n++; s.mu.Unlock() }; if mine { s.other.Unlock() }"},
		{"attemptagain", report.ConfidenceLikely, "guard.Enter(&s.mu); s.n++; guard.Leave(&s.mu)", "ok := guard.Attempt(&s.mu); if ok { guard.Leave(&s.mu) }; again := guard.Attempt(&s.mu); println(again); if ok { s.n++ }"},
		{"attemptotherreleased", "", "guard.Enter(&s.mu); s.n++; guard.Leave(&s.mu)", "ok := guard.Attempt(&s.mu); s.other.Lock(); s.other.Unlock(); if ok { s.n++; s.mu.Unlock() }"},
		{"attemptnone", report.ConfidenceLikely, "guard.Enter(&s.mu); s.n++; guard.Leave(&s.mu)", "if err := guard.AttemptNone(&s.mu); err == nil { s.n++ }"},
		{"attemptnever", report.ConfidenceLikely, "guard.Enter(&s.mu); s.n++; guard.Leave(&s.mu)", "if err := guard.AttemptNever(&s.mu); err == nil { s.n++ }"},
		{"attemptlost", report.ConfidenceLikely, "guard.Enter(&s.mu); s.n++; guard.Leave(&s.mu)", "s.other.Lock(); if guard.AttemptLost(&s.mu) { s.n++ }"},
		{"attemptlostearly", report.ConfidenceLikely, "guard.Enter(&s.mu); s.n++; guard.Leave(&s.mu)", "s.other.Lock(); if guard.AttemptLostEarly(&s.mu) { s.n++ }"},
		{"attemptlostlate", report.ConfidenceLikely, "guard.Enter(&s.mu); s.n++; guard.Leave(&s.mu)", "s.other.Lock(); if guard.AttemptLostLate(&s.mu) { s.n++ }"},
		{"attemptlostinside", report.ConfidenceLikely, "guard.Enter(&s.mu); s.n++; guard.Leave(&s.mu)", "s.other.Lock(); if guard.AttemptLostInside(&s.mu) { s.n++ }"},
		{"attemptkept", "", "guard.Enter(&s.mu); s.n++; guard.Leave(&s.mu)", "s.other.Lock(); if guard.AttemptKept(&s.mu) { s.n++; s.mu.Unlock() }"},
		{"lockif", report.ConfidenceLikely, "guard.Enter(&s.mu); s.n++; guard.Leave(&s.mu)", "guard.LockIf(&s.mu, s.set); s.n++"},
		{"maybelock", report.ConfidenceLikely, "guard.Enter(&s.mu); s.n++; guard.Leave(&s.mu)", "guard.MaybeLock(&s.mu); s.n++"},
		{"optionalnow", report.ConfidenceLikely, "s.opt.LockNow(); s.n++; s.opt.Unlock()", ""},
	}
	// The program calls one of the functions: a caller that the analysis does not see, or an earlier function, can leave a lock held.
	var code, calls strings.Builder
	code.WriteString(`package main

import (
	"far"
	"guard"
	"os"
	"sync"
)

type store struct {
	guard.Gate
	mu, other sync.Mutex
	rw        sync.RWMutex
	gate      guard.Gate
	ptr       *guard.Gate
	shared    *guard.Shared
	box       guard.Box[int]
	far       far.Counter
	spin      guard.Spin
	opt       *guard.Optional
	handle    guard.Handle
	locks     []*sync.Mutex
	i, n      int
	set       bool
}

func (s *store) leave() { s.mu.Unlock() }

func newStore() *store { return &store{ptr: new(guard.Gate), shared: guard.NewShared(), opt: guard.NewOptional(false), handle: guard.NewHandle(new(sync.Mutex))} }
`)
	for _, tt := range tests {
		if tt.b == "" {
			tt.b = tt.a
		}
		fmt.Fprintf(&code, "\nfunc run%[1]s() {\n\ts := newStore()\n\tgo func() { %[2]s }()\n\t%[3]s\n}\n", tt.name, tt.a, tt.b)
		fmt.Fprintf(&calls, "\tcase %[1]q:\n\t\trun%[1]s()\n", tt.name)
	}
	fmt.Fprintf(&code, "\nfunc main() {\n\tswitch os.Args[1] {\n%s\t}\n}\n", &calls)
	dir := analyzertest.WriteFiles(t, map[string]string{
		"guard/guard.go": foreignGuard,
		"far/far.go": `package far

import (
	"guard"
	"sync"
)

type Counter struct {
	mu sync.Mutex
	N  int
}

func (c *Counter) Add()      { guard.Enter(&c.mu); c.N++; guard.Leave(&c.mu) }
func (c *Counter) AddAfter() { guard.Enter(&c.mu); guard.Leave(&c.mu); c.N++ }
`,
		"app/app.go": code.String(),
	})
	got := make(map[string]string)
	analyzer := races.NewAnalyzer(races.Config{Rules: map[string]bool{report.RuleGoroutineRace: true}})
	for _, r := range analyzertest.Run(discard{t}, dir, analyzer, "app") {
		for _, f := range r.Result.(*races.Result).Findings {
			name, _, _ := strings.Cut(f.Symbol, ":")
			got[strings.TrimPrefix(name, "run")] = f.Confidence
		}
	}
	for _, tt := range tests {
		if got[tt.name] != tt.want {
			t.Errorf("%s: the finding is %q, want %q", tt.name, got[tt.name], tt.want)
		}
	}
}
