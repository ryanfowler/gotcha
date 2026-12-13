package locks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/locks"
	"github.com/ryanfowler/gotcha/internal/report"
)

func TestDeadlocks(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"p/p.go": `package p

import "sync"

type S struct {
	mu  sync.Mutex
	rw  sync.RWMutex
	muA sync.Mutex
	muB sync.Mutex
	muC sync.Mutex
	n   int
}

// --- Positives: self-deadlock ---

func (s *S) DirectDoubleLock() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mu.Lock() // want ` + "`" + `lock S\.mu is acquired while already held` + "`" + `
}

func (s *S) RLockUpgradeDeadlock() {
	s.rw.RLock()
	defer s.rw.RUnlock()
	s.rw.Lock() // want ` + "`" + `upgrading a read lock to a write lock deadlocks` + "`" + `
}

func (s *S) RecursiveRLockDeadlock() {
	s.rw.RLock()
	defer s.rw.RUnlock()
	s.rw.RLock() // want ` + "`" + `recursive read locking can deadlock` + "`" + `
}

func (s *S) mustLockHelper() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.n++
}

func (s *S) ExportedCallerOfHelper() {
	s.mustLockHelper()
}

func (s *S) InterprocSelfDeadlock() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mustLockHelper() // want ` + "`" + `lock S\.mu is acquired while already held; mustLockHelper acquires S\.mu` + "`" + `
}

func (s *S) entryHeldOnlyHelper() {
	s.mu.Lock() // want ` + "`" + `lock S\.mu is acquired while already held` + "`" + `
	defer s.mu.Unlock()
	s.n++
}

func (s *S) EntryHeldDeadlock() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entryHeldOnlyHelper()
}

func (s *S) mustWriteLockHelper() {
	s.rw.Lock()
	defer s.rw.Unlock()
	s.n++
}

func (s *S) ExportedCallerOfRWHelper() {
	s.mustWriteLockHelper()
}

func (s *S) InterprocRLockUpgradeDeadlock() {
	s.rw.RLock()
	defer s.rw.RUnlock()
	s.mustWriteLockHelper() // want ` + "`" + `lock S\.rw is upgraded from RLock to Lock while already held; mustWriteLockHelper acquires S\.rw` + "`" + `
}

func (s *S) DeferRelockDeadlock() {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer s.mustLockHelper() // want ` + "`" + `lock S\.mu is acquired while already held; mustLockHelper acquires S\.mu` + "`" + `
}

func (s *S) leafLock() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.n++
}

func (s *S) midLock() {
	s.leafLock()
}

func (s *S) ExportedMidLockCaller() {
	s.midLock()
}

func (s *S) TwoHopSelfDeadlock() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.midLock() // want ` + "`" + `lock S\.mu is acquired while already held; midLock calls leafLock which acquires S\.mu unconditionally` + "`" + `
}

func (s *S) leafWriteLock() {
	s.rw.Lock()
	defer s.rw.Unlock()
	s.n++
}

func (s *S) hop2Write() { s.leafWriteLock() }
func (s *S) hop1Write() { s.hop2Write() }

func (s *S) ExportedHop1WriteCaller() { s.hop1Write() }

func (s *S) ThreeHopRLockUpgradeDeadlock() {
	s.rw.RLock()
	defer s.rw.RUnlock()
	s.hop1Write() // want ` + "`" + `lock S\.rw is upgraded from RLock to Lock while already held; hop1Write reaches leafWriteLock which acquires S\.rw unconditionally` + "`" + `
}

func (s *S) deferMidDeadlock() {
	defer s.leafLock()
}

func (s *S) ExportedDeferMidCaller() { s.deferMidDeadlock() }

func (s *S) DeferHopDeadlock() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deferMidDeadlock() // want ` + "`" + `lock S\.mu is acquired while already held; deferMidDeadlock calls leafLock which acquires S\.mu unconditionally` + "`" + `
}

// Entry-held mid: midEntryOnly always holds s.mu on entry; only midEntryOnly's
// call to leafLock should report (no duplicate report at EntryHeldMidTop).
func (s *S) midEntryOnly() {
	s.leafLock() // want ` + "`" + `lock S\.mu is acquired while already held; leafLock acquires S\.mu unconditionally` + "`" + `
}

func (s *S) EntryHeldMidTop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.midEntryOnly()
}

// Exact depth boundary: 8 hops (d1->...->d8) reports; 9 hops (d0->...->d8) does not.
func (s *S) d8() { s.mu.Lock(); defer s.mu.Unlock(); s.n++ }
func (s *S) d7() { s.d8() }
func (s *S) d6() { s.d7() }
func (s *S) d5() { s.d6() }
func (s *S) d4() { s.d5() }
func (s *S) d3() { s.d4() }
func (s *S) d2() { s.d3() }
func (s *S) d1() { s.d2() }
func (s *S) d0() { s.d1() }

func (s *S) ExportedDepthCallers() { s.d0(); s.d1() }

func (s *S) Depth8Deadlock() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.d1() // want ` + "`" + `lock S\.mu is acquired while already held; d1 reaches d8 which acquires S\.mu unconditionally` + "`" + `
}

func (s *S) Depth9BeyondLimit() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.d0()
}

// --- Traps: NOT self-deadlock ---

func (s *S) UnlockBeforeRelock() {
	s.mu.Lock()
	s.mu.Unlock()
	s.mu.Lock()
	s.mu.Unlock()
}

func (s *S) TryLockWhileHeld() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.mu.TryLock() {
		s.mu.Unlock()
	}
}

func (s *S) conditionalHelper(alreadyLocked bool) {
	if !alreadyLocked {
		s.mu.Lock()
		defer s.mu.Unlock()
	}
	s.n++
}

func (s *S) ConditionalHelperSafe() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.conditionalHelper(true)
}

func (s *S) conditionalMidHelper(alreadyLocked bool) {
	if !alreadyLocked {
		s.leafLock()
	}
}

func (s *S) ConditionalMidHelperSafe() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.conditionalMidHelper(true)
}

func (s *S) unlockThenLeaf() {
	s.mu.Unlock()
	s.leafLock()
	s.mu.Lock()
}

func (s *S) UnlockBeforeMidLeafSafe() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.unlockThenLeaf()
}

func (s *S) leafLockForOnce() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.n++
}

func (s *S) onceMidHelper(o *sync.Once) {
	o.Do(s.leafLockForOnce)
}

func (s *S) OnceMidHelperSafe(o *sync.Once) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onceMidHelper(o)
}

type SUnlockMid struct {
	mu sync.Mutex
	n  int
}

func (s *SUnlockMid) leafLock() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.n++
}

func (s *SUnlockMid) deferAfterUnlockMid() {
	defer s.leafLock()
	s.mu.Unlock()
}

func (s *SUnlockMid) DeferAfterUnlockSafe() {
	s.mu.Lock()
	s.deferAfterUnlockMid()
}

func (s *SUnlockMid) maybeUnlockThenLeaf(cond bool) {
	if cond {
		s.mu.Unlock()
	}
	s.leafLock()
}

func (s *SUnlockMid) MaybeUnlockMidSafe(cond bool) {
	s.mu.Lock()
	s.maybeUnlockThenLeaf(cond)
}

func (s *S) recA(n int) {
	if n > 0 {
		s.recB(n - 1)
	}
}

func (s *S) recB(n int) {
	s.recA(n)
}

func (s *S) MutualRecursionSafe(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.recA(n)
}

type IfaceLinkNode struct {
	mu   sync.Mutex
	next *IfaceLinkNode
}

func (l *IfaceLinkNode) lockMe() {
	l.mu.Lock()
	defer l.mu.Unlock()
}

func (l *IfaceLinkNode) ExportedLockMe() { l.lockMe() }

type nodeVisitor interface {
	visit(a, b *IfaceLinkNode)
}

type implVisitor struct{}

func (implVisitor) visit(a, b *IfaceLinkNode) { b.lockMe() }

func ExportedVisit(a, b *IfaceLinkNode) { implVisitor{}.visit(a, b) }

func ReassignedStaticAndIfaceSafe(x, other *IfaceLinkNode) {
	var v nodeVisitor = implVisitor{}
	x.next.mu.Lock()
	old := x.next
	x.next = other
	v.visit(nil, x.next)
	implVisitor{}.visit(nil, x.next)
	old.mu.Unlock()
}

type Node struct {
	mu    sync.Mutex
	child *Node
}

func (n *Node) WalkTree() {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.child != nil {
		n.child.WalkTree()
	}
}

func (s *S) unlockThenRelockHelper() {
	s.mu.Unlock()
	s.mu.Lock()
}

func (s *S) UnlockThenRelockCalleeSafe() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.unlockThenRelockHelper()
}

// Trap 1: Unlock by another goroutine (handoff lock).
type Handoff struct {
	mu sync.Mutex
}

func (h *Handoff) UnlockInGoroutineSafe() {
	h.mu.Lock()
	go func() { h.mu.Unlock() }()
	h.mu.Lock()
	h.mu.Unlock()
}

// Trap 2: Reassigned pointer field.
type LinkNode struct {
	mu   sync.Mutex
	next *LinkNode
}

type Linked struct {
	cur *LinkNode
}

func (l *Linked) AdvanceLockSafe() {
	l.cur.mu.Lock()
	old := l.cur
	l.cur = l.cur.next
	l.cur.mu.Lock()
	old.mu.Unlock()
	l.cur.mu.Unlock()
}

// Trap 3: Interface lock (may be reentrant or a semaphore).
type customLocker interface {
	Lock()
	Unlock()
}

type WithInterfaceLock struct {
	l customLocker
}

func (w *WithInterfaceLock) InterfaceDoubleLockSafe() {
	w.l.Lock()
	defer w.l.Unlock()
	w.l.Lock()
}

// Trap 4: Release through a method value.
type FuncRelease struct {
	mu      sync.Mutex
	release func()
}

func NewFuncRelease() *FuncRelease {
	f := &FuncRelease{}
	f.release = f.mu.Unlock
	return f
}

func (f *FuncRelease) LocalMethodValUnlockSafe() {
	f.mu.Lock()
	u := f.mu.Unlock
	u()
	f.mu.Lock()
	f.mu.Unlock()
}

func (f *FuncRelease) FieldReleaseSafe() {
	f.mu.Lock()
	f.release()
	f.mu.Lock()
	f.mu.Unlock()
}

// Trap 5: sync.Once that already ran.
type OnceHolder struct {
	once sync.Once
	mu   sync.Mutex
	n    int
}

func (q *OnceHolder) build() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.n++
}

func (q *OnceHolder) Init() {
	q.once.Do(q.build)
}

func (q *OnceHolder) GetSafe() int {
	q.Init()
	q.mu.Lock()
	defer q.mu.Unlock()
	q.once.Do(q.build)
	return q.n
}

// --- Positives: lock-order-inversion ---

func (s *S) OrderAB() {
	s.muA.Lock()
	defer s.muA.Unlock()
	s.muB.Lock()
	defer s.muB.Unlock()
	s.n++
}

func (s *S) OrderBA() {
	s.muB.Lock()
	defer s.muB.Unlock()
	s.muA.Lock() // want ` + "`" + `lock S\.muA is acquired while holding S\.muB, opposite to the order` + "`" + `
	defer s.muA.Unlock()
	s.n++
}

var (
	globalMu1 sync.Mutex
	globalMu2 sync.Mutex
)

func GlobalOrder12() {
	globalMu1.Lock()
	defer globalMu1.Unlock()
	globalMu2.Lock()
	defer globalMu2.Unlock()
}

func GlobalOrder21() {
	globalMu2.Lock()
	defer globalMu2.Unlock()
	globalMu1.Lock() // want ` + "`" + `lock globalMu1 is acquired while holding globalMu2, opposite to the order` + "`" + `
	defer globalMu1.Unlock()
}

var globalMixMu sync.Mutex

type MixedOrder struct {
	mu sync.Mutex
}

func (m *MixedOrder) FieldThenGlobal() {
	m.mu.Lock()
	defer m.mu.Unlock()
	globalMixMu.Lock()
	defer globalMixMu.Unlock()
}

func (m *MixedOrder) GlobalThenField() {
	globalMixMu.Lock()
	defer globalMixMu.Unlock()
	m.mu.Lock() // want ` + "`" + `lock MixedOrder\.mu is acquired while holding globalMixMu, opposite to the order` + "`" + `
	defer m.mu.Unlock()
}

// --- Traps: NOT lock-order-inversion ---

type Gated struct {
	gate sync.RWMutex
	a    sync.Mutex
	b    sync.Mutex
	n    int
}

func (g *Gated) GatedAB() {
	g.gate.RLock()
	defer g.gate.RUnlock()
	g.a.Lock()
	defer g.a.Unlock()
	g.b.Lock()
	defer g.b.Unlock()
	g.n++
}

func (g *Gated) GatedBA() {
	g.gate.Lock()
	defer g.gate.Unlock()
	g.b.Lock()
	defer g.b.Unlock()
	g.a.Lock()
	defer g.a.Unlock()
	g.n++
}

type RWPair struct {
	a sync.RWMutex
	b sync.RWMutex
	n int
}

func (p *RWPair) BothRLockAB() int {
	p.a.RLock()
	defer p.a.RUnlock()
	p.b.RLock()
	defer p.b.RUnlock()
	return p.n
}

func (p *RWPair) BothRLockBA() int {
	p.b.RLock()
	defer p.b.RUnlock()
	p.a.RLock()
	defer p.a.RUnlock()
	return p.n
}

type Account struct {
	id int
	mu sync.Mutex
}

func TransferOrdered(a, b *Account) {
	if a.id < b.id {
		a.mu.Lock()
		defer a.mu.Unlock()
		b.mu.Lock()
		defer b.mu.Unlock()
	} else {
		b.mu.Lock()
		defer b.mu.Unlock()
		a.mu.Lock()
		defer a.mu.Unlock()
	}
}

// Trap 7: Bare *sync.Mutex parameters must not merge by type name.
var bareGlobalMu sync.Mutex

func BareParamThenGlobal(x *sync.Mutex) {
	x.Lock()
	defer x.Unlock()
	bareGlobalMu.Lock()
	defer bareGlobalMu.Unlock()
}

func GlobalThenBareParam(y *sync.Mutex) {
	bareGlobalMu.Lock()
	defer bareGlobalMu.Unlock()
	y.Lock()
	defer y.Unlock()
}

// Trap 8: Private constructor helper and init-only helper.
var regMu sync.Mutex

type RegItem struct {
	mu sync.Mutex
}

func (c *RegItem) finish() {
	c.mu.Lock()
	defer c.mu.Unlock()
}

func NewRegItem() *RegItem {
	regMu.Lock()
	defer regMu.Unlock()
	c := &RegItem{}
	c.finish()
	return c
}

func (c *RegItem) Unregister() {
	c.mu.Lock()
	defer c.mu.Unlock()
	regMu.Lock()
	defer regMu.Unlock()
}

var (
	initMuA sync.Mutex
	initMuB sync.Mutex
)

func setupInitHelper() {
	initMuA.Lock()
	defer initMuA.Unlock()
	initMuB.Lock()
	defer initMuB.Unlock()
}

func init() {
	setupInitHelper()
}

func RuntimeInitOrder() {
	initMuB.Lock()
	defer initMuB.Unlock()
	initMuA.Lock()
	defer initMuA.Unlock()
}

// Trap 9: Order selected by a runtime condition on exclusive branches in one function.
type FlipOrder struct {
	flip bool
	x    sync.Mutex
	y    sync.Mutex
}

func (p *FlipOrder) FlipSafe() {
	if p.flip {
		p.x.Lock()
		defer p.x.Unlock()
		p.y.Lock()
		defer p.y.Unlock()
	} else {
		p.y.Lock()
		defer p.y.Unlock()
		p.x.Lock()
		defer p.x.Unlock()
	}
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	cfg := locks.DefaultConfig()
	cfg.Rules = map[string]bool{
		report.RuleSelfDeadlock: true,
		report.RuleLockOrder:    true,
	}
	analysistest.Run(t, dir, locks.NewAnalyzer(cfg), "p")
}

func TestUnlocks(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"dep/dep.go": `package dep

import "sync"

func Run(fn func()) { fn() }

func Upgrade(rw *sync.RWMutex) {
	rw.RUnlock()
	rw.Lock()
}
`,
		"p/p.go": `package p

import (
	"dep"
	"slices"
	"sync"
)

type S struct {
	mu sync.Mutex
	rw sync.RWMutex
	n  int
}

var globalRW sync.RWMutex

// --- Positives: mismatched-unlock ---

func (s *S) DeferUnlockAfterRLock() int {
	s.rw.RLock()
	defer s.rw.Unlock() // want ` + "`" + `lock S\.rw is released with Unlock while held with RLock; use RUnlock instead` + "`" + `
	return s.n
}

func (s *S) DeferRUnlockAfterLock() {
	s.rw.Lock()
	defer s.rw.RUnlock() // want ` + "`" + `lock S\.rw is released with RUnlock while held with Lock; use Unlock instead` + "`" + `
	s.n++
}

func (s *S) DirectUnlockAfterRLock() int {
	s.rw.RLock()
	v := s.n
	s.rw.Unlock() // want ` + "`" + `lock S\.rw is released with Unlock while held with RLock` + "`" + `
	return v
}

func (s *S) DirectRUnlockAfterLock() {
	s.rw.Lock()
	s.n++
	s.rw.RUnlock() // want ` + "`" + `lock S\.rw is released with RUnlock while held with Lock` + "`" + `
}

func (s *S) EarlyReturnMismatchedDefer(cond bool) int {
	s.rw.RLock()
	defer s.rw.Unlock() // want ` + "`" + `lock S\.rw is released with Unlock while held with RLock` + "`" + `
	if cond {
		return s.n
	}
	s.rw.RUnlock()
	s.rw.Lock()
	s.n++
	return s.n
}

func GlobalMismatchedUnlock() {
	globalRW.RLock()
	defer globalRW.Unlock() // want ` + "`" + `lock globalRW is released with Unlock while held with RLock` + "`" + `
}

func ParamDoubleUnlock(mu *sync.Mutex) {
	mu.Lock()
	mu.Unlock()
	mu.Unlock() // want ` + "`" + `is unlocked again with Unlock` + "`" + `
}

func ParamMismatchedUnlock(rw *sync.RWMutex) {
	rw.RLock()
	defer rw.Unlock() // want ` + "`" + `is released with Unlock while held with RLock` + "`" + `
}

// --- Positives: double-unlock ---

func (s *S) DeferAndExplicitUnlock(cond bool) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if cond {
		s.mu.Unlock()
		return s.n // want ` + "`" + `lock S\.mu is unlocked again by deferred Unlock` + "`" + `
	}
	return s.n + 1
}

func (s *S) DirectDoubleUnlock() {
	s.mu.Lock()
	s.n++
	s.mu.Unlock()
	s.mu.Unlock() // want ` + "`" + `lock S\.mu is unlocked again with Unlock` + "`" + `
}

func (s *S) DuplicateDeferUnlock() {
	s.mu.Lock()
	defer s.mu.Unlock() // want ` + "`" + `lock S\.mu is unlocked again by deferred Unlock` + "`" + `
	defer s.mu.Unlock()
	s.n++
}

func (s *S) DuplicateDeferMultipleReturns(a, b bool) int {
	s.mu.Lock()
	defer s.mu.Unlock() // want ` + "`" + `lock S\.mu is unlocked again by deferred Unlock` + "`" + `
	defer s.mu.Unlock()
	if a {
		return 1
	}
	if b {
		return 2
	}
	return 3
}

func (s *S) DeferAndExplicitRUnlock(cond bool) int {
	s.rw.RLock()
	defer s.rw.RUnlock()
	if cond {
		s.rw.RUnlock()
		return s.n // want ` + "`" + `lock S\.rw is unlocked again by deferred RUnlock` + "`" + `
	}
	return s.n + 1
}

// --- Traps: NOT mismatched-unlock or double-unlock ---

func (s *S) MatchedLockDefer() {
	s.rw.Lock()
	defer s.rw.Unlock()
	s.n++
}

func (s *S) MatchedRLockDefer() int {
	s.rw.RLock()
	defer s.rw.RUnlock()
	return s.n
}

func (s *S) UpgradeBeforeDeferUnlock() {
	s.rw.RLock()
	defer s.rw.Unlock()
	s.rw.RUnlock()
	s.rw.Lock()
	s.n++
}

func (s *S) ConditionalModeSafe(write bool) int {
	if write {
		s.rw.Lock()
	} else {
		s.rw.RLock()
	}
	v := s.n
	if write {
		s.rw.Unlock()
	} else {
		s.rw.RUnlock()
	}
	return v
}

func (s *S) UnknownCallbackMayUpgrade(cb func()) {
	s.rw.RLock()
	cb()
	s.rw.Unlock()
}

func (s *S) EarlyReturnWithoutDefer(cond bool) int {
	s.mu.Lock()
	if cond {
		s.mu.Unlock()
		return 0
	}
	v := s.n
	s.mu.Unlock()
	return v
}

func (s *S) TempUnlockAndRelockBeforeDefer() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mu.Unlock()
	s.mu.Lock()
	s.n++
}

func (s *S) BoolFlagGuardedUnlock(cond bool) {
	s.mu.Lock()
	unlocked := false
	if cond {
		s.mu.Unlock()
		unlocked = true
	}
	if !unlocked {
		s.mu.Unlock()
	}
}

func (s *S) ConditionalDeferSafe(cond bool) {
	if cond {
		s.mu.Lock()
		defer s.mu.Unlock()
	}
	_ = s.n
}

func (s *S) UnknownCallbackMayRelock(cb func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mu.Unlock()
	cb()
}

func (s *S) LoopUnlockSafe(n int) {
	for i := 0; i < n; i++ {
		s.mu.Lock()
		if i == 0 {
			s.mu.Unlock()
			break
		}
		s.mu.Unlock()
	}
}

func (s *S) conditionalRLockHelper(shouldLock bool) {
	if shouldLock {
		s.rw.RLock()
	}
	_ = s.n
	if shouldLock {
		s.rw.RUnlock()
	}
}

func (s *S) LockThenConditionalRLockHelper() {
	s.rw.Lock()
	defer s.rw.Unlock()
	s.conditionalRLockHelper(false)
}

func (s *S) lockModeHelper(write bool) {
	if write {
		s.rw.Lock()
	} else {
		s.rw.RLock()
	}
}

func (s *S) ConditionalModeHelperUnlock() {
	s.lockModeHelper(true)
	s.rw.Unlock()
}

func (s *S) ConditionalModeHelperDeferUnlock() {
	s.lockModeHelper(true)
	defer s.rw.Unlock()
}

func (s *S) upgradeHelper() {
	s.rw.RUnlock()
	s.rw.Lock()
}

func (s *S) downgradeHelper() {
	s.rw.Unlock()
	s.rw.RLock()
}

func (s *S) UpgradeHelperSafe() {
	s.rw.RLock()
	s.upgradeHelper()
	s.rw.Unlock()
}

func (s *S) DowngradeHelperSafe() {
	s.rw.Lock()
	s.downgradeHelper()
	s.rw.RUnlock()
}

func (s *S) DeferBeforeUpgradeHelperSafe() {
	s.rw.RLock()
	defer s.rw.Unlock()
	s.upgradeHelper()
}

func (s *S) CrossPkgUpgradeSafe() {
	s.rw.RLock()
	dep.Upgrade(&s.rw)
	s.rw.Unlock()
}

func (s *S) ConditionalUpgradeHelperSafe(cond bool) {
	s.rw.RLock()
	if cond {
		s.upgradeHelper()
		s.rw.Unlock()
		return
	}
	s.rw.RUnlock()
}

func (s *S) DeferredClosureUpgradeSafe() {
	s.rw.RLock()
	defer s.rw.Unlock()
	defer func() {
		s.rw.RUnlock()
		s.rw.Lock()
	}()
}

func (s *S) recursiveUpgrade(depth int) {
	if depth > 0 {
		s.recursiveUpgrade(depth - 1)
		return
	}
	s.rw.RUnlock()
	s.rw.Lock()
}

func (s *S) RecursiveUpgradeSafe() {
	s.rw.RLock()
	s.recursiveUpgrade(2)
	s.rw.Unlock()
}

func (s *S) DepRunClosureRelockSafe() {
	s.mu.Lock()
	s.mu.Unlock()
	dep.Run(func() { s.mu.Lock() })
	s.mu.Unlock()
}

func (s *S) OnceDoUpgradeSafe(once *sync.Once) {
	s.rw.RLock()
	once.Do(func() {
		s.rw.RUnlock()
		s.rw.Lock()
	})
	s.rw.Unlock()
}

func (s *S) SlicesSortFuncRelockSafe(xs []int) {
	s.mu.Lock()
	s.mu.Unlock()
	slices.SortFunc(xs, func(a, b int) int {
		s.mu.Lock()
		return a - b
	})
	s.mu.Unlock()
}

type Inner struct {
	rw sync.RWMutex
}

func (in *Inner) upgrade() {
	in.rw.RUnlock()
	in.rw.Lock()
}

type Outer struct {
	in Inner
	p  *Inner
}

type Embedded struct {
	sync.RWMutex
}

func (e *Embedded) up() {
	e.RUnlock()
	e.Lock()
}

type Wrapper struct {
	Embedded
}

var globalInner Inner

func (o *Outer) NestedValueUpgradeSafe() {
	o.in.rw.RLock()
	o.in.upgrade()
	o.in.rw.Unlock()
}

func (o *Outer) NestedValueDeferUpgradeSafe() {
	o.in.rw.RLock()
	defer o.in.rw.Unlock()
	o.in.upgrade()
}

func (o *Outer) PointerFieldUpgradeSafe() {
	o.p.rw.RLock()
	o.p.upgrade()
	o.p.rw.Unlock()
}

func GlobalReceiverUpgradeSafe() {
	globalInner.rw.RLock()
	globalInner.upgrade()
	globalInner.rw.Unlock()
}

func (w *Wrapper) EmbeddedUpgradeSafe() {
	w.RLock()
	w.up()
	w.Unlock()
}

func (s *S) lockAndSignal(ch chan struct{}) {
	s.mu.Lock()
	close(ch)
}

func (s *S) GoNamedMethodRelockSafe() {
	s.mu.Lock()
	s.mu.Unlock()
	ch := make(chan struct{})
	go s.lockAndSignal(ch)
	<-ch
	s.mu.Unlock()
}

type CondHolder struct {
	mu   sync.Mutex
	cond *sync.Cond
}

func (c *CondHolder) relockViaCond() {
	c.cond.L.Lock()
}

func (c *CondHolder) CondHelperRelockSafe() {
	c.mu.Lock()
	c.mu.Unlock()
	c.relockViaCond()
	c.mu.Unlock()
}

func (c *CondHolder) CondDirectRelockSafe() {
	c.mu.Lock()
	c.mu.Unlock()
	c.cond.L.Lock()
	c.mu.Unlock()
}

type upgrader interface {
	RUnlock()
	Lock()
}

func upgradeViaIface(u upgrader) {
	u.RUnlock()
	u.Lock()
}

func (s *S) UpgradeViaIfaceSafe() {
	s.rw.RLock()
	upgradeViaIface(&s.rw)
	s.rw.Unlock()
}

const debugOff = false

func (s *S) UnreachableMismatched() {
	if debugOff {
		s.rw.RLock()
		s.rw.Unlock()
	}
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	cfg := locks.DefaultConfig()
	cfg.Rules = map[string]bool{
		report.RuleMismatchedUnlock: true,
		report.RuleDoubleUnlock:     true,
	}
	analysistest.Run(t, dir, locks.NewAnalyzer(cfg), "p")
}
