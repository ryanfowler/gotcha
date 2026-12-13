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
