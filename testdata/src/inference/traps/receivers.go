package traps

import "sync"

type replica struct {
	mu    sync.RWMutex
	value int
}

// A read under the source lock is no evidence about the destination.
func (dst *replica) Copy(src *replica) {
	src.mu.RLock()
	n := src.value
	src.mu.RUnlock()
	dst.mu.RLock()
	dst.value = n
	dst.mu.RUnlock()
}

type page struct{ version int }
type book struct {
	mu             sync.RWMutex
	current, draft page
}

func (b *book) Publish(v int) {
	b.mu.Lock()
	b.current.version = v
	b.mu.Unlock()
}

func (b *book) Version() int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.current.version
}

func (b *book) IsNew() bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.current.version == 0
}

func (b *book) Draft() int { return b.draft.version }

// Unknown-scope writes on the inner type must not be skipped by everyWriteHolds
// or reportAfterUnlock.
type entry struct{ count int }

func (e *entry) Reset() { e.count = 0 }

type ledger struct {
	mu   sync.RWMutex
	live entry
}

func (l *ledger) Set(v int) {
	l.mu.Lock()
	l.live.count = v
	l.mu.Unlock()
}

func (l *ledger) Clear() { l.live.Reset() }

func (l *ledger) BumpUnderRLock() {
	l.mu.RLock()
	l.live.count++
	l.mu.RUnlock()
}

func (l *ledger) ReadAfterUnlock() int {
	l.mu.Lock()
	l.mu.Unlock()
	return l.live.count
}

// A helper whose accessed field already has an inferred guard (ownItem.mu) must
// not be flagged as missing an unrelated caller lock (boxHolder.mu).
type ownItem struct {
	mu sync.Mutex
	v  int
}

func (o *ownItem) G1() int { o.mu.Lock(); defer o.mu.Unlock(); return o.v }
func (o *ownItem) G2() int { o.mu.Lock(); defer o.mu.Unlock(); return o.v }
func (o *ownItem) G3() int { o.mu.Lock(); defer o.mu.Unlock(); return o.v }
func (o *ownItem) G4() int { o.mu.Lock(); defer o.mu.Unlock(); return o.v }

type boxHolder struct {
	mu   sync.Mutex
	live ownItem
	n    int
}

func (b *boxHolder) bump() {
	b.live.mu.Lock()
	b.live.v++
	b.live.mu.Unlock()
}

func (b *boxHolder) A() { b.mu.Lock(); b.n++; b.bump(); b.mu.Unlock() }
func (b *boxHolder) B() { b.mu.Lock(); b.n++; b.bump(); b.mu.Unlock() }
func (b *boxHolder) C() { b.mu.Lock(); b.n++; b.bump(); b.mu.Unlock() }
func (b *boxHolder) D() { b.mu.Lock(); b.n++; b.bump(); b.mu.Unlock() }
func (b *boxHolder) E() { b.mu.Lock(); b.n++; b.bump(); b.mu.Unlock() }
func (b *boxHolder) F() { b.bump() }

// Reverse case: scoped outerGuard.mu is inferred for scopedItem.v, while 5 of 6
// callers of helper also hold a global mutex. Calling helper without globalMu
// must not be flagged.
type scopedItem struct{ v int }

type outerGuard struct {
	mu   sync.Mutex
	live scopedItem
}

var helperGlobalMu sync.Mutex

func (o *outerGuard) S1() int { o.mu.Lock(); defer o.mu.Unlock(); return o.live.v }
func (o *outerGuard) S2() int { o.mu.Lock(); defer o.mu.Unlock(); return o.live.v }
func (o *outerGuard) S3() int { o.mu.Lock(); defer o.mu.Unlock(); return o.live.v }
func (o *outerGuard) S4() int { o.mu.Lock(); defer o.mu.Unlock(); return o.live.v }

func (o *outerGuard) helper() {
	o.mu.Lock()
	o.live.v++
	o.mu.Unlock()
}

func (o *outerGuard) Call1() { helperGlobalMu.Lock(); o.helper(); helperGlobalMu.Unlock() }
func (o *outerGuard) Call2() { helperGlobalMu.Lock(); o.helper(); helperGlobalMu.Unlock() }
func (o *outerGuard) Call3() { helperGlobalMu.Lock(); o.helper(); helperGlobalMu.Unlock() }
func (o *outerGuard) Call4() { helperGlobalMu.Lock(); o.helper(); helperGlobalMu.Unlock() }
func (o *outerGuard) Call5() { helperGlobalMu.Lock(); o.helper(); helperGlobalMu.Unlock() }
func (o *outerGuard) Call6() { o.helper() }

// Two receives from the same channel may return different objects.
type chanItem struct{ done bool }

var chanMu sync.RWMutex

func MarkFromChan(ch <-chan *chanItem) {
	chanMu.RLock()
	defer chanMu.RUnlock()
	if (<-ch).done {
		return
	}
	(<-ch).done = true
}
