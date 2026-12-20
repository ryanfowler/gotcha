package positives

import "sync"

// Item 1: pointer field behind enclosing mutex keeps its guard for
// write-under-rlock and unlocked-access-outlier.
type ptrNode struct{ v int }

type ptrHolder struct {
	mu  sync.RWMutex
	cur *ptrNode
}

func (h *ptrHolder) Set(v int) {
	h.mu.Lock()
	h.cur.v = v
	h.mu.Unlock()
}

func (h *ptrHolder) Bump() {
	h.mu.RLock()
	h.cur.v++ // want "field ptrNode\\.v is written while holding only a read lock on ptrHolder\\.mu"
	h.mu.RUnlock()
}

func (h *ptrHolder) Get1() int { h.mu.RLock(); defer h.mu.RUnlock(); return h.cur.v }
func (h *ptrHolder) Get2() int { h.mu.RLock(); defer h.mu.RUnlock(); return h.cur.v }
func (h *ptrHolder) Get3() int { h.mu.RLock(); defer h.mu.RUnlock(); return h.cur.v }
func (h *ptrHolder) Get4() int { h.mu.RLock(); defer h.mu.RUnlock(); return h.cur.v }
func (h *ptrHolder) Peek() int { return h.cur.v } // want "field ptrNode\\.v is read without holding ptrHolder\\.mu"

// Item 2: sibling inline fields of the same type each get their own scope
// without breaking write-under-rlock, per-scope inference, or after-unlock.
type scopedNode struct{ v int }

type twoScoped struct {
	mu   sync.RWMutex
	a, b scopedNode
}

func (t *twoScoped) SetA(v int) {
	t.mu.Lock()
	t.a.v = v
	t.mu.Unlock()
}

func (t *twoScoped) SetB(v int) {
	t.mu.Lock()
	t.b.v = v
	t.mu.Unlock()
}

func (t *twoScoped) BumpA() {
	t.mu.RLock()
	t.a.v++ // want "field scopedNode\\.v is written while holding only a read lock on twoScoped\\.mu"
	t.mu.RUnlock()
}

func (t *twoScoped) A1() int { t.mu.RLock(); defer t.mu.RUnlock(); return t.a.v }
func (t *twoScoped) A2() int { t.mu.RLock(); defer t.mu.RUnlock(); return t.a.v }
func (t *twoScoped) A3() int { t.mu.RLock(); defer t.mu.RUnlock(); return t.a.v }
func (t *twoScoped) A4() int { t.mu.RLock(); defer t.mu.RUnlock(); return t.a.v }
func (t *twoScoped) PeekA() int {
	return t.a.v // want "field scopedNode\\.v is read without holding twoScoped\\.mu"
}

func (t *twoScoped) B1() int { t.mu.RLock(); defer t.mu.RUnlock(); return t.b.v }
func (t *twoScoped) B2() int { t.mu.RLock(); defer t.mu.RUnlock(); return t.b.v }
func (t *twoScoped) B3() int { t.mu.RLock(); defer t.mu.RUnlock(); return t.b.v }
func (t *twoScoped) B4() int { t.mu.RLock(); defer t.mu.RUnlock(); return t.b.v }
func (t *twoScoped) B5() int { t.mu.RLock(); defer t.mu.RUnlock(); return t.b.v }
func (t *twoScoped) PeekB() int {
	return t.b.v // want "field scopedNode\\.v is read without holding twoScoped\\.mu"
}

// Item 2 (after-unlock): two scopes on the same field type, low access count.
type afterNode struct{ v int }

type twoAfter struct {
	mu   sync.Mutex
	a, b afterNode
}

func (t *twoAfter) SetA(v int) {
	t.mu.Lock()
	t.a.v = v
	t.mu.Unlock()
}

func (t *twoAfter) SetB(v int) {
	t.mu.Lock()
	t.b.v = v
	t.mu.Unlock()
}

func (t *twoAfter) ReadAAfterUnlock() int {
	t.mu.Lock()
	t.mu.Unlock()
	return t.a.v // want "field afterNode\\.v is read after the function released twoAfter\\.mu"
}

// Item 3: global lock on map-lookup object without a canonical LockKey base.
type mapItem struct{ done bool }

var (
	mapItemMu sync.RWMutex
	mapItems  = map[string]*mapItem{}
)

func MarkMapItem(k string) {
	mapItemMu.RLock()
	defer mapItemMu.RUnlock()
	it := mapItems[k]
	if it.done {
		return
	}
	it.done = true // want "field mapItem\\.done is written while holding only a read lock on mapItemMu"
}

type mapItem2 struct{ done bool }
type slicePtrItem struct{ done bool }
type sliceValItem struct{ done bool }

var (
	mapItems2     = map[string]*mapItem2{}
	slicePtrItems []*slicePtrItem
	sliceValItems []sliceValItem
)

func MarkMapItemRepeated(k string) {
	mapItemMu.RLock()
	defer mapItemMu.RUnlock()
	if mapItems2[k].done {
		return
	}
	mapItems2[k].done = true // want "field mapItem2\\.done is written while holding only a read lock on mapItemMu"
}

func MarkSlicePtrItem(i int) {
	mapItemMu.RLock()
	defer mapItemMu.RUnlock()
	if slicePtrItems[i].done {
		return
	}
	slicePtrItems[i].done = true // want "field slicePtrItem\\.done is written while holding only a read lock on mapItemMu"
}

func MarkSliceValItem(i int) {
	mapItemMu.RLock()
	defer mapItemMu.RUnlock()
	if sliceValItems[i].done {
		return
	}
	sliceValItems[i].done = true // want "field sliceValItem\\.done is written while holding only a read lock on mapItemMu"
}

type computedIdxItem struct{ done bool }
type convertedKeyItem struct{ done bool }

var (
	computedIdxItems []computedIdxItem
	convertedKeyMap  = map[int]*convertedKeyItem{}
)

func MarkComputedIdxItem(i int) {
	mapItemMu.RLock()
	defer mapItemMu.RUnlock()
	if computedIdxItems[i+1].done {
		return
	}
	computedIdxItems[i+1].done = true // want "field computedIdxItem\\.done is written while holding only a read lock on mapItemMu"
}

func MarkConvertedKeyItem(i int32) {
	mapItemMu.RLock()
	defer mapItemMu.RUnlock()
	if convertedKeyMap[int(i)].done {
		return
	}
	convertedKeyMap[int(i)].done = true // want "field convertedKeyItem\\.done is written while holding only a read lock on mapItemMu"
}

// Item 2 (unnamed struct field with pointer + unnamed struct param).
type nestedPtrNode struct{ v int }

type nestedServer struct {
	state struct {
		mu  sync.RWMutex
		cur *nestedPtrNode
	}
}

func (s *nestedServer) Set(v int) {
	s.state.mu.Lock()
	s.state.cur.v = v
	s.state.mu.Unlock()
}

func (s *nestedServer) Bump() {
	s.state.mu.RLock()
	s.state.cur.v++ // want "field nestedPtrNode\\.v is written while holding only a read lock on \\(enclosing struct\\)\\.mu"
	s.state.mu.RUnlock()
}

type anonParamNode struct{ v int }

func AnonParamSet(s *struct {
	mu  sync.RWMutex
	cur anonParamNode
}, v int) {
	s.mu.Lock()
	s.cur.v = v
	s.mu.Unlock()
}
func AnonParamG1(s *struct {
	mu  sync.RWMutex
	cur anonParamNode
}) int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cur.v
}
func AnonParamG2(s *struct {
	mu  sync.RWMutex
	cur anonParamNode
}) int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cur.v
}
func AnonParamG3(s *struct {
	mu  sync.RWMutex
	cur anonParamNode
}) int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cur.v
}
func AnonParamG4(s *struct {
	mu  sync.RWMutex
	cur anonParamNode
}) int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cur.v
}
func AnonParamPeek(s *struct {
	mu  sync.RWMutex
	cur anonParamNode
}) int {
	return s.cur.v // want "field anonParamNode\\.v is read without holding"
}

// Item 4: stronger unscoped guard (ownNode.mu) wins over weaker scoped guard
// (outerBox.mu) for provenUnlocked and outlier reporting.
type ownNode struct {
	mu sync.Mutex
	v  int
}
type outerBox struct {
	mu   sync.RWMutex
	live ownNode
}

func (n *ownNode) W1(v int) { n.mu.Lock(); n.v = v; n.mu.Unlock() }
func (n *ownNode) W2(v int) { n.mu.Lock(); n.v = v; n.mu.Unlock() }
func (n *ownNode) W3(v int) { n.mu.Lock(); n.v = v; n.mu.Unlock() }
func (n *ownNode) R1() int  { n.mu.Lock(); defer n.mu.Unlock(); return n.v }
func (n *ownNode) R2() int  { n.mu.Lock(); defer n.mu.Unlock(); return n.v }
func (n *ownNode) R3() int  { n.mu.Lock(); defer n.mu.Unlock(); return n.v }
func (n *ownNode) R4() int  { n.mu.Lock(); defer n.mu.Unlock(); return n.v }

func (b *outerBox) B1() int { b.mu.RLock(); defer b.mu.RUnlock(); return b.live.v }
func (b *outerBox) B2() int { b.mu.RLock(); defer b.mu.RUnlock(); return b.live.v }
func (b *outerBox) B3() int { b.mu.RLock(); defer b.mu.RUnlock(); return b.live.v }
func (b *outerBox) B4() int { b.mu.RLock(); defer b.mu.RUnlock(); return b.live.v }
func (b *outerBox) Twice(v int) {
	b.live.mu.Lock()
	_ = b.live.v
	b.live.mu.Unlock()
	b.live.v = v // want "field ownNode\\.v is written without holding ownNode\\.mu, which the function held for the same field"
}

// Item 6: unnamed package-level struct keeps its enclosing guard.
type anonNode struct{ v int }

var anonStore struct {
	mu  sync.RWMutex
	cur anonNode
}

func AnonSet(v int) { anonStore.mu.Lock(); anonStore.cur.v = v; anonStore.mu.Unlock() }
func AnonGet1() int { anonStore.mu.RLock(); defer anonStore.mu.RUnlock(); return anonStore.cur.v }
func AnonGet2() int { anonStore.mu.RLock(); defer anonStore.mu.RUnlock(); return anonStore.cur.v }
func AnonGet3() int { anonStore.mu.RLock(); defer anonStore.mu.RUnlock(); return anonStore.cur.v }
func AnonGet4() int { anonStore.mu.RLock(); defer anonStore.mu.RUnlock(); return anonStore.cur.v }
func AnonPeek() int { return anonStore.cur.v } // want "field anonNode\\.v is read without holding"
