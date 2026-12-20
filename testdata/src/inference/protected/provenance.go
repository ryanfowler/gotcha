package protected

import (
	"container/list"
	"maps"
	"sync"
	"sync/atomic"
)

type directEvent struct{ name string }
type commaOkEvent struct{ name string }
type subsliceEvent struct{ name string }

type EventCache struct {
	mu      sync.RWMutex
	direct  map[string]any
	commaOk map[string]any
	list    []*subsliceEvent
}

func (c *EventCache) UpdateDirect(k, name string) {
	c.mu.Lock()
	c.direct[k].(*directEvent).name = name
	c.mu.Unlock()
}

func (c *EventCache) UpdateCommaOk(k, name string) {
	c.mu.Lock()
	if ev, ok := c.commaOk[k].(*commaOkEvent); ok {
		ev.name = name
	}
	c.mu.Unlock()
}

func (c *EventCache) UpdateSubslice(i int, name string) {
	c.mu.Lock()
	c.list[i].name = name
	c.mu.Unlock()
}

func (c *EventCache) ReadDirectAssert(k string) string {
	c.mu.RLock()
	ev := c.direct[k].(*directEvent)
	c.mu.RUnlock()
	return ev.name // want `protected.directEvent.name is read after the release of protected.EventCache.mu`
}

func (c *EventCache) ReadCommaOkAssert(k string) string {
	c.mu.RLock()
	ev, ok := c.commaOk[k].(*commaOkEvent)
	c.mu.RUnlock()
	if !ok {
		return ""
	}
	return ev.name // want `protected.commaOkEvent.name is read after the release of protected.EventCache.mu`
}

func (c *EventCache) ReadFromSubslice(n int) string {
	c.mu.RLock()
	sub := c.list[:n]
	ev := sub[0]
	c.mu.RUnlock()
	return ev.name // want `protected.subsliceEvent.name is read after the release of protected.EventCache.mu`
}

// Exclusive handoff (removed from cache under lock): silent.
type takenEvent struct{ name string }

type TakeCache struct {
	mu    sync.RWMutex
	items map[string]any
}

func (c *TakeCache) Update(k, name string) {
	c.mu.Lock()
	if ev, ok := c.items[k].(*takenEvent); ok {
		ev.name = name
	}
	c.mu.Unlock()
}

func (c *TakeCache) TakeAndRead(k string) string {
	c.mu.Lock()
	ev, ok := c.items[k].(*takenEvent)
	delete(c.items, k)
	c.mu.Unlock()
	if !ok {
		return ""
	}
	return ev.name
}

// Independent copy under lock: silent.
type copiedEvent struct{ name string }

type CopyCache struct {
	mu    sync.RWMutex
	items map[string]any
}

func (c *CopyCache) Update(k, name string) {
	c.mu.Lock()
	c.items[k].(*copiedEvent).name = name
	c.mu.Unlock()
}

func (c *CopyCache) CopyAndRead(k string) string {
	c.mu.RLock()
	ev := *c.items[k].(*copiedEvent)
	c.mu.RUnlock()
	return ev.name
}

type AnyMapCache struct {
	mu   sync.RWMutex
	bags map[string]any
}

func (c *AnyMapCache) Put(k, sub string, v int) {
	c.mu.Lock()
	m := c.bags[k].(map[string]int)
	m[sub] = v
	c.mu.Unlock()
}

func (c *AnyMapCache) ReadAfterUnlock(k, sub string) int {
	c.mu.RLock()
	m := c.bags[k].(map[string]int)
	c.mu.RUnlock()
	return m[sub] // want `map protected.AnyMapCache.bags\[\*\] is read after the release of protected.AnyMapCache.mu`
}

func (c *AnyMapCache) ReadClonedAfterUnlock(k, sub string) int {
	c.mu.RLock()
	m := maps.Clone(c.bags[k].(map[string]int))
	c.mu.RUnlock()
	return m[sub]
}

// LRU container/list eviction pattern: silent.
type lruEntry struct {
	key   string
	value int
}

type LRUCache struct {
	mu      sync.Mutex
	ll      *list.List
	items   map[string]*list.Element
	onEvict func(string, int)
}

func (c *LRUCache) Add(k string, v int) {
	c.mu.Lock()
	if el, ok := c.items[k]; ok {
		el.Value.(*lruEntry).value = v
	}
	c.mu.Unlock()
}

func (c *LRUCache) EvictOldest() {
	c.mu.Lock()
	el := c.ll.Back()
	c.ll.Remove(el)
	ent := el.Value.(*lruEntry)
	delete(c.items, ent.key)
	c.mu.Unlock()
	c.onEvict(ent.key, ent.value)
}

// List-backed queue Pop: silent.
type queueItem struct{ n int }

type ListQueue struct {
	mu sync.Mutex
	ll *list.List
}

func (q *ListQueue) UpdateFront(n int) {
	q.mu.Lock()
	q.ll.Front().Value.(*queueItem).n = n
	q.mu.Unlock()
}

func (q *ListQueue) Pop() int {
	q.mu.Lock()
	el := q.ll.Front()
	q.ll.Remove(el)
	it := el.Value.(*queueItem)
	q.mu.Unlock()
	return it.n
}

// Removal performed in a static local helper: silent.
type helperItem struct{ n int }

type HelperCache struct {
	mu sync.Mutex
	m  map[string]any
}

func (h *HelperCache) Set(k string, n int) {
	h.mu.Lock()
	h.m[k].(*helperItem).n = n
	h.mu.Unlock()
}

func (h *HelperCache) removeLocked(k string) {
	delete(h.m, k)
}

func (h *HelperCache) TakeViaHelper(k string) int {
	h.mu.Lock()
	x := h.m[k].(*helperItem)
	h.removeLocked(k)
	h.mu.Unlock()
	return x.n
}

// Parameter-to-result pass-through helpers preserve origin provenance.
type aliasInner struct {
	Name  string
	Label string
	Extra string
}
type aliasOuter struct{ inner *aliasInner }

func passOuter(o *aliasOuter) *aliasOuter { return o }
func (o *aliasOuter) Inner() *aliasInner  { return o.inner }
func unwrapAlias(o *aliasOuter) *aliasInner {
	if o == nil {
		return nil
	}
	return o.inner
}
func cloneAlias(o *aliasOuter) *aliasInner {
	cp := *o.inner
	return &cp
}

type AliasCache struct {
	mu    sync.RWMutex
	items map[string]*aliasOuter
}

func (c *AliasCache) SetName(k, name, label, extra string) {
	c.mu.Lock()
	c.items[k].inner.Name = name
	c.items[k].inner.Label = label
	c.items[k].inner.Extra = extra
	c.mu.Unlock()
}

func (c *AliasCache) ReadViaMethod(k string) string {
	c.mu.RLock()
	o := c.items[k]
	c.mu.RUnlock()
	return o.Inner().Name // want `protected.aliasInner.Name is read after the release of protected.AliasCache.mu`
}

func (c *AliasCache) ReadViaHelper(k string) string {
	c.mu.RLock()
	o := c.items[k]
	c.mu.RUnlock()
	return unwrapAlias(o).Label // want `protected.aliasInner.Label is read after the release of protected.AliasCache.mu`
}

func (c *AliasCache) ReadViaNestedPass(k string) string {
	c.mu.RLock()
	o := c.items[k]
	c.mu.RUnlock()
	return passOuter(passOuter(o)).Inner().Extra // want `protected.aliasInner.Extra is read after the release of protected.AliasCache.mu`
}

// Removal in caller after pass-through helper: silent.
type callerRemoveInner struct{ A int }
type callerRemoveOuter struct{ inner *callerRemoveInner }

func (o *callerRemoveOuter) In() *callerRemoveInner { return o.inner }

type CallerRemoveStore struct {
	mu sync.Mutex
	ws map[string]*callerRemoveOuter
}

func (d *CallerRemoveStore) Set(k string, v int) {
	d.mu.Lock()
	d.ws[k].inner.A = v
	d.mu.Unlock()
}

func (d *CallerRemoveStore) get(k string) *callerRemoveOuter {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.ws[k]
}

func (d *CallerRemoveStore) RemoveAndRead(k string) int {
	w := d.get(k)
	d.mu.Lock()
	delete(d.ws, k)
	d.mu.Unlock()
	return w.In().A
}

// Handout where lock stays held on return (nested field & shifted param): silent.
type HeldItem struct{ Val int }
type HeldInner struct {
	mu    sync.Mutex
	items map[string]*HeldItem
}

func (s *HeldInner) acquire(k string) *HeldItem {
	s.mu.Lock()
	return s.items[k]
}

func (s *HeldInner) Update(k string, v int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.items[k].Val = v
}

type HeldOuter struct {
	in *HeldInner
}

func (o *HeldOuter) Acquire(k string) *HeldItem {
	return o.in.acquire(k)
}

func AcquireFrom(_ int, s *HeldInner, k string) *HeldItem {
	return s.acquire(k)
}

func (c *AliasCache) ReadViaClone(k string) string {
	c.mu.RLock()
	cp := cloneAlias(c.items[k])
	c.mu.RUnlock()
	return cp.Name
}

// Exported handout via a local locking helper.
type HelperHandoutItem struct{ Label string }

type HelperHandoutStore struct {
	mu    sync.RWMutex
	items map[string]*HelperHandoutItem
}

func (s *HelperHandoutStore) getLocked(k string) *HelperHandoutItem {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.items[k]
}

func (s *HelperHandoutStore) Get(k string) *HelperHandoutItem {
	return s.getLocked(k)
}

func (s *HelperHandoutStore) Update(k, label string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.items[k].Label = label // want `protected.HelperHandoutItem.Label is written with protected.HelperHandoutStore.mu held, but Get returns the same object`
}

// Exported handout where the wrapper removes the entry: silent.
type HelperTakeItem struct{ Label string }

type HelperTakeStore struct {
	mu    sync.Mutex
	items map[string]*HelperTakeItem
}

func (s *HelperTakeStore) getLocked(k string) *HelperTakeItem {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.items[k]
}

func (s *HelperTakeStore) Take(k string) *HelperTakeItem {
	it := s.getLocked(k)
	s.mu.Lock()
	delete(s.items, k)
	s.mu.Unlock()
	return it
}

func (s *HelperTakeStore) Update(k, label string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.items[k].Label = label
}

// Atomic snapshot accessed through a receiver method and multi-return helper.
type snapSub struct{ Debug bool }
type snapCfg struct{ sub *snapSub }

func (c *snapCfg) Sub() *snapSub { return c.sub }

type SnapServer struct {
	cur   atomic.Pointer[snapCfg]
	multi atomic.Pointer[snapCfg]
	safe  atomic.Pointer[snapCfg]
}

func (s *SnapServer) loadOK() (*snapCfg, bool) {
	c := s.multi.Load()
	return c, c != nil
}

func (s *SnapServer) SetSubDebug(on bool) {
	s.cur.Load().Sub().Debug = on // want `an object that protected.SnapServer.cur publishes is changed in place, and SubDebug reads the same part`
}

func (s *SnapServer) SubDebug() bool {
	return s.cur.Load().Sub().Debug
}

func (s *SnapServer) SetMultiDebug(on bool) {
	if c, ok := s.loadOK(); ok {
		c.Sub().Debug = on // want `an object that protected.SnapServer.multi publishes is changed in place, and MultiDebug reads the same part`
	}
}

func (s *SnapServer) MultiDebug() bool {
	if c, ok := s.loadOK(); ok {
		return c.Sub().Debug
	}
	return false
}

func (s *SnapServer) copySafe() *snapSub {
	cp := *s.safe.Load().sub
	return &cp
}

func (s *SnapServer) SetSafeCopy(on bool) {
	s.copySafe().Debug = on
}

func (s *SnapServer) SafeDebug() bool {
	return s.safe.Load().Sub().Debug
}

// Atomic CompareAndSwap ownership claim through single- and multi-return helpers: silent.
type casCfg struct{ Debug bool }

type CASServer struct {
	one       atomic.Pointer[casCfg]
	two       atomic.Pointer[casCfg]
	split     atomic.Pointer[casCfg]
	swapWrite atomic.Pointer[casCfg]
	swapRead  atomic.Pointer[casCfg]
}

func (s *CASServer) loadSplit() (*casCfg, bool) {
	c := s.split.Load()
	return c, c != nil
}

func (s *CASServer) MutateSplitCAS(on bool) {
	c, ok := s.loadSplit()
	if ok && s.split.CompareAndSwap(c, nil) {
		c.Debug = on
	}
}

func (s *CASServer) ReadSplit() bool {
	return s.split.Load().Debug
}

func (s *CASServer) MutateThenSwap(on bool) {
	c := s.swapWrite.Load()
	c.Debug = on // want `an object that protected.CASServer.swapWrite publishes is changed in place, and ReadSwapWrite reads the same part`
	s.swapWrite.Swap(c)
}

func (s *CASServer) ReadSwapWrite() bool {
	return s.swapWrite.Load().Debug
}

func (s *CASServer) MutateWhileReaderSwaps(on bool) {
	s.swapRead.Load().Debug = on // want `an object that protected.CASServer.swapRead publishes is changed in place, and ReadAndSwap reads the same part`
}

func (s *CASServer) ReadAndSwap() bool {
	v := s.swapRead.Load().Debug
	s.swapRead.Swap(nil)
	return v
}

func (s *CASServer) takeOne() *casCfg {
	c := s.one.Load()
	if c != nil && s.one.CompareAndSwap(c, nil) {
		return c
	}
	return nil
}

func (s *CASServer) takeTwo() (*casCfg, bool) {
	c := s.two.Load()
	if c != nil && s.two.CompareAndSwap(c, nil) {
		return c, true
	}
	return nil, false
}

func (s *CASServer) MutateTakenOne(on bool) {
	if c := s.takeOne(); c != nil {
		c.Debug = on
	}
}

func (s *CASServer) ReadOne() bool {
	return s.one.Load().Debug
}

func (s *CASServer) MutateTakenTwo(on bool) {
	if c, ok := s.takeTwo(); ok {
		c.Debug = on
	}
}

func (s *CASServer) ReadTwo() bool {
	return s.two.Load().Debug
}
