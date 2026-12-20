package protected

import (
	"container/list"
	"maps"
	"sync"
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
