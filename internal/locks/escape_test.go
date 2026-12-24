package locks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/locks"
	"github.com/ryanfowler/gotcha/internal/report"
)

func TestProtectedReferenceEscape(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"store/store.go": `package store

import (
	"maps"
	"sync"
)

type Store struct {
	mu     sync.Mutex
	items  map[string]int
	labels map[string]int
	cow    map[string]int
	nested map[string]map[string]int
}

func (s *Store) Set(k string, v int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.items[k] = v
	s.labels[k] = v
}

func (s *Store) SetCOW(k string, v int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cow = maps.Clone(s.cow)
	s.cow[k] = v
}

func (s *Store) SetNested(k string, inner map[string]int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nested[k] = inner
}

func (s *Store) LiveItems() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.items
}

func (s *Store) LiveLabels() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.labels
}

func (s *Store) LiveCOW() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cow
}

func (s *Store) LiveNested() map[string]map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.nested
}

func (s *Store) ClonedItems() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return maps.Clone(s.items)
}

func Identity[T any](v T) T {
	return v
}
`,
		"caller/caller.go": `package caller

import (
	"maps"
	"store"
)

func ReadLiveMap(s *store.Store, k string) int {
	m := s.LiveItems()
	return m[k] // want "map store.Store.items is read after the release of store.Store.mu"
}

func ReadLiveMapThroughGeneric(s *store.Store, k string) int {
	m := store.Identity(s.LiveLabels())
	return m[k] // want "map store.Store.labels is read after the release of store.Store.mu"
}

func SafeReadClonedMap(s *store.Store, k string) int {
	m := s.ClonedItems()
	return m[k]
}

// Copy-on-write map: previously returned snapshots are never mutated in place.
func SafeReadCOWMap(s *store.Store, k string) int {
	m := s.LiveCOW()
	return m[k]
}

// Nested immutable inner map: outer map is mutated, inner map is not.
func SafeReadNestedImmutableInner(s *store.Store, outer, inner string) int {
	m := maps.Clone(s.LiveNested())
	return m[outer][inner]
}

// Synchronization via channel wait before reading returned map suppresses warning.
func SafeReadAfterWait(s *store.Store, done <-chan struct{}, k string) int {
	m := s.LiveItems()
	<-done
	return m[k]
}
`,
		"local/local.go": `package local

import (
	"maps"
	"slices"
	"sync"
)

type Item struct {
	Count int
	Value int
}

type Cache struct {
	mu    sync.Mutex
	m     map[string]int
	items map[string]*Item
	list  []*Item
	nums  []int
}

func (c *Cache) Put(k string, v int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.m[k] = v // want "local.Cache.m.*GetMap returns the same object"
}

func (c *Cache) GetMap() map[string]int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.m
}

// Distinct receiver: locking b.mu does NOT protect a's map!
func WrongReceiverLock(a, b *Cache, k string) int {
	m := a.GetMap()
	b.mu.Lock()
	defer b.mu.Unlock()
	return m[k] // want "map local.Cache.m is read after the release of local.Cache.mu"
}

// Same receiver: reacquiring a.mu protects a's map.
func SafeSameReceiverLock(a *Cache, k string) int {
	m := a.GetMap()
	a.mu.Lock()
	defer a.mu.Unlock()
	return m[k]
}

func (c *Cache) SetItem(k string, n int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if it := c.items[k]; it != nil {
		it.Count = n
	}
}

// Shallow map copy shares *Item pointers; mutating element fields without lock races.
func ShallowMapCopyItem(c *Cache, k string) int {
	c.mu.Lock()
	cp := maps.Clone(c.items)
	c.mu.Unlock()
	return cp[k].Count // want "local.Item.Count is read after the release of local.Cache.mu"
}

// Shallow slice copy shares *Item pointers.
func (c *Cache) UpdateList(i, n int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.list[i].Value = n
}

func ShallowSliceCopyItem(c *Cache, i int) int {
	c.mu.Lock()
	cp := slices.Clone(c.list)
	c.mu.Unlock()
	return cp[i].Value // want "local.Item.Value is read after the release of local.Cache.mu"
}

// Deep/value slice copy is independent and safe.
func (c *Cache) UpdateNums(i, n int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.nums[i] = n
}

func SafeValueSliceCopy(c *Cache, i int) int {
	c.mu.Lock()
	cp := make([]int, len(c.nums))
	copy(cp, c.nums)
	c.mu.Unlock()
	return cp[i]
}

// Owning-struct lock protecting a map on a child struct (modeled after
// nats-server's js.mu guarding sa.consumers).
type Child struct {
	consumers map[string]int
}

type Owner struct {
	mu sync.RWMutex
}

func (o *Owner) MutateChild(sa *Child, k string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	delete(sa.consumers, k)
}

func (o *Owner) SafeReadChildUnderOwnerLock(sa *Child) int {
	o.mu.RLock()
	n := len(sa.consumers)
	o.mu.RUnlock()
	return n
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	cfgMap := locks.DefaultConfig()
	cfgMap.Rules = map[string]bool{report.RuleMapAfterUnlock: true}
	analyzertest.Run(t, dir, locks.NewAnalyzer(cfgMap), "store", "caller")

	cfgBoth := locks.DefaultConfig()
	cfgBoth.Rules = map[string]bool{
		report.RuleMapAfterUnlock: true,
		report.RuleProtectedData:  true,
	}
	analyzertest.Run(t, dir, locks.NewAnalyzer(cfgBoth), "local")
}
