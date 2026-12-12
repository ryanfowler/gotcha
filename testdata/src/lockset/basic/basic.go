package basic

import (
	"sync"
	"sync/atomic"
)

type Store struct {
	mu   sync.Mutex
	rw   sync.RWMutex
	once sync.Once
	n    int
	cnt  int64
	m    map[string]int
	list []int
	arr  [4]int
}

var globalMu sync.Mutex

// Lock with deferred Unlock and several early returns.
func (s *Store) Get(k string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if k == "" {
		return s.n // want `read Store.n held<p0.mu:X>$`
	}
	if v, ok := s.m[k]; ok { // want `read Store.m held<p0.mu:X>$`
		return v
	}
	return s.n + 1 // want `read Store.n held<p0.mu:X>$`
}

// Explicit unlock on every path.
func (s *Store) Explicit(c bool) int {
	s.mu.Lock()
	if c {
		s.mu.Unlock()
		return s.n // want `read Store.n held<>$`
	}
	v := s.n // want `read Store.n held<p0.mu:X>$`
	s.mu.Unlock()
	s.n = v // want `write Store.n held<>$`
	return v
}

// RWMutex: shared and exclusive modes.
func (s *Store) Read() int {
	s.rw.RLock()
	defer s.rw.RUnlock()
	return s.n // want `read Store.n held<p0.rw:R>$`
}

func (s *Store) Write(v int) {
	s.rw.Lock()
	s.n = v // want `write Store.n held<p0.rw:X>$`
	s.rw.Unlock()
}

// Exclusive on one path and shared on the other joins to shared.
func (s *Store) Mixed(c bool) int {
	if c {
		s.rw.Lock()
	} else {
		s.rw.RLock()
	}
	v := s.n // want `read Store.n held<p0.rw:R> maybe<p0.rw>$`
	if c {
		s.rw.Unlock()
	} else {
		s.rw.RUnlock()
	}
	return v
}

// Two different locks at once.
func (s *Store) Both() {
	s.mu.Lock()
	s.rw.RLock()
	s.n++ // want `write Store.n held<p0.mu:X p0.rw:R>$`
	s.rw.RUnlock()
	s.mu.Unlock()
}

// TryLock holds only on the true branch.
func (s *Store) Try() {
	if s.mu.TryLock() {
		defer s.mu.Unlock()
		s.n++ // want `write Store.n held<p0.mu:X>$`
	}
	_ = s.n // want `read Store.n held<> maybe<p0.mu>$`
}

func (s *Store) TryNegated() int {
	if !s.mu.TryLock() {
		return s.n // want `read Store.n held<>$`
	}
	defer s.mu.Unlock()
	return s.n // want `read Store.n held<p0.mu:X>$`
}

func (s *Store) TryShared() {
	ok := s.rw.TryRLock()
	if ok {
		_ = s.n // want `read Store.n held<p0.rw:R>$`
		s.rw.RUnlock()
	}
}

// An ignored TryLock result proves nothing.
func (s *Store) TryIgnored() { // want `summary TryIgnored: uncertain\[p0.mu\]$`
	s.mu.TryLock()
	s.n++ // want `write Store.n held<> maybe<p0.mu>$`
}

// Embedded mutex.
type Emb struct {
	sync.Mutex
	n int
}

func (e *Emb) Inc() {
	e.Lock()
	defer e.Unlock()
	e.n++ // want `write Emb.n held<p0.Mutex:X>$`
}

// Nested struct and global locks.
type Outer struct {
	inner Store
	ptr   *Store
}

func (o *Outer) Nested() {
	o.inner.mu.Lock()
	o.inner.n++ // want `write Store.n held<p0.inner.mu:X>$`
	o.inner.mu.Unlock()
	o.ptr.mu.Lock()   // want `read Outer.ptr held<>$`
	o.ptr.n++         // want `read Outer.ptr held<p0.ptr.mu:X>$` `write Store.n held<p0.ptr.mu:X>$`
	o.ptr.mu.Unlock() // want `read Outer.ptr held<p0.ptr.mu:X>$`
}

func Global(s *Store) {
	globalMu.Lock()
	defer globalMu.Unlock()
	s.n++ // want `write Store.n held<globalMu:X>$`
}

// A synchronous closure inherits the locks of its caller.
func (s *Store) SyncClosure() {
	s.mu.Lock()
	defer s.mu.Unlock()
	func() {
		s.n++ // want `write Store.n held<p0.mu:X>$`
	}()
}

// A goroutine does not.
func (s *Store) GoClosure() {
	s.mu.Lock()
	defer s.mu.Unlock()
	go func() {
		s.n++ // want `write Store.n held<>$`
	}()
}

// A goroutine can lock for itself.
func (s *Store) GoClosureLocks() {
	go func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.n++ // want `write Store.n held<p0.mu:X>$`
	}()
}

// A deferred closure runs with the locks held at return, and its unlock
// counts for the enclosing function.
func (s *Store) DeferClosure() {
	s.mu.Lock()
	defer func() {
		s.n++ // want `write Store.n held<p0.mu:X>$`
		s.mu.Unlock()
		s.n++ // want `write Store.n held<>$`
	}()
	s.n = 1 // want `write Store.n held<p0.mu:X>$`
}

// A closure that escapes runs in an unknown context.
func (s *Store) StoredClosure() func() {
	s.mu.Lock()
	defer s.mu.Unlock()
	return func() {
		s.n++ // want `write Store.n held<> ambiguous$`
	}
}

// A local function value: the context is the meet of all its calls.
func (s *Store) LocalFunc() {
	f := func() {
		s.n++ // want `write Store.n held<p0.mu:X>$`
	}
	s.mu.Lock()
	f()
	s.mu.Unlock()
}

func (s *Store) LocalFuncTwice() {
	f := func() {
		s.n++ // want `write Store.n held<> maybe<p0.mu>$`
	}
	f()
	s.mu.Lock()
	f()
	s.mu.Unlock()
}

// Lock wrappers.
func (s *Store) withLock(f func()) { // want `summary withLock: wrapper\(p1\)\[p0.mu:X\]$`
	s.mu.Lock()
	defer s.mu.Unlock()
	f()
}

func (s *Store) withRLock(f func()) { // want `summary withRLock: wrapper\(p1\)\[p0.rw:R\]$`
	s.rw.RLock()
	f()
	s.rw.RUnlock()
}

func withGlobal(f func()) { // want `summary withGlobal: wrapper\(p0\)\[globalMu:X\]$`
	globalMu.Lock()
	defer globalMu.Unlock()
	f()
}

func withLocker(l sync.Locker, f func()) { // want `summary withLocker: wrapper\(p1\)\[p0:X\]$`
	l.Lock()
	defer l.Unlock()
	f()
}

// notWrapper calls f before it locks.
func (s *Store) notWrapper(f func()) {
	f()
	s.mu.Lock()
	s.mu.Unlock()
}

func (s *Store) UseWrappers() {
	s.withLock(func() {
		s.n++ // want `write Store.n held<p0.mu:X>$`
	})
	s.withRLock(func() {
		_ = s.n // want `read Store.n held<p0.rw:R>$`
	})
	withGlobal(func() {
		s.n++ // want `write Store.n held<globalMu:X>$`
	})
	withLocker(&s.mu, func() {
		s.n++ // want `write Store.n held<p0.mu:X>$`
	})
	s.notWrapper(func() {
		s.n++ // want `write Store.n held<> ambiguous$`
	})
}

// The wrapper's lock adds to the caller's.
func (s *Store) WrapperUnderLock() {
	s.rw.RLock()
	defer s.rw.RUnlock()
	s.withLock(func() {
		s.n++ // want `write Store.n held<p0.mu:X p0.rw:R>$`
	})
}

// Helpers with a net lock effect.
func (s *Store) lock() { // want `summary lock: acquires\[p0.mu:X\]$`
	s.mu.Lock()
}

func (s *Store) unlock() { // want `summary unlock: releases\[p0.mu:-\] requires\[p0.mu:X\]$`
	s.mu.Unlock()
}

func (s *Store) ViaHelpers() {
	s.lock()
	s.n++ // want `write Store.n held<p0.mu:X>$`
	s.unlock()
	s.n++ // want `write Store.n held<>$`
}

func (s *Store) DeferHelper() int {
	s.lock()
	defer s.unlock()
	return s.n // want `read Store.n held<p0.mu:X>$`
}

// A helper on another object: the key is remapped through the argument.
func lockOther(o *Outer) { // want `summary lockOther: acquires\[p0.inner.mu:X\]$`
	o.inner.lock() // want `read Outer.inner held<> ambiguous$`
}

// An unexported helper that every caller invokes with the lock held.
func (s *Store) bump() { // want `summary bump: requires\[p0.mu:X\]$`
	s.n++ // want `write Store.n held<p0.mu:X>$`
}

func (s *Store) BumpA() {
	s.mu.Lock()
	s.bump()
	s.mu.Unlock()
}

func (s *Store) BumpB() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.bump()
}

// A helper that is also started as a goroutine has no requirement.
func (s *Store) spawn() {
	s.n++ // want `write Store.n held<> maybe<p0.mu>$`
}

func (s *Store) Spawn() {
	s.mu.Lock()
	s.spawn()
	go s.spawn()
	s.mu.Unlock()
}

// A helper that is used as a value has unknown callers.
func (s *Store) callback() {
	s.n++ // want `write Store.n held<> maybe<p0.mu> ambiguous$`
}

func (s *Store) Register(reg func(func())) {
	s.mu.Lock()
	s.callback()
	s.mu.Unlock()
	reg(s.callback)
}

// Four callers hold the lock and one does not: the one is an outlier.
func (s *Store) evict() { // want `summary evict: requires\[p0.mu:X\]$`
	delete(s.m, "k") // want `write Store.m held<p0.mu:X>$`
}

func (s *Store) Evict1() { s.mu.Lock(); s.evict(); s.mu.Unlock() }
func (s *Store) Evict2() { s.mu.Lock(); s.evict(); s.mu.Unlock() }
func (s *Store) Evict3() { s.mu.Lock(); s.evict(); s.mu.Unlock() }
func (s *Store) Evict4() { s.mu.Lock(); s.evict(); s.mu.Unlock() }
func (s *Store) Evict5() {
	s.evict() // want `outlier: evict requires p0.mu:X \(4/5\)$`
}

// A helper inherits through a chain of helpers.
func (s *Store) outerHelper() { // want `summary outerHelper: requires\[p0.mu:X\]$`
	s.innerHelper()
}

func (s *Store) innerHelper() { // want `summary innerHelper: requires\[p0.mu:X\]$`
	s.n++ // want `write Store.n held<p0.mu:X>$`
}

func (s *Store) Chain() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.outerHelper()
}

// A recursive helper keeps the context of its outer call.
func (s *Store) recurse(k int) { // want `summary recurse: requires\[p0.mu:X\]$`
	if k > 0 {
		s.recurse(k - 1)
	}
	s.n++ // want `write Store.n held<p0.mu:X>$`
}

func (s *Store) Recurse() {
	s.mu.Lock()
	s.recurse(3)
	s.mu.Unlock()
}

// Writes to the contents of maps, slices, and arrays.
func (s *Store) Mutate(k string) {
	s.mu.Lock()
	s.m[k] = 1                 // want `write Store.m held<p0.mu:X>$`
	delete(s.m, k)             // want `write Store.m held<p0.mu:X>$`
	s.list[0] = 2              // want `write Store.list held<p0.mu:X>$`
	s.arr[1] = 3               // want `write Store.arr held<p0.mu:X>$`
	s.list = append(s.list, 1) // want `write Store.list held<p0.mu:X>$` `read Store.list held<p0.mu:X>$`
	_ = s.arr[2]               // want `read Store.arr held<p0.mu:X>$`
	_ = len(s.list)            // want `read Store.list held<p0.mu:X>$`
	s.mu.Unlock()
}

// sync/atomic and sync.Once.
func (s *Store) Atomic() int64 {
	atomic.AddInt64(&s.cnt, 1)      // want `write Store.cnt held<> atomic$`
	return atomic.LoadInt64(&s.cnt) // want `read Store.cnt held<> atomic$`
}

func (s *Store) Lazy() {
	s.once.Do(func() { // want `read Store.once held<>$`
		s.m = map[string]int{} // want `write Store.m held<> once$`
	})
}

func (s *Store) lazyInit() {
	s.m = map[string]int{} // want `write Store.m held<> once$`
}

func (s *Store) LazyMethod() {
	s.once.Do(s.lazyInit) // want `read Store.once held<>$`
}

// Constructors: the object is private until it escapes.
func NewStore() *Store { // want `summary NewStore: fresh$`
	s := &Store{m: map[string]int{}} // want `write Store.m held<> private$`
	s.n = 1                          // want `write Store.n held<> private$`
	return s
}

func NewStarted() *Store {
	s := &Store{}
	s.n = 1 // want `write Store.n held<> private$`
	go s.Read()
	s.n = 2 // want `write Store.n held<>$`
	return s
}

// A helper that only constructors call works on a private object.
func (s *Store) setup() {
	s.n = 1 // want `write Store.n held<> private$`
}

func NewWithSetup() *Store { // want `summary NewWithSetup: fresh$`
	s := &Store{}
	s.setup()
	return s
}

// Dynamic locks: the lock has no canonical key, so the accesses made
// while it is held are ambiguous.
type shard struct {
	mu    sync.Mutex
	items map[string]int
}

type Sharded struct { // want `dynamic locks in Sharded`
	shards []shard
	locks  map[string]*sync.Mutex
	n      int
}

func (s *Sharded) Put(i int, k string) {
	sh := &s.shards[i] // want `read Sharded.shards held<>$`
	sh.mu.Lock()
	sh.items[k] = 1 // want `write shard.items held<> ambiguous$`
	s.n++           // want `write Sharded.n held<> ambiguous$`
	sh.mu.Unlock()
	s.n++ // want `write Sharded.n held<>$`
}

func (s *Sharded) ByKey(k string) {
	s.locks[k].Lock()         // want `read Sharded.locks held<>$`
	defer s.locks[k].Unlock() // want `read Sharded.locks held<> ambiguous$`
	s.n++                     // want `write Sharded.n held<> ambiguous$`
}

func getStore() *Store { return nil }

// A lock on a call result has no canonical key either.
func CallResult() {
	s := getStore()
	s.mu.Lock()
	s.n++ // want `write Store.n held<> ambiguous$`
	s.mu.Unlock()
	s.n++ // want `write Store.n held<>$`
}

// A panic path does not count as a function exit.
func (s *Store) PanicPath(c bool) {
	s.mu.Lock()
	if c {
		panic("bad")
	}
	s.mu.Unlock()
}

// A conditional defer makes the lock uncertain, not released.
func (s *Store) CondDefer(c bool) {
	if c {
		s.mu.Lock()
		defer s.mu.Unlock()
	}
	s.n++ // want `write Store.n held<> maybe<p0.mu>$`
}

// A lock in a loop body.
func (s *Store) Loop(k int) int {
	for i := 0; i < k; i++ {
		s.mu.Lock()
		s.n += i // want `write Store.n held<p0.mu:X>$`
		s.mu.Unlock()
	}
	return s.n // want `read Store.n held<>$`
}

// A defer in a loop must not prevent convergence.
func (s *Store) DeferInLoop(k int) {
	for i := 0; i < k; i++ {
		s.rw.RLock()
		defer s.rw.RUnlock()
	}
	_ = s.n // want `read Store.n held<> maybe<p0.rw>$`
}
