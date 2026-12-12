// Package traps holds code that looks like a data race and is not one,
// or that the analysis cannot judge. Nothing in it is reported.
package traps

import (
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"
)

func channelResult() int {
	x := 0
	done := make(chan struct{})
	go func() { x = 1; close(done) }()
	<-done
	return x
}

func selectResult(ctx context.Context) error {
	var err error
	done := make(chan struct{})
	go func() { defer close(done); err = work() }()
	select {
	case <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func work() error { return errors.New("x") }

func waitGroup() int {
	x := 0
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); x = 1 }()
	wg.Wait()
	return x
}

func waitInHelper() int {
	x := 0
	var wg sync.WaitGroup
	wg.Go(func() { x = 1 })
	join(&wg)
	return x
}

func join(wg *sync.WaitGroup) { wg.Wait() }

// A pipe orders the accesses inside code that the analysis cannot see.
func pipe() error {
	var err error
	r, w := io.Pipe()
	go func() { _, err = w.Write([]byte("x")); w.Close() }()
	io.ReadAll(r)
	return err
}

func writeBefore() {
	x := 0
	x = 5
	go func() { _ = x }()
}

func startSignal() {
	var cfg int
	ready := make(chan struct{})
	go func() { <-ready; _ = cfg }()
	cfg = 5
	close(ready)
}

type Server struct {
	mu    sync.Mutex
	n     int
	ready chan struct{}
	addr  string
}

// The caller can signal after Start returns.
func (s *Server) Start() {
	go s.run()
	s.addr = "x"
}

func (s *Server) run() {
	<-s.ready
	_ = s.addr
}

func localMutex(items []int) int {
	var mu sync.Mutex
	var wg sync.WaitGroup
	n := 0
	for range items {
		wg.Go(func() { mu.Lock(); defer mu.Unlock(); n++ })
	}
	wg.Wait()
	return n
}

func fieldMutex(s *Server) {
	go func() { s.mu.Lock(); s.n++; s.mu.Unlock() }()
	s.mu.Lock()
	s.n++
	s.mu.Unlock()
}

func helperLock(s *Server) {
	go func() { s.lock(); s.n++; s.mu.Unlock() }()
	s.lock()
	s.n++
	s.mu.Unlock()
}

func (s *Server) lock() { s.mu.Lock() }

// The caller holds the lock.
func (s *Server) outer() { s.mu.Lock(); defer s.mu.Unlock(); s.inner() }

func (s *Server) inner() {
	go func() { s.mu.Lock(); s.n++; s.mu.Unlock() }()
	s.n++
}

func perIteration(items []int) {
	for _, x := range items {
		y := x
		go func() { y++; _ = y }()
		s := &Server{}
		go func() { s.n++ }()
	}
}

func elements(items []int) []int {
	out := make([]int, len(items))
	var wg sync.WaitGroup
	for i, x := range items {
		wg.Go(func() { out[i] = x * 2 })
	}
	wg.Wait()
	return out
}

func divided() (a, b int) {
	var wg sync.WaitGroup
	for i := range 2 {
		wg.Go(func() {
			if i == 0 {
				a = 1
			} else {
				b = 1
			}
		})
	}
	wg.Wait()
	return a, b
}

func oneAtATime(items []int) int {
	n := 0
	for range items {
		done := make(chan bool)
		go func() { n++; done <- true }()
		<-done
	}
	return n
}

func semaphore(items []int) {
	n := 0
	sem := make(chan struct{}, 1)
	for range items {
		go func() { sem <- struct{}{}; n++; <-sem }()
	}
}

func readersOnly() {
	x := 1
	go func() { _ = x }()
	go func() { _ = x }()
	_ = x
}

func bothAtomic() int64 {
	var n int64
	go func() { atomic.AddInt64(&n, 1) }()
	return atomic.LoadInt64(&n)
}

type node struct {
	next *node
	v    int
}

func list(n *node) {
	for ; n != nil; n = n.next {
		go func(m *node) { m.v++ }(n)
	}
}

func differentObjects() {
	a, b := &node{}, &node{}
	go func() { a.v++ }()
	go func() { b.v++ }()
}

func differentFields(n struct{ a, b int }) {
	go func() { n.a++ }()
	n.b++
}

type holder struct{ cur *node }

// The pointer changes, so the two accesses use different objects.
func (h *holder) swap() {
	go func() { _ = h }()
	old := h.cur
	go func() { old.v++ }()
	h.cur = &node{}
	h.cur.v = 1
}

// The waiter is an unknown function.
func callback(wait func()) int {
	x := 0
	go func() { x = 1; wait() }()
	wait()
	return x
}

func deferredWait() {
	x := 0
	var wg sync.WaitGroup
	wg.Go(func() { x = 1 })
	defer func() { _ = x }()
	defer wg.Wait()
}

func sequential(ch chan int) {
	x := 0
	go func() { x++; ch <- 1 }()
	<-ch
	go func() { x++; ch <- 1 }()
	<-ch
}

type group struct{ wg sync.WaitGroup }

func (g *group) Wait() error { g.wg.Wait(); return nil }

// The compiler reads the variable after the call.
func waitInReturn() ([]int, error) {
	var g group
	var out []int
	g.wg.Go(func() { out = append(out, 1) })
	return out, g.Wait()
}

func waitInReturnNamed() (res []int, err error) {
	var g group
	var out []int
	defer func() { err = nil }()
	g.wg.Go(func() { out = append(out, 1) })
	return out, g.Wait()
}

func dividedByArgument() (a, b int) {
	var wg sync.WaitGroup
	for _, name := range []string{"a", "b"} {
		wg.Add(1)
		go func(name string) {
			defer wg.Done()
			switch name {
			case "a":
				a = 1
			case "b":
				b = 1
			}
		}(name)
	}
	wg.Wait()
	return a, b
}

func arrayDifferentIndices() {
	var a [2]int
	var wg sync.WaitGroup
	wg.Go(func() { a[0] = 1 })
	wg.Go(func() { a[1] = 2 })
	wg.Wait()
}

func arrayDynamicIndices() {
	var a [2]int
	var wg sync.WaitGroup
	for i := range a {
		wg.Go(func() { a[i] = i })
	}
	wg.Wait()
}

func onceLazyInit() int {
	var once sync.Once
	x := 0
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			once.Do(func() { x = 1 })
			_ = x
		})
	}
	wg.Wait()
	return x
}

func onceTwoClosures() {
	var once sync.Once
	x := 0
	go func() { once.Do(func() { x = 1 }) }()
	once.Do(func() { x = 2 })
	_ = x
}

type onceHolder struct {
	once sync.Once
	x    int
}

func (h *onceHolder) init() {
	h.once.Do(func() { h.x = 1 })
}

func onceAlreadyInitialized() {
	h := &onceHolder{}
	h.init()
	go func() { _ = h.x }()
	h.init()
}

func relayedWorkerPool(items []int) int {
	jobs := make(chan int)
	done := make(chan struct{})
	total := 0
	for range 4 {
		go func() {
			for j := range jobs {
				total += j
				done <- struct{}{}
			}
		}()
	}
	for _, x := range items {
		jobs <- x
		<-done
	}
	close(jobs)
	return total
}

func syncMapOrdered() int {
	var m sync.Map
	x := 0
	go func() {
		x = 1
		m.Store("ready", true)
	}()
	if _, ok := m.Load("ready"); ok {
		return x
	}
	return 0
}

func contextAfterFuncBeforeCancel(ctx context.Context) {
	n := 0
	context.AfterFunc(ctx, func() { _ = n })
	n = 1
}

type relayedFieldServer struct {
	ready chan struct{}
	stop  chan struct{}
	x     int
}

func (s *relayedFieldServer) start() {
	s.ready = make(chan struct{})
	s.stop = make(chan struct{})
	go s.run()
}

func (s *relayedFieldServer) worker() {
	s.x = 1
	close(s.ready)
}

func (s *relayedFieldServer) run() {
	go s.worker()
	<-s.stop
	_ = s.x
}

func (s *relayedFieldServer) WaitAndStop() {
	<-s.ready
	close(s.stop)
}

type lockedElem struct {
	mu sync.Mutex
	n  int
}

func sliceRangePerElemLock() {
	items := []*lockedElem{{}}
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			for _, it := range items {
				it.mu.Lock()
				it.n++
				it.mu.Unlock()
			}
		})
	}
	wg.Wait()
}

func sliceRangeSpawnPerElem() {
	items := []*lockedElem{{}, {}}
	var wg sync.WaitGroup
	for _, it := range items {
		wg.Go(func() {
			it.n++
		})
	}
	wg.Wait()
}

func mapDistinctLookups(k1, k2 string) {
	m := map[string]*lockedElem{k1: {}, k2: {}}
	var wg sync.WaitGroup
	wg.Go(func() { m[k1].n = 1 })
	wg.Go(func() { m[k2].n = 2 })
	wg.Wait()
}

func mapWriteBeforeInsert() {
	m := map[string]*lockedElem{}
	var mu sync.RWMutex
	go func() {
		c := &lockedElem{}
		c.n = 1 // written BEFORE insert into m
		mu.Lock()
		m["a"] = c
		mu.Unlock()
	}()
	go func() {
		mu.RLock()
		for _, c := range m {
			_ = c.n
		}
		mu.RUnlock()
	}()
}

func partitionedSliceLoop(s []int) {
	mid := len(s) / 2
	var wg sync.WaitGroup
	wg.Go(func() {
		for i := 0; i < mid; i++ {
			s[i] = 1
		}
	})
	wg.Go(func() {
		for i := mid; i < len(s); i++ {
			s[i] = 2
		}
	})
	wg.Wait()
}

func onceFuncLazyInit() int {
	x := 0
	init := sync.OnceFunc(func() { x = 1 })
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			init()
			_ = x
		})
	}
	wg.Wait()
	return x
}
