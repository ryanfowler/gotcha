// Package positives holds data races that must be reported. No code in
// this package needs a mutex to show the race.
package positives

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"maps"
	"math/rand"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Counter struct {
	n  int
	mu sync.Mutex
}

func (c *Counter) Inc() {
	c.n++ // want `Counter.n is written in the goroutine that starts at positives.go:\d+ and written in the goroutine`
}

func twoMethods() {
	c := &Counter{}
	go c.Inc()
	go c.Inc()
	time.Sleep(time.Second)
}

func twoMethodsParam(c *Counter) {
	go c.locked()
	go c.write()
}

func (c *Counter) locked() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.n++
}

func (c *Counter) write() {
	c.n = 1 // want `c.n is written in the goroutine .* and written in the goroutine`
}

func readAfterStart() {
	done := false
	go func() {
		done = true
	}()
	if done { // want `done is read here and written at positives.go:\d+ in the goroutine`
		return
	}
}

func sleepIsNoSynchronization() {
	x := 0
	go func() { x = 1 }()
	time.Sleep(time.Millisecond)
	fmt.Println(x) // want `x is read here and written`
}

func loopSum(items []int) int {
	total := 0
	var wg sync.WaitGroup
	for _, x := range items {
		wg.Add(1)
		go func() {
			defer wg.Done()
			total += x // want `total is written by several goroutines that the loop starts`
		}()
	}
	wg.Wait()
	return total
}

func loopAppend(urls []string) []int {
	var wg sync.WaitGroup
	var out []int
	for _, u := range urls {
		wg.Go(func() {
			v, err := strconv.Atoi(u)
			if err != nil {
				return
			}
			out = append(out, v) // want `out is written by several goroutines`
		})
	}
	wg.Wait()
	return out
}

func loopMap(keys []string) map[string]int {
	m := make(map[string]int)
	var wg sync.WaitGroup
	for _, k := range keys {
		wg.Add(1)
		go func() {
			defer wg.Done()
			m[k] = len(k) // want `m\[\.\.\.\] is written by several goroutines`
		}()
	}
	wg.Wait()
	return m
}

func mapArgument(keys []string) {
	m := make(map[string]int)
	for _, k := range keys {
		go fill(m, k)
	}
}

func fill(m map[string]int, k string) {
	m[k] = 1 // want `is written by several goroutines`
}

var hits int

func global() {
	go func() { hits++ }()
	hits = 0 // want `hits is written here and written`
}

// The lock protects one side only.
func halfLocked(c *Counter) {
	go func() { c.n++ }()
	c.mu.Lock()
	c.n++ // want `c.n is written here and written`
	c.mu.Unlock()
}

// Two different locks protect nothing.
func twoLocks() {
	var a, b sync.Mutex
	n := 0
	go func() { a.Lock(); n++; a.Unlock() }()
	b.Lock()
	n++ // want `n is written here and written`
	b.Unlock()
}

// Two read locks do not exclude each other.
func readLocks(items []int) {
	var mu sync.RWMutex
	n := 0
	for range items {
		go func() {
			mu.RLock()
			n++ // want `n is written by several goroutines`
			mu.RUnlock()
		}()
	}
}

// The check waits for the first goroutine only.
func waitsTooLate() error {
	var err error
	done := make(chan struct{})
	go func() {
		err = fmt.Errorf("failed")
		close(done)
	}()
	if err != nil { // want `err is read here and written`
		return err
	}
	<-done
	return err
}

func structCopy(c Counter2) {
	go func() { c.n = 1 }()
	use(c) // want `c is read here and c?.*written`
}

type Counter2 struct{ n, m int }

func use(Counter2) {}

func atomicAndPlain() {
	var n int64
	go func() { atomic.AddInt64(&n, 1) }()
	n = 2 // want `n is written here and written atomically`
}

// Each iteration starts a goroutine, and the next iteration writes.
func nextIteration(items []int) {
	seen := 0
	for range items {
		seen++ // want `seen is written here and read`
		go func() { fmt.Println(seen) }()
	}
}

// The first lock is not held at the second variable.
func onlyOneLocked(items []int) {
	var mu sync.Mutex
	a, b := 0, 0
	for range items {
		go func() {
			mu.Lock()
			a++
			mu.Unlock()
			b++ // want `b is written by several goroutines`
		}()
	}
}

type Poller struct{ last time.Time }

func (p *Poller) Start() {
	go p.poll()
	p.last = time.Now() // want `p.last is written here and written`
}

func (p *Poller) poll() {
	t := time.NewTicker(time.Second)
	for range t.C {
		p.last = time.Now()
	}
}

// The copy is made before the wait.
func copyBeforeWait() int {
	n := 0
	var wg sync.WaitGroup
	wg.Go(func() { n = 1 })
	m := n // want `n is read here and written`
	wg.Wait()
	return m
}

var mode = new(string)

// All the goroutines take the same branch.
func sharedCondition(items []int) {
	f := new(int)
	for range items {
		go func() {
			if *mode == "x" {
				*f = 1 // want `f is written by several goroutines`
			}
		}()
	}
}

func arrayElementSameIndex() int {
	var a [2]int
	go func() { a[0] = 1 }()
	return a[0] // want `a\[0\] is read here and written`
}

func arrayWholeAndElement() {
	var a [2]int
	go func() { _ = a[0] }()
	a = [2]int{1, 2} // want `a is written here and read`
}

func mapsCloneRace() map[string]int {
	m := map[string]int{"a": 1}
	go func() { m["b"] = 2 }()
	return maps.Clone(m) // want `m\[\.\.\.\] is read here and written`
}

type atomicHolder struct {
	n atomic.Int64
}

func typedAtomicStructCopy() atomicHolder {
	h := &atomicHolder{}
	go func() { h.n.Add(1) }()
	return *h // want `h is read here and written atomically`
}

func onceCloseSendRace() {
	ch := make(chan int, 1)
	var once sync.Once
	go func() { ch <- 1 }()
	once.Do(func() { close(ch) }) // want `ch is closed here and sent to`
}

type fieldRef struct {
	p *int
}

func (f *fieldRef) bump() { *f.p++ }

func structFieldPointerRace() int {
	x := 0
	r := &fieldRef{p: &x}
	go r.bump()
	return x // want `x is read here and written`
}

func workerPoolRace(items []int) int {
	jobs := make(chan int, len(items))
	for _, x := range items {
		jobs <- x
	}
	close(jobs)
	total := 0
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for j := range jobs {
				total += j // want `total is written by several goroutines`
			}
		})
	}
	wg.Wait()
	return total
}

func streamingWorkerPoolRace(items []int) int {
	jobs := make(chan int)
	total := 0
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for j := range jobs {
				total += j // want `total is written by several goroutines`
			}
		})
	}
	for _, x := range items {
		jobs <- x
	}
	close(jobs)
	wg.Wait()
	return total
}

type cbRunner struct {
	fn func()
}

func (r *cbRunner) run() { r.fn() }

func structFieldCallbackRace() int {
	n := 0
	r := &cbRunner{fn: func() { n++ }}
	go r.run()
	return n // want `n is read here and written`
}

func syncMapRangeRace(m *sync.Map) int {
	n := 0
	go func() {
		m.Range(func(_, _ any) bool {
			n++
			return true
		})
	}()
	return n // want `n is read here and written`
}

func timeAfterFuncRace() int {
	n := 0
	time.AfterFunc(time.Millisecond, func() { n = 1 })
	return n // want `n is read here and written`
}

func contextAfterFuncRace(ctx context.Context) {
	n := 0
	context.AfterFunc(ctx, func() { n++ })
	context.AfterFunc(ctx, func() { n++ }) // want `n is written in the goroutine`
}

type fieldChanServer struct {
	stop    chan struct{}
	stopped chan struct{}
	done    chan struct{}
}

func (s *fieldChanServer) start() {
	s.stop = make(chan struct{})
	go s.run()
}

func (s *fieldChanServer) Stop() {
	s.stop <- struct{}{}
}

func (s *fieldChanServer) worker() {
	s.stopped = make(chan struct{})
	s.done = make(chan struct{})
	defer close(s.done)
	<-s.stopped
}

func (s *fieldChanServer) run() {
	go s.worker()
	defer func() {
		s.stopped <- struct{}{} // want `s.stopped is read here and written`
		<-s.done
	}()
	<-s.stop
}

type pinnedTarget struct {
	val int
}

func (t *pinnedTarget) start() {
	go func() { _ = t.val }()
}

type pinnedBuilder struct {
	target *pinnedTarget
}

func (b *pinnedBuilder) notify() {
	b.target.start()
}

func (b *pinnedBuilder) build(t *pinnedTarget) int {
	b.target = t
	b.notify()
	return 1
}

func dominatingFieldForwardRace(b *pinnedBuilder) {
	t := &pinnedTarget{}
	t.val = b.build(t) // want `t.val is written here and read`
}

type elemCounter struct {
	n int
}

func sliceRangeWorkersRace() {
	items := []*elemCounter{{}}
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			for _, it := range items {
				it.n++ // want `items\[\.\.\.\]\.n is written by several goroutines`
			}
		})
	}
	wg.Wait()
}

func mapRangeVsLookupRace(k string) {
	m := map[string]*elemCounter{k: {}}
	go func() {
		for _, it := range m {
			_ = it.n
		}
	}()
	m[k].n = 1 // want `m\[\?\]\.n is written here and read`
}

func addElem(m map[string]*elemCounter, mu *sync.RWMutex, k string, c *elemCounter) {
	mu.Lock()
	defer mu.Unlock()
	m[k] = c
}

func mapInsertVsRangeRace() {
	m := map[string]*elemCounter{}
	var mu sync.RWMutex
	go func() {
		c := &elemCounter{}
		addElem(m, &mu, "a", c)
		_ = c.n
	}()
	go func() {
		mu.RLock()
		for _, c := range m {
			c.n = 1 // want `m\[\.\.\.\]\.n is written in the goroutine`
		}
		mu.RUnlock()
	}()
}

func zeroBasedSliceLoopRace(n int) {
	results := make([]int, n)
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			for i := 0; i < n; i++ {
				results[i] = i // want `results\[\.\.\.\] is written by several goroutines`
			}
		})
	}
	wg.Wait()
}

func bytesBufferRace() string {
	var buf bytes.Buffer
	go func() { buf.WriteString("hi") }()
	return buf.String() // want `buf is read here and written`
}

func stringsBuilderRace() string {
	var b strings.Builder
	go func() { b.WriteString("hi") }()
	return b.String() // want `b is read here and written`
}

func slicesSortRace() bool {
	s := []int{3, 1, 2}
	go func() { slices.Sort(s) }()
	return slices.Contains(s, 2) // want `s\[\.\.\.\] is read here and written`
}

func onceFuncCloseSendRace() {
	ch := make(chan int, 1)
	stop := sync.OnceFunc(func() { close(ch) }) // want `ch is closed here and sent to`
	go func() { ch <- 1 }()
	stop()
}

func randConcurrentRace() int {
	r := rand.New(rand.NewSource(1))
	go func() { _ = r.Intn(10) }()
	return r.Intn(10) // want `r is written here and written`
}

func bufioWriterRace() {
	w := bufio.NewWriter(io.Discard)
	go func() { _, _ = w.WriteString("a") }()
	_, _ = w.WriteString("b") // want `w is written here and written`
}

type phaseRunner struct {
	n int
}

func (r *phaseRunner) step() { r.n++ }

func (r *phaseRunner) runPhases() {
	phases := []struct {
		name string
		f    func()
	}{{
		name: "one",
		f:    r.step,
	}}
	for _, p := range phases {
		p.f()
	}
}

func sliceLiteralCallbackRace() int {
	r := &phaseRunner{}
	go r.runPhases()
	return r.n // want `r\.n is read here and written`
}

func (r *phaseRunner) noop() {}

func (r *phaseRunner) runMultiPhases() {
	phases := []struct {
		name string
		f    func()
	}{
		{name: "one", f: r.noop},
		{name: "two", f: r.step},
	}
	for _, p := range phases {
		p.f()
	}
}

func multiSliceLiteralCallbackRace() int {
	r := &phaseRunner{}
	go r.runMultiPhases()
	return r.n // want `r\.n is read here and written`
}
