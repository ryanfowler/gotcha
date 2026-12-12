// Package positives holds data races that must be reported. No code in
// this package needs a mutex to show the race.
package positives

import (
	"fmt"
	"strconv"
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
