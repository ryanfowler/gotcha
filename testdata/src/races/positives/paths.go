package positives

import (
	"context"
	"errors"
	"sync"
	"time"
)

// The wait is on one path only.
func waitOnOneBranch(ctx context.Context) error {
	var err error
	done := make(chan struct{})
	go func() {
		err = errors.New("failed")
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
	return err // want `err is read here and written`
}

func waitIfAsked(wait bool) int {
	n := 0
	var wg sync.WaitGroup
	wg.Go(func() { n = 1 })
	if wait {
		wg.Wait()
	}
	return n // want `n is read here and written`
}

// The access and the go statement are in callees.
type job struct {
	mu    sync.Mutex
	state int
	err   error
}

func (j *job) begin() {
	go j.work()
}

func (j *job) work() { j.finish(nil) }

func (j *job) finish(err error) { j.err = err }

func (j *job) result() error {
	return j.err // want `job.err is read here and written`
}

func runJob() error {
	j := &job{}
	j.begin()
	return j.result()
}

// A constructor starts a goroutine and returns the object.
type cache struct{ size int }

func newCache() *cache {
	c := &cache{}
	go c.fill()
	return c
}

func (c *cache) fill() { c.size = 10 }

func useCache() int {
	c := newCache()
	return c.size // want `cache.size is read here and written`
}

// A goroutine starts a second one.
func nested() {
	n := 0
	go func() {
		go func() { n = 1 }()
	}()
	n++ // want `n is written here and written`
}

// The helper takes the lock, but the caller reads without it.
func (j *job) setState(s int) {
	j.mu.Lock()
	j.state = s
	j.mu.Unlock()
}

func unlockedRead() int {
	j := &job{}
	go j.setState(1)
	j.setState(2)
	return j.state // want `job.state is read here and written`
}

func timeout() int {
	n := 0
	done := make(chan struct{})
	go func() {
		n = 1
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
	}
	return n // want `n is read here and written`
}

func poll() int {
	n := 0
	done := make(chan struct{})
	go func() {
		n = 1
		close(done)
	}()
	select {
	case <-done:
		return n
	default:
		return n + 1 // want `n is read here and written`
	}
}

// The return statement writes the named result.
func namedResult(ctx context.Context) (err error) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		err = errors.New("failed")
	}()
	select {
	case <-done:
		return err
	case <-ctx.Done():
		return ctx.Err() // want `err is written here and written`
	}
}

// The wait is for another goroutine.
func wrongChannel() int {
	n := 0
	first, second := make(chan struct{}), make(chan struct{})
	go func() {
		n = 1
		close(first)
	}()
	go func() { close(second) }()
	<-second
	return n // want `n is read here and written`
}

func wrongGroup() int {
	n := 0
	var a, b sync.WaitGroup
	a.Add(1)
	go func() {
		defer a.Done()
		n = 1
	}()
	b.Add(1)
	go func() { b.Done() }()
	b.Wait()
	m := n // want `n is read here and written`
	a.Wait()
	return m
}

func wrongCase(stop bool) int {
	n := 0
	result, quit := make(chan int, 1), make(chan struct{})
	go func() {
		n = 1
		result <- 1
	}()
	go func() { close(quit) }()
	select {
	case <-result:
	case <-quit:
	}
	return n // want `n is read here and written`
}

// The first wait ends before the goroutine starts.
func waitBefore() int {
	ready := make(chan struct{})
	go close(ready)
	<-ready
	n := 0
	go func() { n = 1 }()
	return n // want `n is read here and written`
}

// The callee does not tell the caller that the time is over.
func waitAtMost(done chan struct{}) {
	select {
	case <-done:
	case <-time.After(time.Second):
	}
}

func timeoutInCallee() int {
	n := 0
	done := make(chan struct{})
	go func() {
		n = 1
		close(done)
	}()
	waitAtMost(done)
	return n // want `n is read here and written`
}

// The callee checks an argument. The check does not depend on the state.
func startChecked(p *int) {
	if p == nil {
		return
	}
	go func() { *p = 1 }()
}

func spawnAfterNilCheck() int {
	n := 0
	startChecked(&n)
	return n // want `n is read here and written`
}

// Both goroutines pass when the mode is set.
type worker struct {
	mu    sync.Mutex
	debug bool
	n     int
}

func (w *worker) setDebug(on bool) {
	w.mu.Lock()
	w.debug = on
	w.mu.Unlock()
}

func (w *worker) count() {
	w.mu.Lock()
	debug := w.debug
	w.mu.Unlock()
	if debug {
		w.n++ // want `w.n is written`
	}
}

func twoWorkers(w *worker) {
	go w.count()
	go w.count()
}
