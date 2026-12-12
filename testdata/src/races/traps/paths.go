package traps

import (
	"context"
	"log"
	"os"
	"sync"
	"testing"
	"time"
)

// The loop waits for all the goroutines.
func waitLoop(n int) int {
	total := 0
	done := make(chan struct{})
	var mu sync.Mutex
	for range n {
		go func() {
			mu.Lock()
			total++
			mu.Unlock()
			done <- struct{}{}
		}()
	}
	for range n {
		<-done
	}
	return total
}

// Each iteration makes a new object in a constructor.
type conn struct{ n int }

func dial() *conn {
	c := &conn{}
	c.n = 1
	return c
}

func constructorInLoop(items []int) {
	for range items {
		c := dial()
		go func() { c.n++ }()
	}
}

// The constructor ends its writes before the goroutine starts.
type worker struct{ size int }

func newWorker() *worker {
	w := &worker{}
	w.size = 1
	go w.run()
	return w
}

func (w *worker) run() { _ = w.size }

func useWorker() int { return newWorker().size }

// A flag lets only one of the two go statements run.
func exclusiveFlag(first, second bool) {
	n := 0
	started := false
	if first {
		go func() { n++ }()
		started = true
	}
	if !started && second {
		go func() { n++ }()
	}
}

func exclusiveCondition(async bool) {
	n := 0
	if async {
		go func() { n++ }()
	}
	if !async {
		n++
	}
}

// The second call finds the value that the first call made.
type lazy struct{ m *int }

func (l *lazy) init() {
	if l.m == nil {
		l.m = new(int)
	}
}

func (l *lazy) get() int { l.init(); return *l.m }

func lazyInit() {
	l := &lazy{}
	l.init()
	go l.get()
	l.get()
}

// The write is a race, but the process ends at once. A finding would be
// noise.
var exiting bool

func fail() {
	exiting = true
	os.Exit(1)
}

func exitPath(items []int) {
	for _, x := range items {
		go func() {
			if x < 0 {
				fail()
			}
		}()
	}
	if exiting {
		log.Fatal("exiting")
	}
}

// Every path of the helper waits.
func (g *group) finish(fast bool) {
	if fast {
		_ = g.Wait()
		return
	}
	_ = g.Wait()
}

func waitOnEachPath(fast bool) int {
	n := 0
	var g group
	g.wg.Go(func() { n = 1 })
	g.finish(fast)
	return n
}

// The goroutine cancels the context after the write.
func cancelIsSignal(parent context.Context) int {
	n := 0
	ctx, cancel := context.WithCancel(parent)
	go func() {
		n = 1
		cancel()
	}()
	<-ctx.Done()
	return n
}

// One goroutine passes the signal of another to the context.
func relayedCancel(parent context.Context) int {
	n := 0
	ctx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	go func() {
		n = 1
		close(done)
	}()
	go func() {
		<-done
		cancel()
	}()
	<-ctx.Done()
	return n
}

// Fatal does not return, so the code after the select has seen done.
func fatalOnTimeout(t testing.TB) int {
	n := 0
	done := make(chan struct{})
	go func() {
		n = 1
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("timeout")
	}
	return n
}

func waitAfterTimeout() int {
	n := 0
	done := make(chan struct{})
	go func() {
		n = 1
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		<-done
	}
	return n
}

// Every case waits for a goroutine.
func eitherSignal(a, b chan int) int {
	n := 0
	go func() {
		n = 1
		close(a)
		close(b)
	}()
	select {
	case <-a:
	case <-b:
	}
	return n
}

// The second goroutine passes the signal on.
func relay() int {
	n := 0
	first, second := make(chan struct{}), make(chan struct{})
	go func() {
		n = 1
		close(first)
	}()
	go func() {
		<-first
		close(second)
	}()
	<-second
	return n
}

// A lock can pass the event on.
func relayWithLock(s *Server) int {
	n := 0
	second := make(chan struct{})
	seen := false
	go func() {
		n = 1
		s.mu.Lock()
		seen = true
		s.mu.Unlock()
	}()
	go func() {
		for {
			s.mu.Lock()
			ok := seen
			s.mu.Unlock()
			if ok {
				close(second)
				return
			}
		}
	}()
	<-second
	return n
}

// A helper signals for the goroutine.
func signalInHelper() int {
	n := 0
	done := make(chan struct{})
	go func() {
		n = 1
		signal(done)
	}()
	<-done
	return n
}

func signal(ch chan struct{}) { close(ch) }

// The channel leaves the function, and other code can signal on it.
var published chan struct{}

func escapes() int {
	n := 0
	done := make(chan struct{})
	published = done
	go func() {
		n = 1
		close(published)
	}()
	<-done
	return n
}

func groupOfPointers() int {
	n := 0
	wg := &sync.WaitGroup{}
	wg.Go(func() { n = 1 })
	wg.Wait()
	return n
}

// The return statement does not write the named result.
func namedChannel() (ch chan int) {
	ch = make(chan int)
	go func() {
		defer close(ch)
		ch <- 1
	}()
	return ch
}
